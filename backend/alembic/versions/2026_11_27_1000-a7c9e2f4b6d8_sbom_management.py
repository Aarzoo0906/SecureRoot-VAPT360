"""sbom management: documents, components and dependencies

Revision ID: a7c9e2f4b6d8
Revises: f1b3d5e7a9c2
Create Date: 2026-11-27 10:00:00

Phase 1, checkpoint 2 (SBOM Management). Additive only: three new tables,
their indexes, row-level security policies and grants. No existing table,
policy, grant, function or row is changed.

* sbom_documents     one uploaded SBOM and its ingestion result; optional
                     asset of the same project; original bytes (deferred
                     BYTEA) only for completed imports.
* sbom_components    components of one document.
* sbom_dependencies  relationships between components of the same document;
                     unresolved references are kept.

Ownership is enforced by composite foreign keys (see app/models/sbom.py), so
no row can reference an asset, document or component of another project.

Row-level security: tenant scope of the project's organisation only (the
stricter form introduced for invitation_project_grants by e6a8c0b2d4f7):
no platform, auth, worker or empty-context access.

Privileges:
* vapt360_app: sbom_documents SELECT, INSERT, UPDATE, DELETE (import result,
  archival, deletion by an administrator); sbom_components and
  sbom_dependencies SELECT, INSERT (rows are immutable after import; they are
  removed only by the document's ON DELETE CASCADE, which PostgreSQL performs
  with the table owner's rights). No TRUNCATE, REFERENCES or TRIGGER.
* vapt360_worker: nothing (f1b3d5e7a9c2 already stopped default worker
  grants; revoked explicitly as well).
* PUBLIC: nothing.

Downgrade drops the three tables (and with them their indexes, policies and
grants) and nothing else. SBOM rows are lost on downgrade.

All raw SQL goes through op.execute, so the migration also renders offline
(`--sql`); tests/test_sbom_migration.py inspects that rendering without a
database.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = 'a7c9e2f4b6d8'
down_revision: Union[str, Sequence[str], None] = 'f1b3d5e7a9c2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLES = ("sbom_documents", "sbom_components", "sbom_dependencies")
APP = "vapt360_app"
WORKER = "vapt360_worker"
# Exact application-role privileges per table (everything else is revoked).
APP_GRANTS = {
    "sbom_documents": "SELECT, INSERT, UPDATE, DELETE",
    "sbom_components": "SELECT, INSERT",
    "sbom_dependencies": "SELECT, INSERT",
}
TENANT_PROJECT = ("app_current_scope() = 'tenant' AND project_id IN "
                  "(SELECT p.id FROM projects p WHERE p.organization_id = app_current_org())")

_EMPTY_ARRAY = sa.text("'[]'::jsonb")
_EMPTY_OBJECT = sa.text("'{}'::jsonb")
_SHA256 = "'^[0-9a-f]{64}$'"
MAX_REFERENCE_BYTES = 1000


def _if_role(role: str, sql: str) -> str:
    return f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN {sql}; END IF; END $$"


def _id() -> sa.Column:
    return sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), nullable=False)


def _timestamps() -> list[sa.Column]:
    return [sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False)]


def _check(table: str, name: str, sql: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(sql, name=op.f(f"ck_{table}_{name}"))


def upgrade() -> None:
    # ------------------------------------------------------------ sbom_documents
    t = "sbom_documents"
    op.create_table(
        t,
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("imported_by_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("file_name", sa.String(length=200), nullable=False),
        sa.Column("media_type", sa.String(length=255), nullable=True),
        sa.Column("file_size", sa.BigInteger(), nullable=False),
        sa.Column("document_sha256", sa.String(length=64), nullable=False),
        sa.Column("content", sa.LargeBinary(), nullable=True),
        sa.Column("original_format", sa.String(length=20), nullable=True),
        sa.Column("serialization", sa.String(length=20), nullable=True),
        sa.Column("specification_version", sa.String(length=20), nullable=True),
        sa.Column("document_name", sa.String(length=500), nullable=True),
        sa.Column("document_serial_number", sa.String(length=255), nullable=True),
        sa.Column("document_namespace", sa.String(length=2000), nullable=True),
        sa.Column("document_version", sa.Integer(), nullable=True),
        sa.Column("source_created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("provenance", postgresql.JSONB(astext_type=sa.Text()), server_default=_EMPTY_OBJECT, nullable=False),
        sa.Column("import_status", sa.String(length=20), nullable=False),
        sa.Column("validation_status", sa.String(length=20), nullable=False),
        sa.Column("validation_errors", postgresql.JSONB(astext_type=sa.Text()), server_default=_EMPTY_ARRAY, nullable=False),
        sa.Column("validation_warnings", postgresql.JSONB(astext_type=sa.Text()), server_default=_EMPTY_ARRAY, nullable=False),
        sa.Column("component_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("dependency_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("imported_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("archived_by_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("archive_reason", sa.String(length=200), nullable=True),
        _id(),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sbom_documents")),
        sa.UniqueConstraint("id", "project_id", name=op.f("uq_sbom_documents_id_project_id")),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE",
                                name=op.f("fk_sbom_documents_project_id_projects")),
        sa.ForeignKeyConstraint(["asset_id", "project_id"], ["assets.id", "assets.project_id"], ondelete="SET NULL (asset_id)",
                                name=op.f("fk_sbom_documents_asset_id_project_id_assets")),
        sa.ForeignKeyConstraint(["imported_by_id"], ["users.id"], ondelete="SET NULL",
                                name=op.f("fk_sbom_documents_imported_by_id_users")),
        sa.ForeignKeyConstraint(["archived_by_id"], ["users.id"], ondelete="SET NULL",
                                name=op.f("fk_sbom_documents_archived_by_id_users")),
        _check(t, "original_format_values", "original_format IS NULL OR original_format IN ('cyclonedx', 'spdx')"),
        _check(t, "serialization_values", "serialization IS NULL OR serialization IN ('json', 'xml', 'tag_value', 'yaml')"),
        _check(t, "import_status_values", "import_status IN ('pending', 'completed', 'failed')"),
        _check(t, "validation_status_values",
               "validation_status IN ('not_validated', 'valid', 'valid_with_warnings', 'invalid')"),
        _check(t, "document_sha256_format", f"document_sha256 ~ {_SHA256}"),
        _check(t, "sizes_non_negative", "file_size >= 0 AND component_count >= 0 AND dependency_count >= 0"),
        _check(t, "document_version_positive", "document_version IS NULL OR document_version >= 1"),
        _check(t, "json_shapes", "jsonb_typeof(validation_errors) = 'array' AND jsonb_typeof(validation_warnings) = 'array' "
                                 "AND jsonb_typeof(provenance) = 'object'"),
        _check(t, "content_matches_file_size", "content IS NULL OR octet_length(content) = file_size"),
        _check(t, "failed_import_retains_no_content",
               "import_status <> 'failed' OR (content IS NULL AND component_count = 0 AND dependency_count = 0 "
               "AND validation_status IN ('not_validated', 'invalid'))"),
        _check(t, "completed_import_is_complete",
               "import_status <> 'completed' OR (content IS NOT NULL AND original_format IS NOT NULL "
               "AND serialization IS NOT NULL AND specification_version IS NOT NULL "
               "AND validation_status IN ('valid', 'valid_with_warnings'))"),
    )
    op.create_index(op.f("ix_sbom_documents_project_id"), t, ["project_id"], unique=False)
    op.create_index(op.f("ix_sbom_documents_asset_id"), t, ["asset_id"], unique=False)
    op.create_index(op.f("uq_sbom_documents_project_sha256_active"), t, ["project_id", "document_sha256"], unique=True,
                    postgresql_where=sa.text("archived_at IS NULL AND import_status <> 'failed'"))

    # ------------------------------------------------------------ sbom_components
    t = "sbom_components"
    op.create_table(
        t,
        sa.Column("sbom_document_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column("source_reference", sa.String(length=MAX_REFERENCE_BYTES), nullable=True),
        sa.Column("identity_key", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=500), nullable=False),
        sa.Column("version", sa.String(length=200), nullable=True),
        sa.Column("group_name", sa.String(length=500), nullable=True),
        sa.Column("component_type", sa.String(length=40), nullable=True),
        sa.Column("purl", sa.String(length=2000), nullable=True),
        sa.Column("cpe", sa.String(length=1000), nullable=True),
        sa.Column("supplier", sa.String(length=500), nullable=True),
        sa.Column("publisher", sa.String(length=500), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("licenses", postgresql.JSONB(astext_type=sa.Text()), server_default=_EMPTY_ARRAY, nullable=False),
        sa.Column("checksums", postgresql.JSONB(astext_type=sa.Text()), server_default=_EMPTY_ARRAY, nullable=False),
        sa.Column("external_references", postgresql.JSONB(astext_type=sa.Text()), server_default=_EMPTY_ARRAY, nullable=False),
        sa.Column("component_metadata", postgresql.JSONB(astext_type=sa.Text()), server_default=_EMPTY_OBJECT, nullable=False),
        _id(),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sbom_components")),
        sa.ForeignKeyConstraint(["sbom_document_id", "project_id"], ["sbom_documents.id", "sbom_documents.project_id"],
                                ondelete="CASCADE", name=op.f("fk_sbom_components_sbom_document_id_project_id_sbom_documents")),
        sa.UniqueConstraint("id", "sbom_document_id", name=op.f("uq_sbom_components_id_sbom_document_id")),
        sa.UniqueConstraint("sbom_document_id", "ordinal", name=op.f("uq_sbom_components_sbom_document_id_ordinal")),
        sa.UniqueConstraint("sbom_document_id", "source_reference",
                            name=op.f("uq_sbom_components_sbom_document_id_source_reference")),
        _check(t, "identity_key_format", f"identity_key ~ {_SHA256}"),
        _check(t, "name_not_blank", "btrim(name) <> ''"),
        _check(t, "ordinal_non_negative", "ordinal >= 0"),
        _check(t, "component_type_format", "component_type IS NULL OR component_type ~ '^[a-z][a-z0-9-]{0,39}$'"),
        _check(t, "purl_format", "purl IS NULL OR purl ~ '^pkg:[!-~]+$'"),
        _check(t, "source_reference_valid", f"source_reference IS NULL OR (btrim(source_reference) <> '' "
                                            f"AND octet_length(source_reference) <= {MAX_REFERENCE_BYTES})"),
        _check(t, "json_shapes", "jsonb_typeof(licenses) = 'array' AND jsonb_typeof(checksums) = 'array' "
                                 "AND jsonb_typeof(external_references) = 'array' "
                                 "AND jsonb_typeof(component_metadata) = 'object'"),
    )
    op.create_index(op.f("ix_sbom_components_project_id_identity_key"), t, ["project_id", "identity_key"], unique=False)
    op.create_index(op.f("ix_sbom_components_project_id_purl"), t, ["project_id", "purl"], unique=False,
                    postgresql_where=sa.text("purl IS NOT NULL"))

    # ------------------------------------------------------------ sbom_dependencies
    t = "sbom_dependencies"
    op.create_table(
        t,
        sa.Column("sbom_document_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_component_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("target_component_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("source_reference", sa.String(length=MAX_REFERENCE_BYTES), nullable=False),
        sa.Column("target_reference", sa.String(length=MAX_REFERENCE_BYTES), nullable=False),
        sa.Column("relationship_type", sa.String(length=64), nullable=False),
        sa.Column("resolution_status", sa.String(length=20), nullable=False),
        sa.Column("dependency_metadata", postgresql.JSONB(astext_type=sa.Text()), server_default=_EMPTY_OBJECT, nullable=False),
        _id(),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sbom_dependencies")),
        sa.ForeignKeyConstraint(["sbom_document_id", "project_id"], ["sbom_documents.id", "sbom_documents.project_id"],
                                ondelete="CASCADE", name=op.f("fk_sbom_dependencies_sbom_document_id_project_id_sbom_documents")),
        sa.ForeignKeyConstraint(["source_component_id", "sbom_document_id"],
                                ["sbom_components.id", "sbom_components.sbom_document_id"], ondelete="CASCADE",
                                name=op.f("fk_sbom_dependencies_source_component_id_sbom_components")),
        sa.ForeignKeyConstraint(["target_component_id", "sbom_document_id"],
                                ["sbom_components.id", "sbom_components.sbom_document_id"], ondelete="CASCADE",
                                name=op.f("fk_sbom_dependencies_target_component_id_sbom_components")),
        sa.UniqueConstraint("sbom_document_id", "source_reference", "target_reference", "relationship_type",
                            name=op.f("uq_sbom_dependencies_document_refs_type")),
        _check(t, "resolution_status_values",
               "resolution_status IN ('resolved', 'unresolved_target', 'unresolved_source', 'unresolved')"),
        _check(t, "resolution_matches_components",
               "(resolution_status = 'resolved' AND source_component_id IS NOT NULL AND target_component_id IS NOT NULL) OR "
               "(resolution_status = 'unresolved_target' AND source_component_id IS NOT NULL AND target_component_id IS NULL) OR "
               "(resolution_status = 'unresolved_source' AND source_component_id IS NULL AND target_component_id IS NOT NULL) OR "
               "(resolution_status = 'unresolved' AND source_component_id IS NULL AND target_component_id IS NULL)"),
        _check(t, "no_self_reference", "source_reference <> target_reference AND (source_component_id IS NULL "
                                       "OR target_component_id IS NULL OR source_component_id <> target_component_id)"),
        _check(t, "references_valid", f"btrim(source_reference) <> '' AND btrim(target_reference) <> '' "
                                      f"AND octet_length(source_reference) <= {MAX_REFERENCE_BYTES} "
                                      f"AND octet_length(target_reference) <= {MAX_REFERENCE_BYTES}"),
        _check(t, "relationship_type_format", "relationship_type ~ '^[a-z][a-z0-9_]{0,63}$'"),
        _check(t, "json_shapes", "jsonb_typeof(dependency_metadata) = 'object'"),
    )
    op.create_index(op.f("ix_sbom_dependencies_source_component_id"), t, ["source_component_id"], unique=False)
    op.create_index(op.f("ix_sbom_dependencies_target_component_id"), t, ["target_component_id"], unique=False)

    # ------------------------------------------------------------ RLS and privileges
    for table in TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {table} USING ({TENANT_PROJECT}) WITH CHECK ({TENANT_PROJECT})")
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")
        op.execute(_if_role(WORKER, f"REVOKE ALL ON {table} FROM {WORKER}"))
        # The default ACL (c3f9a7d2e5b8) gave the application role full DML;
        # narrow it to exactly what SBOM management needs.
        op.execute(_if_role(APP, f"REVOKE ALL ON {table} FROM {APP}"))
        op.execute(_if_role(APP, f"GRANT {APP_GRANTS[table]} ON {table} TO {APP}"))


def downgrade() -> None:
    # Dropping a table also drops its policies, grants and remaining constraints.
    op.drop_index(op.f("ix_sbom_dependencies_target_component_id"), table_name="sbom_dependencies")
    op.drop_index(op.f("ix_sbom_dependencies_source_component_id"), table_name="sbom_dependencies")
    op.drop_table("sbom_dependencies")
    op.drop_index(op.f("ix_sbom_components_project_id_purl"), table_name="sbom_components",
                  postgresql_where=sa.text("purl IS NOT NULL"))
    op.drop_index(op.f("ix_sbom_components_project_id_identity_key"), table_name="sbom_components")
    op.drop_table("sbom_components")
    op.drop_index(op.f("uq_sbom_documents_project_sha256_active"), table_name="sbom_documents",
                  postgresql_where=sa.text("archived_at IS NULL AND import_status <> 'failed'"))
    op.drop_index(op.f("ix_sbom_documents_asset_id"), table_name="sbom_documents")
    op.drop_index(op.f("ix_sbom_documents_project_id"), table_name="sbom_documents")
    op.drop_table("sbom_documents")
