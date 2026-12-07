"""container image scanning (Phase 3)

Revision ID: e5a7c9b1d3f4
Revises: d3f5b7c9e1a2
Create Date: 2026-12-04 14:00:00.000000

* assets: the asset_type CHECK accepts 'container_image'.
* scan_jobs / scan_profiles: the scan_module CHECK accepts 'container'.
* container_registries (organisation-level), container_image_scan_results and container_images (project-level),
  all under RLS (tenant_isolation), PUBLIC revoked.
* Privileges, least first:
  - vapt360_worker: SELECT on container_registries (registry host, auth mode, credential reference NAME) and
    SELECT, INSERT on container_image_scan_results (it records what it pulled and the SBOM it generated, in the
    transaction that completes the job). Nothing else new: no UPDATE/DELETE, no SBOM or catalogue tables.
  - vapt360_app: registries SELECT/INSERT/UPDATE/DELETE (admin routes); scan results SELECT/UPDATE (import
    bookkeeping); container_images SELECT/INSERT/UPDATE.
* One scan profile, `container-image-sbom` (module container, adapter syft-image), seeded DISABLED.

Downgrade refuses while container image assets, container scan jobs or container profiles other than the seed exist.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = 'e5a7c9b1d3f4'
down_revision: Union[str, Sequence[str], None] = 'd3f5b7c9e1a2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

APP = "vapt360_app"
WORKER = "vapt360_worker"
TENANT = ("app_current_scope() = 'tenant' AND organization_id = app_current_org() AND project_id IN "
          "(SELECT p.id FROM projects p WHERE p.organization_id = app_current_org())")
ORG = "app_current_scope() = 'tenant' AND organization_id = app_current_org()"
ASSET_TYPES_OLD = ("domain", "ip_address", "web_application", "api", "mobile_application", "network_range", "host",
                   "cloud_account", "kubernetes_cluster", "other")
ASSET_TYPES_NEW = ASSET_TYPES_OLD + ("container_image",)
MODULES_OLD = "'web', 'api', 'mobile', 'network', 'public_cloud', 'private_cloud', 'sbom'"
MODULES_NEW = MODULES_OLD + ", 'container'"
PROFILE_ID = '7b1d4a0e-0008-4f2a-9c1e-000000000008'
PROFILE = {
    'id': PROFILE_ID, 'key': 'container-image-sbom',
    'name': 'Container image - SBOM and vulnerability analysis',
    'description': ('Pulls the approved image by digest from an allowed registry (verified, size-limited), generates its '
                    'SBOM with Syft in the isolated worker, and imports it into SBOM vulnerability analysis. '
                    'Disabled by default.'),
    'module': 'container', 'scanner_adapter': 'syft-image',
    'config': {'max_duration_minutes': 30, 'platform': 'linux/amd64'},
    'is_enabled': False,
}


def _types(values: tuple[str, ...]) -> str:
    return "asset_type IN (" + ", ".join(f"'{v}'" for v in values) + ")"


def _if_role(role: str, sql: str) -> str:
    return f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN {sql}; END IF; END $$"


def _refuse_if(sql_exists: str, message: str) -> None:
    op.execute(f"DO $$ BEGIN IF EXISTS ({sql_exists}) THEN RAISE EXCEPTION '{message}'; END IF; END $$")


def _secure(table: str, policy: str, app_privs: str, worker_privs: str | None) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY tenant_isolation ON {table} USING ({policy}) WITH CHECK ({policy})")
    op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")
    for role in (APP, WORKER):
        op.execute(_if_role(role, f"REVOKE ALL ON {table} FROM {role}"))
    op.execute(_if_role(APP, f"GRANT {app_privs} ON {table} TO {APP}"))
    if worker_privs:
        op.execute(_if_role(WORKER, f"GRANT {worker_privs} ON {table} TO {WORKER}"))


def upgrade() -> None:
    op.drop_constraint(op.f("ck_assets_asset_type"), "assets", type_="check")
    op.create_check_constraint(op.f("ck_assets_asset_type"), "assets", _types(ASSET_TYPES_NEW))
    for table in ("scan_jobs", "scan_profiles"):
        op.drop_constraint(op.f(f"ck_{table}_scan_module"), table, type_="check")
        op.create_check_constraint(op.f(f"ck_{table}_scan_module"), table, f"module IN ({MODULES_NEW})")

    op.create_table(
        "container_registries",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("host", sa.String(length=260), nullable=False),
        sa.Column("auth_mode", sa.String(length=20), nullable=False),
        sa.Column("credential_ref", sa.String(length=64), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("created_by_id", sa.UUID(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("auth_mode IN ('anonymous', 'secret_ref')", name=op.f("ck_container_registries_auth_mode_values")),
        sa.CheckConstraint("(auth_mode = 'anonymous' AND credential_ref IS NULL) OR "
                           "(auth_mode = 'secret_ref' AND credential_ref IS NOT NULL "
                           "AND credential_ref ~ '^[a-z0-9][a-z0-9_-]{0,63}$')",
                           name=op.f("ck_container_registries_credential_ref_shape")),
        sa.CheckConstraint("host ~ '^[a-z0-9][a-z0-9.-]{0,252}(:[0-9]{1,5})?$'", name=op.f("ck_container_registries_host_format")),
        sa.CheckConstraint("char_length(name) BETWEEN 1 AND 100", name=op.f("ck_container_registries_name_length")),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"],
                                name=op.f("fk_container_registries_organization_id_organizations"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], name=op.f("fk_container_registries_created_by_id_users"),
                                ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_container_registries")),
        sa.UniqueConstraint("organization_id", "host", name="uq_container_registries_org_host"),
    )
    op.create_index(op.f("ix_container_registries_organization_id"), "container_registries", ["organization_id"])

    digest = "'^sha256:[0-9a-f]{64}$'"
    op.create_table(
        "container_image_scan_results",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("asset_id", sa.UUID(), nullable=False),
        sa.Column("scan_job_id", sa.UUID(), nullable=False),
        sa.Column("image_reference", sa.String(length=500), nullable=False),
        sa.Column("registry_host", sa.String(length=260), nullable=False),
        sa.Column("repository", sa.String(length=255), nullable=False),
        sa.Column("tag", sa.String(length=128), nullable=True),
        sa.Column("requested_digest", sa.String(length=71), nullable=True),
        sa.Column("resolved_digest", sa.String(length=71), nullable=False),
        sa.Column("index_digest", sa.String(length=71), nullable=True),
        sa.Column("manifest_digest", sa.String(length=71), nullable=False),
        sa.Column("config_digest", sa.String(length=71), nullable=False),
        sa.Column("manifest_media_type", sa.String(length=100), nullable=False),
        sa.Column("platform", sa.String(length=20), nullable=False),
        sa.Column("layer_count", sa.Integer(), nullable=False),
        sa.Column("compressed_bytes", sa.BigInteger(), nullable=False),
        sa.Column("uncompressed_bytes", sa.BigInteger(), nullable=False),
        sa.Column("scanner", sa.String(length=50), nullable=False),
        sa.Column("scanner_version", sa.String(length=50), nullable=True),
        sa.Column("sbom_format", sa.String(length=30), nullable=False),
        sa.Column("sbom_sha256", sa.String(length=64), nullable=False),
        sa.Column("sbom_size", sa.Integer(), nullable=False),
        sa.Column("sbom_content", sa.LargeBinary(), nullable=True),
        sa.Column("import_status", sa.String(length=20), nullable=False),
        sa.Column("import_error_code", sa.String(length=60), nullable=True),
        sa.Column("sbom_document_id", sa.UUID(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(f"resolved_digest ~ {digest} AND manifest_digest ~ {digest} AND config_digest ~ {digest}",
                           name=op.f("ck_container_image_scan_results_digest_formats")),
        sa.CheckConstraint(f"requested_digest IS NULL OR requested_digest ~ {digest}",
                           name=op.f("ck_container_image_scan_results_requested_digest_format")),
        sa.CheckConstraint("requested_digest IS NULL OR requested_digest = resolved_digest",
                           name=op.f("ck_container_image_scan_results_pinned_digest_verified")),
        sa.CheckConstraint(f"index_digest IS NULL OR index_digest ~ {digest}",
                           name=op.f("ck_container_image_scan_results_index_digest_format")),
        sa.CheckConstraint("platform IN ('linux/amd64', 'linux/arm64')", name=op.f("ck_container_image_scan_results_platform_values")),
        sa.CheckConstraint("import_status IN ('pending', 'imported', 'failed')",
                           name=op.f("ck_container_image_scan_results_import_status_values")),
        sa.CheckConstraint("sbom_sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_container_image_scan_results_sbom_sha256_format")),
        sa.CheckConstraint("sbom_content IS NULL OR octet_length(sbom_content) = sbom_size",
                           name=op.f("ck_container_image_scan_results_sbom_content_matches_size")),
        sa.CheckConstraint("import_status <> 'pending' OR sbom_content IS NOT NULL",
                           name=op.f("ck_container_image_scan_results_pending_keeps_content")),
        sa.CheckConstraint("import_status <> 'imported' OR (sbom_document_id IS NOT NULL AND sbom_content IS NULL)",
                           name=op.f("ck_container_image_scan_results_imported_is_linked")),
        sa.CheckConstraint("import_error_code IS NULL OR import_error_code ~ '^[a-z0-9_]{1,60}$'",
                           name=op.f("ck_container_image_scan_results_import_error_code_format")),
        sa.CheckConstraint("layer_count >= 1 AND compressed_bytes >= 0 AND uncompressed_bytes >= 0 AND sbom_size > 0",
                           name=op.f("ck_container_image_scan_results_sizes_valid")),
        sa.ForeignKeyConstraint(["asset_id", "project_id"], ["assets.id", "assets.project_id"],
                                name="fk_container_image_scan_results_asset_project", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"],
                                name=op.f("fk_container_image_scan_results_organization_id_organizations"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"],
                                name=op.f("fk_container_image_scan_results_scan_job_id_scan_jobs"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["sbom_document_id"], ["sbom_documents.id"],
                                name=op.f("fk_container_image_scan_results_sbom_document_id_sbom_documents"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_container_image_scan_results")),
        sa.UniqueConstraint("scan_job_id", name="uq_container_image_scan_results_scan_job_id"),
    )
    op.create_index(op.f("ix_container_image_scan_results_organization_id"), "container_image_scan_results", ["organization_id"])
    op.create_index(op.f("ix_container_image_scan_results_project_id"), "container_image_scan_results", ["project_id"])
    op.create_index("ix_container_image_scan_results_asset_created", "container_image_scan_results", ["asset_id", "created_at"])

    op.create_table(
        "container_images",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("asset_id", sa.UUID(), nullable=False),
        sa.Column("registry_host", sa.String(length=260), nullable=False),
        sa.Column("repository", sa.String(length=255), nullable=False),
        sa.Column("tag", sa.String(length=128), nullable=True),
        sa.Column("digest", sa.String(length=71), nullable=False),
        sa.Column("platform", sa.String(length=20), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_scan_result_id", sa.UUID(), nullable=True),
        sa.Column("sbom_document_id", sa.UUID(), nullable=True),
        sa.Column("component_count", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(f"digest ~ {digest}", name=op.f("ck_container_images_digest_format")),
        sa.CheckConstraint("platform IN ('linux/amd64', 'linux/arm64')", name=op.f("ck_container_images_platform_values")),
        sa.ForeignKeyConstraint(["asset_id", "project_id"], ["assets.id", "assets.project_id"],
                                name="fk_container_images_asset_project", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"],
                                name=op.f("fk_container_images_organization_id_organizations"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["last_scan_result_id"], ["container_image_scan_results.id"],
                                name="fk_container_images_last_scan_result", ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["sbom_document_id"], ["sbom_documents.id"],
                                name=op.f("fk_container_images_sbom_document_id_sbom_documents"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_container_images")),
        sa.UniqueConstraint("asset_id", "digest", "platform", name="uq_container_images_asset_digest_platform"),
    )
    op.create_index(op.f("ix_container_images_organization_id"), "container_images", ["organization_id"])
    op.create_index(op.f("ix_container_images_project_id"), "container_images", ["project_id"])

    _secure("container_registries", ORG, "SELECT, INSERT, UPDATE, DELETE", "SELECT")
    _secure("container_image_scan_results", TENANT, "SELECT, UPDATE", "SELECT, INSERT")
    _secure("container_images", TENANT, "SELECT, INSERT, UPDATE", None)

    scan_profiles = sa.table(
        'scan_profiles',
        sa.column('id', sa.UUID()), sa.column('key', sa.String()), sa.column('name', sa.String()),
        sa.column('description', sa.Text()), sa.column('module', sa.String()), sa.column('scanner_adapter', sa.String()),
        sa.column('config', postgresql.JSONB()), sa.column('is_enabled', sa.Boolean()),
    )
    op.bulk_insert(scan_profiles, [PROFILE])


def downgrade() -> None:
    _refuse_if("SELECT 1 FROM assets WHERE asset_type = 'container_image'",
               "downgrade refused: container_image assets exist")
    _refuse_if("SELECT 1 FROM scan_jobs WHERE module = 'container'", "downgrade refused: container scan jobs exist")
    _refuse_if(f"SELECT 1 FROM scan_profiles WHERE module = 'container' AND id <> '{PROFILE_ID}'",
               "downgrade refused: container scan profiles other than the seed exist")
    op.execute(sa.text("DELETE FROM scan_profiles WHERE id = CAST(:id AS uuid)").bindparams(id=PROFILE_ID))
    op.drop_table("container_images")
    op.drop_table("container_image_scan_results")
    op.drop_table("container_registries")
    for table in ("scan_jobs", "scan_profiles"):
        op.drop_constraint(op.f(f"ck_{table}_scan_module"), table, type_="check")
        op.create_check_constraint(op.f(f"ck_{table}_scan_module"), table, f"module IN ({MODULES_OLD})")
    op.drop_constraint(op.f("ck_assets_asset_type"), "assets", type_="check")
    op.create_check_constraint(op.f("ck_assets_asset_type"), "assets", _types(ASSET_TYPES_OLD))
