"""SBOM Management data model (Phase 1, checkpoint 2; migration a7c9e2f4b6d8).

Three project-owned tables, independent of the finding tables:

    projects ─< sbom_documents ─< sbom_components
                     │       └──< sbom_dependencies >── sbom_components (source, target)
                     └── assets (optional, same project)

Ownership is enforced by the database, not only by the services:

* sbom_documents.(asset_id, project_id) -> assets(id, project_id): a linked
  asset is always in the document's project. Deleting the asset clears only
  `asset_id` (PostgreSQL `ON DELETE SET NULL (asset_id)`); the document stays
  in its project, so asset deletion keeps its current behaviour.
* sbom_components / sbom_dependencies.(sbom_document_id, project_id) ->
  sbom_documents(id, project_id): child rows carry their document's project.
* sbom_dependencies.(source|target_component_id, sbom_document_id) ->
  sbom_components(id, sbom_document_id): both ends are components of the
  SAME document, so a relationship can never point into another document,
  project or tenant, whatever UUID is supplied.

Row-level security (tenant scope of the project's organisation only), the
application-role grants and the absence of any worker privilege are set by
the migration; see docs/security.md.

Storage: the uploaded bytes are kept in `sbom_documents.content` (deferred
BYTEA, never loaded by listings), as `mobile_artifacts` does, ONLY for
documents that were imported; a failed import keeps its metadata and errors
but never the raw file (CHECK constraints below).

Nothing here parses, validates or uploads anything: those are later
checkpoints. No global component table exists; the project inventory is
derived from these rows.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    BigInteger, CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Index, Integer, LargeBinary, String, Text,
    UniqueConstraint, func, text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, deferred, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.asset import Asset
    from app.models.project import Project
    from app.models.user import User

# Vocabularies (validated by CHECK constraints; services use these constants).
SBOM_FORMATS = ("cyclonedx", "spdx")
SBOM_SERIALIZATIONS = ("json", "xml", "tag_value", "yaml")
IMPORT_STATUSES = ("pending", "completed", "failed")
VALIDATION_STATUSES = ("not_validated", "valid", "valid_with_warnings", "invalid")
RESOLUTION_STATUSES = ("resolved", "unresolved_target", "unresolved_source", "unresolved")

# Source references (CycloneDX bom-ref, SPDX SPDXID, raw dependency refs) are
# capped in BYTES so the unique indexes that contain them stay far below the
# btree entry limit (~2700 bytes) for any input.
MAX_REFERENCE_BYTES = 1000

_SHA256 = "'^[0-9a-f]{64}$'"
_EMPTY_ARRAY = text("'[]'::jsonb")
_EMPTY_OBJECT = text("'{}'::jsonb")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class SbomDocument(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One uploaded SBOM document and its ingestion result."""

    __tablename__ = "sbom_documents"
    __table_args__ = (
        # Target of the children's composite foreign keys.
        UniqueConstraint("id", "project_id", name="uq_sbom_documents_id_project_id"),
        ForeignKeyConstraint(
            ["asset_id", "project_id"], ["assets.id", "assets.project_id"],
            name="fk_sbom_documents_asset_id_project_id_assets", ondelete="SET NULL (asset_id)",
        ),
        # The same bytes are imported once per project while active; failed and
        # archived attempts never block a new import.
        Index("uq_sbom_documents_project_sha256_active", "project_id", "document_sha256", unique=True,
              postgresql_where=text("archived_at IS NULL AND import_status <> 'failed'")),
        CheckConstraint(f"original_format IS NULL OR {_in('original_format', SBOM_FORMATS)}", name="original_format_values"),
        CheckConstraint(f"serialization IS NULL OR {_in('serialization', SBOM_SERIALIZATIONS)}", name="serialization_values"),
        CheckConstraint(_in("import_status", IMPORT_STATUSES), name="import_status_values"),
        CheckConstraint(_in("validation_status", VALIDATION_STATUSES), name="validation_status_values"),
        CheckConstraint(f"document_sha256 ~ {_SHA256}", name="document_sha256_format"),
        CheckConstraint("file_size >= 0 AND component_count >= 0 AND dependency_count >= 0", name="sizes_non_negative"),
        CheckConstraint("document_version IS NULL OR document_version >= 1", name="document_version_positive"),
        CheckConstraint("jsonb_typeof(validation_errors) = 'array' AND jsonb_typeof(validation_warnings) = 'array' "
                        "AND jsonb_typeof(provenance) = 'object'", name="json_shapes"),
        CheckConstraint("content IS NULL OR octet_length(content) = file_size", name="content_matches_file_size"),
        # Failed imports keep metadata and errors, never the raw file or rows.
        CheckConstraint("import_status <> 'failed' OR (content IS NULL AND component_count = 0 AND dependency_count = 0 "
                        "AND validation_status IN ('not_validated', 'invalid'))", name="failed_import_retains_no_content"),
        # A completed import always has its original bytes and identified format.
        CheckConstraint("import_status <> 'completed' OR (content IS NOT NULL AND original_format IS NOT NULL "
                        "AND serialization IS NOT NULL AND specification_version IS NOT NULL "
                        "AND validation_status IN ('valid', 'valid_with_warnings'))", name="completed_import_is_complete"),
    )

    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Optional; constrained to the same project by the composite FK above.
    asset_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), index=True)
    imported_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )

    # --- the upload (display label only; never used as a path) ---------------
    file_name: Mapped[str] = mapped_column(String(200), nullable=False)
    media_type: Mapped[str | None] = mapped_column(String(255))            # Content-Type as declared
    file_size: Mapped[int] = mapped_column(BigInteger, nullable=False)     # bytes as submitted
    document_sha256: Mapped[str] = mapped_column(String(64), nullable=False)   # of the bytes as submitted
    # Original bytes: completed imports only (deferred: never loaded by listings).
    content: Mapped[bytes | None] = deferred(mapped_column(LargeBinary))

    # --- what the document is (NULL when the import failed before detection) --
    original_format: Mapped[str | None] = mapped_column(String(20))        # cyclonedx | spdx
    serialization: Mapped[str | None] = mapped_column(String(20))          # json | xml | tag_value | yaml
    specification_version: Mapped[str | None] = mapped_column(String(20))  # e.g. "1.6", "2.3"
    document_name: Mapped[str | None] = mapped_column(String(500))
    document_serial_number: Mapped[str | None] = mapped_column(String(255))   # CycloneDX serialNumber
    document_namespace: Mapped[str | None] = mapped_column(String(2000))      # SPDX documentNamespace
    document_version: Mapped[int | None] = mapped_column(Integer)             # CycloneDX version
    source_created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))   # creation time in the document
    # Authors, tools, supplier, manufacturer, data licence, primary component...
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict, server_default=_EMPTY_OBJECT)

    # --- ingestion result -----------------------------------------------------
    import_status: Mapped[str] = mapped_column(String(20), nullable=False)
    validation_status: Mapped[str] = mapped_column(String(20), nullable=False)
    validation_errors: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list, server_default=_EMPTY_ARRAY)
    validation_warnings: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list, server_default=_EMPTY_ARRAY)
    component_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    dependency_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    # --- lifecycle (archival like api_specifications; rows are not edited) ----
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    archived_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    archive_reason: Mapped[str | None] = mapped_column(String(200))

    project: Mapped["Project"] = relationship()
    # Pinned to asset_id only: project_id belongs to the project relationship.
    asset: Mapped["Asset | None"] = relationship(primaryjoin="SbomDocument.asset_id == Asset.id",
                                                 foreign_keys="SbomDocument.asset_id")
    imported_by: Mapped["User | None"] = relationship(foreign_keys=[imported_by_id])
    archived_by: Mapped["User | None"] = relationship(foreign_keys=[archived_by_id])
    components: Mapped[list["SbomComponent"]] = relationship(
        back_populates="document", cascade="all, delete-orphan", passive_deletes=True,
        order_by="SbomComponent.ordinal",
    )
    dependencies: Mapped[list["SbomDependency"]] = relationship(
        back_populates="document", cascade="all, delete-orphan", passive_deletes=True,
        primaryjoin="SbomDocument.id == SbomDependency.sbom_document_id",
        foreign_keys="SbomDependency.sbom_document_id",
    )

    @property
    def is_active(self) -> bool:
        return self.archived_at is None

    def __repr__(self) -> str:
        return f"<SbomDocument {self.file_name} {self.import_status}>"


class SbomComponent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A component extracted from one SBOM document (immutable after import)."""

    __tablename__ = "sbom_components"
    __table_args__ = (
        ForeignKeyConstraint(
            ["sbom_document_id", "project_id"], ["sbom_documents.id", "sbom_documents.project_id"],
            name="fk_sbom_components_sbom_document_id_project_id_sbom_documents", ondelete="CASCADE",
        ),
        # Target of the dependencies' composite foreign keys (same document).
        UniqueConstraint("id", "sbom_document_id", name="uq_sbom_components_id_sbom_document_id"),
        # Deterministic order and duplicate handling: one row per position in
        # the source document; a source reference occurs once per document
        # (several components without a reference are allowed: NULLs are distinct).
        UniqueConstraint("sbom_document_id", "ordinal", name="uq_sbom_components_sbom_document_id_ordinal"),
        UniqueConstraint("sbom_document_id", "source_reference", name="uq_sbom_components_sbom_document_id_source_reference"),
        Index("ix_sbom_components_project_id_identity_key", "project_id", "identity_key"),
        Index("ix_sbom_components_project_id_purl", "project_id", "purl", postgresql_where=text("purl IS NOT NULL")),
        CheckConstraint(f"identity_key ~ {_SHA256}", name="identity_key_format"),
        CheckConstraint("btrim(name) <> ''", name="name_not_blank"),
        CheckConstraint("ordinal >= 0", name="ordinal_non_negative"),
        CheckConstraint("component_type IS NULL OR component_type ~ '^[a-z][a-z0-9-]{0,39}$'", name="component_type_format"),
        # A purl is printable ASCII by specification (non-ASCII is percent-encoded).
        CheckConstraint("purl IS NULL OR purl ~ '^pkg:[!-~]+$'", name="purl_format"),
        CheckConstraint(f"source_reference IS NULL OR (btrim(source_reference) <> '' "
                        f"AND octet_length(source_reference) <= {MAX_REFERENCE_BYTES})", name="source_reference_valid"),
        CheckConstraint("jsonb_typeof(licenses) = 'array' AND jsonb_typeof(checksums) = 'array' "
                        "AND jsonb_typeof(external_references) = 'array' AND jsonb_typeof(component_metadata) = 'object'",
                        name="json_shapes"),
    )

    sbom_document_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    # Denormalised from the document (enforced by the composite FK) for RLS and inventory queries.
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    # Position in the source document (0-based): the deterministic order.
    ordinal: Mapped[int] = mapped_column(Integer, nullable=False)
    # CycloneDX bom-ref / SPDX SPDXID, exactly as in the document; NULL when absent (never invented).
    source_reference: Mapped[str | None] = mapped_column(String(MAX_REFERENCE_BYTES))
    # SHA-256 (hex) of the normalised identity (purl when present, else type/group/name/version),
    # computed by the ingestion service; groups the same component across documents.
    identity_key: Mapped[str] = mapped_column(String(64), nullable=False)

    name: Mapped[str] = mapped_column(String(500), nullable=False)
    version: Mapped[str | None] = mapped_column(String(200))
    group_name: Mapped[str | None] = mapped_column(String(500))       # CycloneDX group / namespace
    component_type: Mapped[str | None] = mapped_column(String(40))    # normalised: library, application, ...
    purl: Mapped[str | None] = mapped_column(String(2000))
    cpe: Mapped[str | None] = mapped_column(String(1000))             # first CPE; others stay in external_references
    supplier: Mapped[str | None] = mapped_column(String(500))
    publisher: Mapped[str | None] = mapped_column(String(500))
    description: Mapped[str | None] = mapped_column(Text)
    licenses: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list, server_default=_EMPTY_ARRAY)
    checksums: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list, server_default=_EMPTY_ARRAY)
    external_references: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list, server_default=_EMPTY_ARRAY)
    component_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict, server_default=_EMPTY_OBJECT)

    document: Mapped[SbomDocument] = relationship(back_populates="components")

    def __repr__(self) -> str:
        return f"<SbomComponent {self.name} {self.version or '-'}>"


class SbomDependency(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A relationship between two components of one document, kept even when
    an end cannot be resolved (the raw references are always stored)."""

    __tablename__ = "sbom_dependencies"
    __table_args__ = (
        ForeignKeyConstraint(
            ["sbom_document_id", "project_id"], ["sbom_documents.id", "sbom_documents.project_id"],
            name="fk_sbom_dependencies_sbom_document_id_project_id_sbom_documents", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["source_component_id", "sbom_document_id"], ["sbom_components.id", "sbom_components.sbom_document_id"],
            name="fk_sbom_dependencies_source_component_id_sbom_components", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["target_component_id", "sbom_document_id"], ["sbom_components.id", "sbom_components.sbom_document_id"],
            name="fk_sbom_dependencies_target_component_id_sbom_components", ondelete="CASCADE",
        ),
        # One row per (document, source, target, type): deterministic, no duplicates.
        UniqueConstraint("sbom_document_id", "source_reference", "target_reference", "relationship_type",
                         name="uq_sbom_dependencies_document_refs_type"),
        Index("ix_sbom_dependencies_source_component_id", "source_component_id"),
        Index("ix_sbom_dependencies_target_component_id", "target_component_id"),
        CheckConstraint(_in("resolution_status", RESOLUTION_STATUSES), name="resolution_status_values"),
        CheckConstraint(
            "(resolution_status = 'resolved' AND source_component_id IS NOT NULL AND target_component_id IS NOT NULL) OR "
            "(resolution_status = 'unresolved_target' AND source_component_id IS NOT NULL AND target_component_id IS NULL) OR "
            "(resolution_status = 'unresolved_source' AND source_component_id IS NULL AND target_component_id IS NOT NULL) OR "
            "(resolution_status = 'unresolved' AND source_component_id IS NULL AND target_component_id IS NULL)",
            name="resolution_matches_components"),
        CheckConstraint("source_reference <> target_reference AND (source_component_id IS NULL "
                        "OR target_component_id IS NULL OR source_component_id <> target_component_id)",
                        name="no_self_reference"),
        CheckConstraint(f"btrim(source_reference) <> '' AND btrim(target_reference) <> '' "
                        f"AND octet_length(source_reference) <= {MAX_REFERENCE_BYTES} "
                        f"AND octet_length(target_reference) <= {MAX_REFERENCE_BYTES}", name="references_valid"),
        CheckConstraint("relationship_type ~ '^[a-z][a-z0-9_]{0,63}$'", name="relationship_type_format"),
        CheckConstraint("jsonb_typeof(dependency_metadata) = 'object'", name="json_shapes"),
    )

    sbom_document_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    # NULL when the reference does not match a component of the document
    # (e.g. an SPDX DocumentRef or a dangling CycloneDX ref).
    source_component_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    target_component_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    source_reference: Mapped[str] = mapped_column(String(MAX_REFERENCE_BYTES), nullable=False)
    target_reference: Mapped[str] = mapped_column(String(MAX_REFERENCE_BYTES), nullable=False)
    # Normalised lowercase: depends_on, contains, dev_dependency_of, ...
    relationship_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resolution_status: Mapped[str] = mapped_column(String(20), nullable=False)
    dependency_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict, server_default=_EMPTY_OBJECT)

    # Each relationship is pinned to the one column it owns (sbom_document_id
    # is shared by three composite keys), like Asset.scan_jobs.
    document: Mapped[SbomDocument] = relationship(
        back_populates="dependencies", primaryjoin="SbomDependency.sbom_document_id == SbomDocument.id",
        foreign_keys="SbomDependency.sbom_document_id",
    )
    source_component: Mapped[SbomComponent | None] = relationship(
        primaryjoin="SbomDependency.source_component_id == SbomComponent.id",
        foreign_keys="SbomDependency.source_component_id",
    )
    target_component: Mapped[SbomComponent | None] = relationship(
        primaryjoin="SbomDependency.target_component_id == SbomComponent.id",
        foreign_keys="SbomDependency.target_component_id",
    )

    def __repr__(self) -> str:
        return f"<SbomDependency {self.source_reference} {self.relationship_type} {self.target_reference}>"
