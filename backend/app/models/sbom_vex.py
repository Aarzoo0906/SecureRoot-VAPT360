"""VEX documents, statements, correlations and analyst decisions (Phase 2B).

Tenant data: every table carries organization_id and project_id, and PostgreSQL row-level security
(migration a4c6e8f0b2d1, policy `tenant_isolation`) restricts every row to the caller's organisation AND to
a project of that organisation. Child rows reference their parent through composite (id, project_id) keys,
so a statement, correlation, decision or history entry can never point into another project.

* vex_documents            one row per upload attempt: the original bytes (completed imports only), SHA-256,
                           detected format/version, source metadata, provenance (always "unverified": no
                           signature verification exists), lifecycle (active / superseded / withdrawn) and
                           validation errors of rejected uploads.
* vex_statements           one row per (statement, product) of a completed document: the vulnerability as
                           stated, its canonical id, the product identifiers, the normalised status and
                           justification plus the source terms, statements and a bounded copy of the original.
* vex_statement_components the SBOM component versions (identity keys) a statement was correlated with by
                           exact PURL or CPE identity (never by name similarity).
* vex_decisions            the analyst's current decision for one (vulnerability, component) in a project.
* vex_decision_events      append-only history of every decision change (the application role cannot UPDATE
                           or DELETE it).
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger, CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Index, Integer, LargeBinary, String, Text,
    UniqueConstraint, func, text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

VEX_FORMATS = ("cyclonedx", "openvex")
# queued/processing: asynchronous import (Phase 2 completion, workstream F) - the uploaded bytes are held in
# `content` until the background parse finishes; a failed import keeps no content.
IMPORT_STATUSES = ("queued", "processing", "completed", "failed")
PENDING_IMPORT_STATUSES = ("queued", "processing")
LIFECYCLE_STATUSES = ("active", "superseded", "withdrawn")
VEX_STATUSES = ("affected", "not_affected", "fixed", "under_investigation")
JUSTIFICATIONS = (
    # OpenVEX v0.2.0 / CISA "Minimum Requirements for VEX" vocabulary
    "component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist",
    # CycloneDX impactAnalysisJustification values without an OpenVEX equivalent (kept as stated)
    "requires_configuration", "requires_dependency", "requires_environment", "protected_by_compiler",
    "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control",
)
VULNERABILITY_RESOLUTIONS = ("catalogue", "identifier", "not_in_catalogue", "ambiguous")
CORRELATION_STATUSES = ("resolved", "unresolved", "ambiguous", "not_in_project")
MATCH_METHODS = ("purl", "cpe")
DECISION_STATES = ("decided", "reopened")
STATEMENT_VERDICTS = ("accepted", "rejected")
DECISION_ACTIONS = ("created", "updated", "reopened")
MAX_SOURCE_STATEMENT_BYTES = 16384
MAX_CONTENT_BYTES = 5 * 1024 * 1024
_SHA256 = "'^[0-9a-f]{64}$'"
_CODE = "'^[a-z0-9_]{1,60}$'"
_VULN_ID = "'^[A-Za-z0-9:_.-]{1,100}$'"
_EMPTY_ARRAY = text("'[]'::jsonb")
_EMPTY_OBJECT = text("'{}'::jsonb")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class VexDocument(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "vex_documents"
    __table_args__ = (
        UniqueConstraint("id", "project_id", name="uq_vex_documents_id_project_id"),
        ForeignKeyConstraint(["superseded_by_id", "project_id"], ["vex_documents.id", "vex_documents.project_id"],
                             name="fk_vex_documents_superseded_by_project", ondelete="SET NULL (superseded_by_id)"),
        CheckConstraint(f"document_sha256 ~ {_SHA256}", name="sha256_format"),
        CheckConstraint(_in("import_status", IMPORT_STATUSES), name="import_status_values"),
        CheckConstraint(f"format IS NULL OR {_in('format', VEX_FORMATS)}", name="format_values"),
        CheckConstraint(_in("lifecycle_status", LIFECYCLE_STATUSES), name="lifecycle_values"),
        CheckConstraint("provenance = 'unverified'", name="provenance_values"),
        CheckConstraint("import_status <> 'completed' OR (format IS NOT NULL AND content IS NOT NULL)", name="completed_has_content"),
        CheckConstraint("import_status IN ('queued', 'processing', 'completed') OR content IS NULL", name="failed_keeps_no_content"),
        CheckConstraint("error_code IS NULL OR error_code ~ '^[a-z0-9_]{1,60}$'", name="error_code_format"),
        ForeignKeyConstraint(["reimport_of_id", "project_id"], ["vex_documents.id", "vex_documents.project_id"],
                             name="fk_vex_documents_reimport_of_project", ondelete="SET NULL (reimport_of_id)"),
        CheckConstraint("(lifecycle_status = 'withdrawn') = (withdrawn_at IS NOT NULL)", name="withdrawn_at_matches"),
        CheckConstraint(f"file_size >= 0 AND file_size <= {MAX_CONTENT_BYTES} AND statement_count >= 0", name="sizes_bounded"),
        CheckConstraint("jsonb_typeof(validation_errors) = 'array' AND jsonb_typeof(validation_warnings) = 'array'", name="issues_are_arrays"),
        # One live copy of the same bytes per project: queued, processing or completed, unless withdrawn. A withdrawn
        # document's bytes may be imported again as a NEW document (explicit re-import, workstream H).
        Index("uq_vex_documents_project_sha256_live", "project_id", "document_sha256", unique=True,
              postgresql_where=text("import_status IN ('queued', 'processing', 'completed') AND lifecycle_status <> 'withdrawn'")),
        Index("ix_vex_documents_project_imported", "project_id", "created_at"),
        Index("ix_vex_documents_project_source_id", "project_id", "source_document_id"),
        Index("ix_vex_documents_organization_id", "organization_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    uploaded_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    media_type: Mapped[str | None] = mapped_column(String(100))
    file_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    document_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    import_status: Mapped[str] = mapped_column(String(12), nullable=False)
    format: Mapped[str | None] = mapped_column(String(12))
    spec_version: Mapped[str | None] = mapped_column(String(20))
    source_document_id: Mapped[str | None] = mapped_column(String(500))     # CycloneDX serialNumber / OpenVEX @id
    source_version: Mapped[int | None] = mapped_column(Integer)
    author: Mapped[str | None] = mapped_column(String(500))                 # as stated, never verified
    author_role: Mapped[str | None] = mapped_column(String(200))
    publisher: Mapped[str | None] = mapped_column(String(500))
    issued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    source_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    provenance: Mapped[str] = mapped_column(String(12), nullable=False, server_default="unverified")
    lifecycle_status: Mapped[str] = mapped_column(String(12), nullable=False, server_default="active")
    superseded_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    withdrawn_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    withdrawn_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    withdrawal_reason: Mapped[str | None] = mapped_column(String(500))
    statement_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    correlated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    validation_errors: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=_EMPTY_ARRAY)
    validation_warnings: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=_EMPTY_ARRAY)
    # Asynchronous import (workstream F) and explicit re-import of withdrawn bytes (workstream H).
    processing_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    processing_finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_code: Mapped[str | None] = mapped_column(String(60))
    reimport_of_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    # Deferred: never loaded with the row. Statement queries join documents, and loading up to 5 MiB per joined row
    # exhausted memory at 5,000 statements (found by the Phase 2B performance run, 2026-12-02).
    content: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)


class VexStatement(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "vex_statements"
    __table_args__ = (
        UniqueConstraint("id", "project_id", name="uq_vex_statements_id_project_id"),
        UniqueConstraint("document_id", "ordinal", name="uq_vex_statements_document_ordinal"),
        ForeignKeyConstraint(["document_id", "project_id"], ["vex_documents.id", "vex_documents.project_id"],
                             name="fk_vex_statements_document_project", ondelete="CASCADE"),
        CheckConstraint(_in("status", VEX_STATUSES), name="status_values"),
        CheckConstraint(f"justification IS NULL OR {_in('justification', JUSTIFICATIONS)}", name="justification_values"),
        CheckConstraint(_in("vulnerability_resolution", VULNERABILITY_RESOLUTIONS), name="vulnerability_resolution_values"),
        CheckConstraint(_in("correlation_status", CORRELATION_STATUSES), name="correlation_values"),
        CheckConstraint(f"correlation_reason IS NULL OR correlation_reason ~ {_CODE}", name="correlation_reason_format"),
        CheckConstraint(f"vulnerability_id ~ {_VULN_ID} AND canonical_id ~ {_VULN_ID}", name="vulnerability_id_format"),
        CheckConstraint("ordinal >= 0", name="ordinal_non_negative"),
        CheckConstraint(f"octet_length(source_statement::text) <= {MAX_SOURCE_STATEMENT_BYTES}", name="source_bounded"),
        CheckConstraint("jsonb_typeof(vulnerability_aliases) = 'array' AND jsonb_typeof(responses) = 'array'", name="lists_are_arrays"),
        Index("ix_vex_statements_project_canonical", "project_id", "canonical_id"),
        Index("ix_vex_statements_document_id", "document_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE", name="fk_vex_statements_organization"), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    document_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    ordinal: Mapped[int] = mapped_column(Integer, nullable=False)
    vulnerability_id: Mapped[str] = mapped_column(String(100), nullable=False)
    vulnerability_aliases: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=_EMPTY_ARRAY)
    canonical_id: Mapped[str] = mapped_column(String(100), nullable=False)
    vulnerability_resolution: Mapped[str] = mapped_column(String(20), nullable=False)
    product_ref: Mapped[str] = mapped_column(String(2000), nullable=False)
    product_purl: Mapped[str | None] = mapped_column(String(2000))
    product_cpe: Mapped[str | None] = mapped_column(String(1000))
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    status_source: Mapped[str] = mapped_column(String(40), nullable=False)          # the term as stated
    justification: Mapped[str | None] = mapped_column(String(60))
    justification_source: Mapped[str | None] = mapped_column(String(80))
    impact_statement: Mapped[str | None] = mapped_column(Text)
    action_statement: Mapped[str | None] = mapped_column(Text)
    detail: Mapped[str | None] = mapped_column(Text)
    responses: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=_EMPTY_ARRAY)
    statement_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    correlation_status: Mapped[str] = mapped_column(String(16), nullable=False)
    correlation_reason: Mapped[str | None] = mapped_column(String(60))
    # Deferred like vex_documents.content: only the single-statement detail reads it.
    source_statement: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=_EMPTY_OBJECT, deferred=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class VexStatementComponent(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "vex_statement_components"
    __table_args__ = (
        UniqueConstraint("statement_id", "identity_key", name="uq_vex_statement_components_statement_identity"),
        ForeignKeyConstraint(["statement_id", "project_id"], ["vex_statements.id", "vex_statements.project_id"],
                             name="fk_vex_statement_components_statement_project", ondelete="CASCADE"),
        CheckConstraint(f"identity_key ~ {_SHA256}", name="identity_key_format"),
        CheckConstraint(_in("match_method", MATCH_METHODS), name="match_method_values"),
        Index("ix_vex_statement_components_project_identity", "project_id", "identity_key"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE", name="fk_vex_statement_components_organization"),
        nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    statement_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    identity_key: Mapped[str] = mapped_column(String(64), nullable=False)
    match_method: Mapped[str] = mapped_column(String(8), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class VexDecision(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "vex_decisions"
    __table_args__ = (
        UniqueConstraint("id", "project_id", name="uq_vex_decisions_id_project_id"),
        UniqueConstraint("project_id", "canonical_id", "identity_key", name="uq_vex_decisions_project_vulnerability_component"),
        ForeignKeyConstraint(["statement_id", "project_id"], ["vex_statements.id", "vex_statements.project_id"],
                             name="fk_vex_decisions_statement_project", ondelete="SET NULL (statement_id)"),
        CheckConstraint(_in("status", VEX_STATUSES), name="status_values"),
        CheckConstraint(f"justification IS NULL OR {_in('justification', JUSTIFICATIONS)}", name="justification_values"),
        CheckConstraint(_in("state", DECISION_STATES), name="state_values"),
        CheckConstraint(f"statement_verdict IS NULL OR {_in('statement_verdict', STATEMENT_VERDICTS)}", name="verdict_values"),
        CheckConstraint(f"identity_key ~ {_SHA256} AND canonical_id ~ {_VULN_ID}", name="key_formats"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint("jsonb_typeof(evidence_refs) = 'array'", name="evidence_is_array"),
        CheckConstraint("evidence_digest IS NULL OR evidence_digest ~ '^[0-9a-f]{32}$'", name="evidence_digest_format"),
        Index("ix_vex_decisions_organization_id", "organization_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    canonical_id: Mapped[str] = mapped_column(String(100), nullable=False)
    identity_key: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    justification: Mapped[str | None] = mapped_column(String(60))
    state: Mapped[str] = mapped_column(String(12), nullable=False)
    comment: Mapped[str | None] = mapped_column(Text)
    evidence_refs: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=_EMPTY_ARRAY)
    remediation: Mapped[str | None] = mapped_column(Text)
    statement_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    statement_verdict: Mapped[str | None] = mapped_column(String(10))
    decided_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    version: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    # Stale-decision accuracy (workstream E): digest of the pair's automated match evidence when the analyst decided
    # (reconciliation.evidence_digest). NULL for decisions recorded before migration b6d8f0a2c4e6: those keep the
    # earlier, broader rule (any later completed analysis makes them stale).
    evidence_digest: Mapped[str | None] = mapped_column(String(32))


class VexDecisionEvent(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "vex_decision_events"
    __table_args__ = (
        UniqueConstraint("decision_id", "version", name="uq_vex_decision_events_decision_version"),
        ForeignKeyConstraint(["decision_id", "project_id"], ["vex_decisions.id", "vex_decisions.project_id"],
                             name="fk_vex_decision_events_decision_project", ondelete="CASCADE"),
        CheckConstraint(_in("action", DECISION_ACTIONS), name="action_values"),
        CheckConstraint(_in("status", VEX_STATUSES), name="status_values"),
        CheckConstraint(_in("state", DECISION_STATES), name="state_values"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint("jsonb_typeof(evidence_refs) = 'array'", name="evidence_is_array"),
        Index("ix_vex_decision_events_project_id", "project_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE", name="fk_vex_decision_events_organization"),
        nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    decision_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    action: Mapped[str] = mapped_column(String(10), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    justification: Mapped[str | None] = mapped_column(String(60))
    state: Mapped[str] = mapped_column(String(12), nullable=False)
    comment: Mapped[str | None] = mapped_column(Text)
    evidence_refs: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=_EMPTY_ARRAY)
    remediation: Mapped[str | None] = mapped_column(Text)
    statement_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))       # snapshot, no FK (history survives)
    statement_verdict: Mapped[str | None] = mapped_column(String(10))
    evidence_digest: Mapped[str | None] = mapped_column(String(32))                    # snapshot (workstream E)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
