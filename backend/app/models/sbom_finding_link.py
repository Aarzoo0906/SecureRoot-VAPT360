"""Links between SBOM vulnerability matches and Finding Management (Phase 2 completion, workstream C; migration b6d8f0a2c4e6).

TENANT data. There is no second finding system: a promoted SBOM vulnerability IS an ordinary `findings` row,
created through `finding_service.ingest_result` exactly like a report import (an evidence-only, COMPLETED scan
job in module "sbom"). This table only records WHY a finding relates to an SBOM pair:

    findings ─< sbom_finding_links >─ (canonical vulnerability id, component identity key, asset)

* link_kind "promoted": the finding was created (or found already existing with the same fingerprint) by an
  analyst's promotion of the pair; "linked": an analyst linked the pair to a finding that already existed
  (e.g. a scanner reported the same CVE on the asset). Neither kind changes the finding's own data.
* ONE link per (project, asset, vulnerability, component identity): a second promotion or link of the same pair
  on the same asset is refused / returns the existing link, so concurrent requests cannot create duplicates
  (the unique constraint is the final guard; the service also takes a per-project transaction lock).
* (finding_id, asset_id) references findings(id, asset_id): a link can only name a finding of that asset;
  (asset_id, project_id) references assets(id, project_id): the asset belongs to the link's project.
* analysis / document / scan job references are traceability only and are cleared (SET NULL) if those rows go.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Index, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPrimaryKeyMixin

LINK_KINDS = ("promoted", "linked")
LINK_MATCH_CLASSES = ("confirmed", "probable", "insufficient_information")


class SbomFindingLink(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "sbom_finding_links"
    __table_args__ = (
        UniqueConstraint("project_id", "asset_id", "canonical_id", "identity_key", name="uq_sbom_finding_links_pair_asset"),
        ForeignKeyConstraint(["finding_id", "asset_id"], ["findings.id", "findings.asset_id"],
                             name="fk_sbom_finding_links_finding_asset", ondelete="CASCADE"),
        ForeignKeyConstraint(["asset_id", "project_id"], ["assets.id", "assets.project_id"],
                             name="fk_sbom_finding_links_asset_project", ondelete="CASCADE"),
        CheckConstraint("link_kind IN ('promoted', 'linked')", name="link_kind_values"),
        CheckConstraint("match_class IS NULL OR match_class IN ('confirmed', 'probable', 'insufficient_information')",
                        name="match_class_values"),
        CheckConstraint("identity_key ~ '^[0-9a-f]{64}$' AND canonical_id ~ '^[A-Za-z0-9:_.-]{1,100}$'", name="key_formats"),
        CheckConstraint("reason IS NULL OR char_length(reason) <= 1000", name="reason_length"),
        Index("ix_sbom_finding_links_finding_id", "finding_id"),
        Index("ix_sbom_finding_links_project_pair", "project_id", "canonical_id", "identity_key"),
        Index("ix_sbom_finding_links_organization_id", "organization_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE", name="fk_sbom_finding_links_organization"),
        nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE", name="fk_sbom_finding_links_project"), nullable=False)
    finding_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    canonical_id: Mapped[str] = mapped_column(String(100), nullable=False)
    identity_key: Mapped[str] = mapped_column(String(64), nullable=False)
    link_kind: Mapped[str] = mapped_column(String(10), nullable=False)
    match_class: Mapped[str | None] = mapped_column(String(30))             # at link time
    purl: Mapped[str | None] = mapped_column(String(2000))                  # snapshot of the component identity
    component_version: Mapped[str | None] = mapped_column(String(200))
    reason: Mapped[str | None] = mapped_column(Text)                        # analyst's reason (required for uncertain matches)
    analysis_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sbom_vulnerability_analyses.id", ondelete="SET NULL", name="fk_sbom_finding_links_analysis"))
    sbom_document_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sbom_documents.id", ondelete="SET NULL", name="fk_sbom_finding_links_document"))
    scan_job_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="SET NULL", name="fk_sbom_finding_links_scan_job"))
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL", name="fk_sbom_finding_links_created_by"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
