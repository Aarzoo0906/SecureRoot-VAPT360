import uuid
from typing import TYPE_CHECKING

from typing import Any

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import AssetType, db_enum

if TYPE_CHECKING:
    from app.models.finding import Finding
    from app.models.project import Project
    from app.models.scan_job import ScanJob


# Phase 2 completion (2026-12-03): analyst-managed risk context. NULL = unknown (never assumed safe).
ASSET_CRITICALITIES = ("critical", "high", "medium", "low")
ASSET_EXPOSURES = ("internet_facing", "internal", "isolated")


class Asset(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Something in scope for assessment: a URL, API, APK, IP range, account..."""

    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint("criticality IS NULL OR criticality IN ('critical', 'high', 'medium', 'low')",
                        name="criticality_values"),
        CheckConstraint("exposure IS NULL OR exposure IN ('internet_facing', 'internal', 'isolated')",
                        name="exposure_values"),
        UniqueConstraint("project_id", "target", name="uq_assets_project_id_target"),
        # Referenced by the composite FK on scan_jobs so a scan job can only
        # point at an asset inside its own project.
        UniqueConstraint("id", "project_id", name="uq_assets_id_project_id"),
    )

    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    asset_type: Mapped[AssetType] = mapped_column(
        db_enum(AssetType, "asset_type"), nullable=False, index=True
    )
    # The concrete identifier scanners act on: hostname, IP, CIDR, URL,
    # package id or cloud account id. Normalised by the schema layer.
    target: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    # Per-type metadata validated by the schema layer (never credentials).
    attributes: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    # Scope approval. Registration never implies approval: defaults to false
    # and is only changed by the authorisation workflow (Day 7), not by the
    # inventory API.
    is_in_scope: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    # Contextual risk inputs (Phase 2 completion). Set only by an analyst/admin through the asset API (audited);
    # NULL means unknown, and an unknown value never lowers a contextual risk.
    criticality: Mapped[str | None] = mapped_column(String(10))
    exposure: Mapped[str | None] = mapped_column(String(16))

    project: Mapped["Project"] = relationship(back_populates="assets")
    # scan_jobs/findings reach assets through composite FKs; pin each
    # collection to the single column it owns so nothing is written twice.
    scan_jobs: Mapped[list["ScanJob"]] = relationship(
        back_populates="asset",
        foreign_keys="ScanJob.asset_id",
        primaryjoin="Asset.id == ScanJob.asset_id",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="asset",
        foreign_keys="Finding.asset_id",
        primaryjoin="Asset.id == Finding.asset_id",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def __repr__(self) -> str:
        return f"<Asset {self.name} ({self.target})>"
