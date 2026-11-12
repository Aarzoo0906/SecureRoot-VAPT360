import uuid
from datetime import datetime
from decimal import Decimal
from typing import TYPE_CHECKING

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    Numeric,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import Confidence, FindingStatus, Severity, db_enum

if TYPE_CHECKING:
    from app.models.asset import Asset
    from app.models.finding_occurrence import FindingOccurrence
    from app.models.finding_status_change import FindingStatusChange
    from app.models.scan_job import ScanJob
    from app.models.user import User


class Finding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One unique issue on one asset.

    A row is created the first time a scan reports the issue and updated every
    time it is reported again (`last_seen_at`, `occurrence_count`); each
    report is a `FindingOccurrence`. Identity is `(asset_id, fingerprint)`.
    Status is changed by people (and reopened by the system when a resolved
    finding is seen again); a scan that does *not* report the finding changes
    nothing.
    """

    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            "cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)",
            name="cvss_score_range",
        ),
        CheckConstraint("fingerprint ~ '^[0-9a-f]{64}$'", name="fingerprint_format"),
        CheckConstraint("fingerprint_version >= 1", name="fingerprint_version_positive"),
        CheckConstraint(
            "correlation_key IS NULL OR correlation_key ~ '^[0-9a-f]{64}$'", name="correlation_key_format"
        ),
        CheckConstraint("severity_source IN ('scanner', 'cvss', 'default')", name="severity_source_values"),
        CheckConstraint(
            "cvss_version IS NULL OR cvss_version IN ('2.0', '3.0', '3.1', '4.0')", name="cvss_version_values"
        ),
        CheckConstraint("jsonb_typeof(cve_ids) = 'array'", name="cve_ids_is_array"),
        CheckConstraint('jsonb_typeof("references") = \'array\'', name="references_is_array"),
        CheckConstraint("last_seen_at >= first_seen_at", name="seen_order"),
        CheckConstraint("occurrence_count >= 1", name="occurrence_count_positive"),
        CheckConstraint("reopened_count >= 0", name="reopened_count_non_negative"),
        # A resolution time exists exactly while the finding is resolved.
        CheckConstraint("(status = 'resolved') = (resolved_at IS NOT NULL)", name="resolved_at_matches_status"),
        CheckConstraint(
            "risk_accepted_until IS NULL OR status = 'accepted_risk'", name="risk_accepted_until_requires_status"
        ),
        # One row per unique issue on an asset. Ingestion upserts on this.
        UniqueConstraint("asset_id", "fingerprint", name="uq_findings_asset_id_fingerprint"),
        # Referenced by finding_occurrences so an occurrence can only point at
        # a finding of the same asset.
        UniqueConstraint("id", "asset_id", name="uq_findings_id_asset_id"),
        # The asset belongs to the finding's project. Implies the plain
        # asset_id -> assets.id reference.
        ForeignKeyConstraint(
            ["asset_id", "project_id"],
            ["assets.id", "assets.project_id"],
            name="fk_findings_asset_id_project_id_assets",
            ondelete="CASCADE",
        ),
        # Both scan jobs ran against this finding's asset. RESTRICT: a scan
        # job that produced findings is history and cannot be deleted from
        # under them (not even by a cascade from its asset or project).
        ForeignKeyConstraint(
            ["first_scan_job_id", "asset_id"],
            ["scan_jobs.id", "scan_jobs.asset_id"],
            name="fk_findings_first_scan_job_id_asset_id_scan_jobs",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["last_scan_job_id", "asset_id"],
            ["scan_jobs.id", "scan_jobs.asset_id"],
            name="fk_findings_last_scan_job_id_asset_id_scan_jobs",
            ondelete="RESTRICT",
        ),
    )

    # ---- where it belongs ---------------------------------------------------
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    first_scan_job_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    last_scan_job_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)

    # ---- identity (app.scanners.identity) -----------------------------------
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    fingerprint_version: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    # Grouping across scanners; NULL when the weakness is not positively known.
    correlation_key: Mapped[str | None] = mapped_column(String(64), index=True)
    scanner: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    # The identifier the scanner itself assigns (ZAP plugin id, Nuclei template id, ...).
    scanner_reference: Mapped[str | None] = mapped_column(String(255))

    # ---- what it is -----------------------------------------------------------
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(
        db_enum(Severity, "severity"), nullable=False, index=True
    )
    severity_source: Mapped[str] = mapped_column(
        String(16), nullable=False, default="scanner", server_default=text("'scanner'")
    )
    # The scanner's own label before mapping ("Informational", "2", "info").
    scanner_severity: Mapped[str | None] = mapped_column(String(32))
    confidence: Mapped[Confidence] = mapped_column(
        db_enum(Confidence, "confidence"),
        nullable=False,
        default=Confidence.UNKNOWN,
        server_default=text("'unknown'"),
    )
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    cvss_version: Mapped[str | None] = mapped_column(String(8))
    cvss_vector: Mapped[str | None] = mapped_column(String(200))
    cwe_id: Mapped[str | None] = mapped_column(String(20))
    cve_ids: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    # Where it was found: URL + parameter, host:port, file path, resource ARN.
    location: Mapped[str | None] = mapped_column(String(500))
    evidence: Mapped[str | None] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    references: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )

    # ---- history --------------------------------------------------------------
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    occurrence_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )

    # ---- lifecycle ------------------------------------------------------------
    status: Mapped[FindingStatus] = mapped_column(
        db_enum(FindingStatus, "finding_status"),
        nullable=False,
        default=FindingStatus.OPEN,
        server_default=text("'open'"),
        index=True,
    )
    status_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status_changed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reopened_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    risk_accepted_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # asset_id takes part in three foreign keys, so each relationship is
    # pinned to the single column it owns.
    asset: Mapped["Asset"] = relationship(
        back_populates="findings",
        foreign_keys=[asset_id],
        primaryjoin="Finding.asset_id == Asset.id",
    )
    first_scan_job: Mapped["ScanJob"] = relationship(
        foreign_keys=[first_scan_job_id],
        primaryjoin="Finding.first_scan_job_id == ScanJob.id",
    )
    last_scan_job: Mapped["ScanJob"] = relationship(
        foreign_keys=[last_scan_job_id],
        primaryjoin="Finding.last_scan_job_id == ScanJob.id",
    )
    status_changed_by: Mapped["User | None"] = relationship(foreign_keys=[status_changed_by_id])
    occurrences: Mapped[list["FindingOccurrence"]] = relationship(
        back_populates="finding",
        foreign_keys="FindingOccurrence.finding_id",
        primaryjoin="Finding.id == FindingOccurrence.finding_id",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="FindingOccurrence.seen_at",
    )
    status_changes: Mapped[list["FindingStatusChange"]] = relationship(
        back_populates="finding",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="FindingStatusChange.changed_at",
    )

    def __repr__(self) -> str:
        return f"<Finding {self.severity.value}: {self.title}>"
