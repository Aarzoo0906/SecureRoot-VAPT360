import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, String, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UUIDPrimaryKeyMixin
from app.models.enums import Severity, db_enum

if TYPE_CHECKING:
    from app.models.finding import Finding
    from app.models.scan_job import ScanJob


class FindingOccurrence(UUIDPrimaryKeyMixin, Base):
    """One scan job reporting one finding.

    `(finding_id, scan_job_id)` is unique, so ingesting the same job twice
    cannot count a finding twice. Evidence here is a short, already-redacted
    excerpt and its hash; raw requests and responses are never stored.
    """

    __tablename__ = "finding_occurrences"
    __table_args__ = (
        UniqueConstraint("finding_id", "scan_job_id", name="uq_finding_occurrences_finding_id_scan_job_id"),
        CheckConstraint(
            "evidence_excerpt IS NULL OR char_length(evidence_excerpt) <= 2000", name="evidence_excerpt_length"
        ),
        CheckConstraint(
            "evidence_sha256 IS NULL OR evidence_sha256 ~ '^[0-9a-f]{64}$'", name="evidence_sha256_format"
        ),
        CheckConstraint("jsonb_typeof(metadata) = 'object'", name="metadata_is_object"),
        # asset_id exists only to tie the two parents together: the finding
        # and the scan job must be about the same asset.
        ForeignKeyConstraint(
            ["finding_id", "asset_id"],
            ["findings.id", "findings.asset_id"],
            name="fk_finding_occurrences_finding_id_asset_id_findings",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["scan_job_id", "asset_id"],
            ["scan_jobs.id", "scan_jobs.asset_id"],
            name="fk_finding_occurrences_scan_job_id_asset_id_scan_jobs",
            ondelete="RESTRICT",
        ),
    )

    finding_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    scan_job_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )
    scanner_version: Mapped[str | None] = mapped_column(String(50))
    # Severity as reported by this run; the finding keeps the current one.
    severity: Mapped[Severity] = mapped_column(db_enum(Severity, "severity"), nullable=False)
    # Opaque pointer into the scanner's raw output (array index, line...).
    raw_reference: Mapped[str | None] = mapped_column(String(200))
    evidence_excerpt: Mapped[str | None] = mapped_column(String(2000))
    evidence_sha256: Mapped[str | None] = mapped_column(String(64))
    # Flat map of non-secret scalars about this occurrence.
    metadata_: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )

    finding: Mapped["Finding"] = relationship(
        back_populates="occurrences",
        foreign_keys=[finding_id],
        primaryjoin="FindingOccurrence.finding_id == Finding.id",
    )
    scan_job: Mapped["ScanJob"] = relationship(
        back_populates="finding_occurrences",
        foreign_keys=[scan_job_id],
        primaryjoin="FindingOccurrence.scan_job_id == ScanJob.id",
    )

    def __repr__(self) -> str:
        return f"<FindingOccurrence finding={self.finding_id} job={self.scan_job_id}>"
