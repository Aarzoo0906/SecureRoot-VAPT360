import uuid
from decimal import Decimal
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, ForeignKey, ForeignKeyConstraint, Numeric, String, Text, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import FindingStatus, Severity, db_enum

if TYPE_CHECKING:
    from app.models.asset import Asset
    from app.models.scan_job import ScanJob


class Finding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A normalised vulnerability produced by a scan job against an asset."""

    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            "cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)",
            name="cvss_score_range",
        ),
        # Guarantees the finding's asset is the asset its scan job ran against
        # (and therefore the same project). Implies scan_job_id -> scan_jobs.id,
        # so no separate single-column FK is declared.
        ForeignKeyConstraint(
            ["scan_job_id", "asset_id"],
            ["scan_jobs.id", "scan_jobs.asset_id"],
            name="fk_findings_scan_job_id_asset_id_scan_jobs",
            ondelete="CASCADE",
        ),
    )

    scan_job_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    # Denormalised from scan_job on purpose: the asset is the long-lived entity
    # findings are reported against, and most queries filter by it directly.
    asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(
        db_enum(Severity, "severity"), nullable=False, index=True
    )
    status: Mapped[FindingStatus] = mapped_column(
        db_enum(FindingStatus, "finding_status"),
        nullable=False,
        default=FindingStatus.OPEN,
        server_default=text("'open'"),
        index=True,
    )
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    cwe_id: Mapped[str | None] = mapped_column(String(20))
    # Where it was found: URL + parameter, host:port, file path, resource ARN.
    location: Mapped[str | None] = mapped_column(String(500))
    evidence: Mapped[str | None] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    # The identifier the scanner itself assigns (ZAP plugin id, Nuclei template id, ...).
    scanner_reference: Mapped[str | None] = mapped_column(String(255))

    # asset_id takes part in two foreign keys, so each relationship is pinned
    # to the single column it owns.
    scan_job: Mapped["ScanJob"] = relationship(
        back_populates="findings",
        foreign_keys=[scan_job_id],
        primaryjoin="Finding.scan_job_id == ScanJob.id",
    )
    asset: Mapped["Asset"] = relationship(back_populates="findings", foreign_keys=[asset_id])

    def __repr__(self) -> str:
        return f"<Finding {self.severity.value}: {self.title}>"
