import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import ScanModule, ScanStatus, db_enum

JOB_OUTCOMES = (
    "succeeded", "partial", "timed_out", "interrupted", "cancelled", "target_unreachable", "scope_rejected",
    "execution_failed", "adapter_unavailable", "invalid_configuration", "unsupported_target", "parsing_failed",
    "invalid_output", "unsupported_version", "lease_expired", "worker_restarted", "worker_error", "ingestion_failed",
)
OUTCOME_CHECK = "outcome IS NULL OR outcome IN (" + ", ".join(f"'{o}'" for o in JOB_OUTCOMES) + ")"

if TYPE_CHECKING:
    from app.models.asset import Asset
    from app.models.authorization import Authorization
    from app.models.finding import Finding
    from app.models.finding_occurrence import FindingOccurrence
    from app.models.project import Project
    from app.models.scan_profile import ScanProfile
    from app.models.scope import ScopeApproval
    from app.models.user import User


class ScanJob(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One execution request of a scanner module against an asset.

    Day 8 adds the orchestration fields: the profile used, the effective
    configuration snapshot, which authorization/approval permitted the job,
    and the lifecycle timestamps. Execution itself arrives with the worker
    milestone; nothing here runs a scanner.
    """

    __tablename__ = "scan_jobs"
    __table_args__ = (
        # Guarantees the asset belongs to the same project as the scan job.
        # This also implies the plain asset_id -> assets.id reference, so no
        # separate single-column FK is declared.
        ForeignKeyConstraint(
            ["asset_id", "project_id"],
            ["assets.id", "assets.project_id"],
            name="fk_scan_jobs_asset_id_project_id_assets",
            ondelete="CASCADE",
        ),
        # Referenced by the composite FKs on findings and finding_occurrences.
        UniqueConstraint("id", "asset_id", name="uq_scan_jobs_id_asset_id"),
        CheckConstraint(OUTCOME_CHECK, name="outcome_values"),
    )

    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    module: Mapped[ScanModule] = mapped_column(
        db_enum(ScanModule, "scan_module"), nullable=False, index=True
    )
    # Concrete adapter used, e.g. "zap-baseline", "nuclei-api", "nmap-discovery".
    scanner: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[ScanStatus] = mapped_column(
        db_enum(ScanStatus, "scan_status"),
        nullable=False,
        default=ScanStatus.QUEUED,
        server_default=text("'queued'"),
        index=True,
    )
    requested_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), index=True
    )

    # --- Day 8: orchestration ------------------------------------------------
    # Profiles are never deleted while jobs reference them (RESTRICT). Nullable
    # only so that pre-Day-8 rows and low-level tests can exist without one;
    # the service always sets it.
    profile_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_profiles.id", ondelete="RESTRICT"), index=True
    )
    # Effective configuration (profile config + validated overrides) frozen at
    # creation so later profile edits do not change what a job meant.
    config: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    # Which authorization and approval revision permitted this job.
    authorization_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("authorizations.id", ondelete="SET NULL")
    )
    scope_approval_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scope_approvals.id", ondelete="SET NULL")
    )
    # Queue bookkeeping; set exactly once by the queue backend.
    queue_reference: Mapped[str | None] = mapped_column(String(100))
    worker_id: Mapped[str | None] = mapped_column(String(100))
    queued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancelled_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    # Worker lease: a running job whose lease has expired is recovered as
    # failed by any worker (its owner is presumed dead).
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Final sprint Day 1: what actually happened (see migration c7e1a4b9d3f2).
    # Lifecycle stays in `status`; `outcome` tells succeeded from partial,
    # timed_out, target_unreachable, scope_rejected, cancelled, ...
    outcome: Mapped[str | None] = mapped_column(String(32))
    # A user asked to stop a RUNNING job; the worker honours it.
    cancel_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancel_requested_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    # Sanitised, user-safe summary only; never a stack trace.
    error_message: Mapped[str | None] = mapped_column(Text)
    # Day 2 mobile: the uploaded binary a mobsf-static job analyses. SET NULL
    # keeps the job history if an artifact is later deleted.
    artifact_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("mobile_artifacts.id", ondelete="SET NULL"), index=True
    )

    # Each relationship writes only its own column; project_id takes part in
    # two foreign keys, so the join paths are made explicit.
    project: Mapped["Project"] = relationship(back_populates="scan_jobs", foreign_keys=[project_id])
    asset: Mapped["Asset"] = relationship(
        back_populates="scan_jobs",
        foreign_keys=[asset_id],
        primaryjoin="ScanJob.asset_id == Asset.id",
    )
    requested_by: Mapped["User | None"] = relationship(
        back_populates="requested_scan_jobs", foreign_keys=[requested_by_id]
    )
    cancelled_by: Mapped["User | None"] = relationship(foreign_keys=[cancelled_by_id])
    profile: Mapped["ScanProfile | None"] = relationship(back_populates="scan_jobs")
    authorization: Mapped["Authorization | None"] = relationship()
    scope_approval: Mapped["ScopeApproval | None"] = relationship()
    # What this job reported. No ORM cascade and passive_deletes="all": the
    # database RESTRICTs deleting a job that has occurrences, and the ORM must
    # not try to null or delete them first.
    finding_occurrences: Mapped[list["FindingOccurrence"]] = relationship(
        back_populates="scan_job",
        foreign_keys="FindingOccurrence.scan_job_id",
        primaryjoin="ScanJob.id == FindingOccurrence.scan_job_id",
        passive_deletes="all",
    )
    # Read-only convenience: the findings this job reported, via occurrences.
    findings: Mapped[list["Finding"]] = relationship(
        secondary="finding_occurrences",
        primaryjoin="ScanJob.id == FindingOccurrence.scan_job_id",
        secondaryjoin="FindingOccurrence.finding_id == Finding.id",
        viewonly=True,
    )

    def __repr__(self) -> str:
        return f"<ScanJob {self.id} {self.module.value} {self.status.value}>"
