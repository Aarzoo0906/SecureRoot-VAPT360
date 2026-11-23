r"""Worker liveness registry (operational readiness milestone).

One row per worker *process start*. A worker registers at startup, sends a
heartbeat every WORKER_HEARTBEAT_SECONDS, and records its state:

    starting -> healthy -> shutting_down -> stopped
                       \-> stale   (set by another worker once the heartbeat
                                    is older than WORKER_STALE_SECONDS)

`stale` is also *derived* at read time: a row still claiming starting,
healthy or shutting_down whose heartbeat is too old is reported as stale
even before any worker has marked it. This is how an abrupt termination
(SIGKILL, OOM, host crash) becomes visible.

`instance_id` is a random token generated per process start. Every
heartbeat and state change is conditioned on it, so a second process that
starts with the same `worker_id` (misconfiguration) can neither corrupt the
live row nor keep a dead one alive: registration refuses a fresh row, and
takes over a stopped or stale one with a new token.

Nothing here holds host information: `worker_id` is a random identifier
unless an operator sets one, and no hostname, address, path or environment
value is stored.
"""
import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPrimaryKeyMixin

if TYPE_CHECKING:  # pragma: no cover
    pass

WORKER_STATES = ("starting", "healthy", "shutting_down", "stopped", "stale")
ACTIVE_STATES = ("starting", "healthy", "shutting_down")


class WorkerInstance(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "worker_instances"
    __table_args__ = (
        CheckConstraint(
            "state IN ('starting', 'healthy', 'shutting_down', 'stopped', 'stale')", name="state_values"
        ),
        CheckConstraint("jobs_processed >= 0", name="jobs_processed_non_negative"),
    )

    # Unique: the identity that scan_jobs.worker_id refers to.
    worker_id: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    instance_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    version: Mapped[str | None] = mapped_column(String(40))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_heartbeat_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    current_job_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="SET NULL")
    )
    jobs_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
