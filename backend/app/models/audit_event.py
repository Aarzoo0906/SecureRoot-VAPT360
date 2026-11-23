import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, ForeignKey, String, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPrimaryKeyMixin


class AuditEvent(UUIDPrimaryKeyMixin, Base):
    """Append-only record of a security-relevant event.

    Rows are written only by `audit_service.record`; there is no update or
    delete path in the application and no write route over HTTP. Subject
    foreign keys use SET NULL so the event survives the subject's removal.
    `metadata_` is a flat map of scalars that has passed secret redaction.
    """

    __tablename__ = "audit_events"

    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )
    # Dotted vocabulary, e.g. "scan_job.claimed", "authorization.mismatch".
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # "user" | "worker" | "system"
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    # Tenant (2026-11-23). NULL only for platform-level events (worker
    # lifecycle, super-admin actions on the platform itself).
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="RESTRICT"), index=True
    )
    # RESTRICT (2026-11-23): history can never be detached from its subject.
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT")
    )
    worker_id: Mapped[str | None] = mapped_column(String(100))
    project_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="RESTRICT"), index=True
    )
    scan_job_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="RESTRICT"), index=True
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL")
    )
    # "success" | "failure" | "denied"
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    detail: Mapped[str] = mapped_column(String(500), nullable=False)
    metadata_: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )

    def __repr__(self) -> str:
        return f"<AuditEvent {self.event_type} {self.outcome}>"
