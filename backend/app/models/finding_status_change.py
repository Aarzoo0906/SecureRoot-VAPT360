import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UUIDPrimaryKeyMixin
from app.models.enums import FindingStatus, db_enum

if TYPE_CHECKING:
    from app.models.finding import Finding
    from app.models.user import User


class FindingStatusChange(UUIDPrimaryKeyMixin, Base):
    """One step in a finding's lifecycle. Insert-only by convention: the
    application never updates or deletes a row.

    `from_status` is NULL for the row written when the finding is created.
    `changed_by_id` is NULL when the system made the change (a resolved
    finding reported again is reopened) or when the user was later removed.
    """

    __tablename__ = "finding_status_changes"
    __table_args__ = (
        CheckConstraint("from_status IS NULL OR from_status <> to_status", name="status_actually_changes"),
    )

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_status: Mapped[FindingStatus | None] = mapped_column(db_enum(FindingStatus, "from_status"))
    to_status: Mapped[FindingStatus] = mapped_column(db_enum(FindingStatus, "to_status"), nullable=False)
    changed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    reason: Mapped[str | None] = mapped_column(String(1000))
    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )

    finding: Mapped["Finding"] = relationship(back_populates="status_changes")
    changed_by: Mapped["User | None"] = relationship(foreign_keys=[changed_by_id])

    def __repr__(self) -> str:
        return f"<FindingStatusChange {self.from_status} -> {self.to_status}>"
