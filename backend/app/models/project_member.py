"""Project membership (Day 28 access isolation).

A non-admin user can reach a project only through a row here. Global admins
are operators and reach every project by policy; they are never members.

The effective project role is the LOWER of the user's global role and the
membership role, so a membership can never elevate anyone (a global viewer
with an `analyst` membership is still a viewer).

`origin` says whether the row came from the one-time migration backfill
(which reproduced the old "everyone sees everything" access) or from an
administrator, so backfilled grants can be reviewed and pruned.
"""
import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.project import Project
    from app.models.user import User

MEMBER_ROLES = ("analyst", "viewer")
MEMBER_ORIGINS = ("backfill", "manual", "invitation")   # = the origin_values CHECK constraint


class ProjectMember(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "project_members"
    __table_args__ = (
        UniqueConstraint("project_id", "user_id", name="uq_project_members_project_id"),
        CheckConstraint("role IN ('analyst', 'viewer')", name="role_values"),
        CheckConstraint("origin IN ('backfill', 'manual', 'invitation')", name="origin_values"),
    )

    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    origin: Mapped[str] = mapped_column(String(16), nullable=False, default="manual", server_default="manual")
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    project: Mapped["Project"] = relationship()
    user: Mapped["User"] = relationship(foreign_keys=[user_id])
    created_by: Mapped["User | None"] = relationship(foreign_keys=[created_by_id])

    def __repr__(self) -> str:
        return f"<ProjectMember project={self.project_id} user={self.user_id} {self.role}>"
