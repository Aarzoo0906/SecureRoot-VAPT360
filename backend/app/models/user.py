from datetime import datetime
from typing import TYPE_CHECKING

import uuid

from sqlalchemy import DateTime, Boolean, ForeignKey, String, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import UserRole, db_enum

if TYPE_CHECKING:
    from app.models.client import Client
    from app.models.project import Project
    from app.models.scan_job import ScanJob


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    # Only a hash is ever stored (bcrypt/argon2 chosen with the auth work on Day 4).
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[UserRole] = mapped_column(
        db_enum(UserRole, "user_role"),
        nullable=False,
        default=UserRole.ANALYST,
        server_default=text("'analyst'"),
    )
    # Tenant. NULL only for a platform super admin (CHECK ck_users_org_matches_role).
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="RESTRICT"), index=True
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    # Final sprint Day 1: set on every password change. Tokens carry the value
    # they were issued under (claim "pwd"); a mismatch ends the session.
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # 2026-11-26: set on every successful sign-in (password login only).
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    created_clients: Mapped[list["Client"]] = relationship(back_populates="created_by")
    created_projects: Mapped[list["Project"]] = relationship(back_populates="created_by")
    requested_scan_jobs: Mapped[list["ScanJob"]] = relationship(
        back_populates="requested_by", foreign_keys="ScanJob.requested_by_id"
    )

    def __repr__(self) -> str:
        return f"<User {self.email}>"
