from typing import TYPE_CHECKING

from sqlalchemy import Boolean, String, text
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
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )

    created_clients: Mapped[list["Client"]] = relationship(back_populates="created_by")
    created_projects: Mapped[list["Project"]] = relationship(back_populates="created_by")
    requested_scan_jobs: Mapped[list["ScanJob"]] = relationship(
        back_populates="requested_by", foreign_keys="ScanJob.requested_by_id"
    )

    def __repr__(self) -> str:
        return f"<User {self.email}>"
