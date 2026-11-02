import uuid
from datetime import date
from typing import TYPE_CHECKING

from sqlalchemy import Date, ForeignKey, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import ProjectStatus, db_enum

if TYPE_CHECKING:
    from app.models.asset import Asset
    from app.models.authorization import Authorization
    from app.models.client import Client
    from app.models.scan_job import ScanJob
    from app.models.user import User


class Project(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """An engagement for a client. Access control will be scoped at this level."""

    __tablename__ = "projects"
    __table_args__ = (UniqueConstraint("client_id", "name", name="uq_projects_client_id_name"),)

    client_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("clients.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    status: Mapped[ProjectStatus] = mapped_column(
        db_enum(ProjectStatus, "project_status"),
        nullable=False,
        default=ProjectStatus.PLANNING,
        server_default=text("'planning'"),
        index=True,
    )
    start_date: Mapped[date | None] = mapped_column(Date)
    end_date: Mapped[date | None] = mapped_column(Date)

    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), index=True
    )

    client: Mapped["Client"] = relationship(back_populates="projects")
    created_by: Mapped["User | None"] = relationship(back_populates="created_projects")
    assets: Mapped[list["Asset"]] = relationship(
        back_populates="project", cascade="all, delete-orphan", passive_deletes=True
    )
    scan_jobs: Mapped[list["ScanJob"]] = relationship(
        back_populates="project",
        foreign_keys="ScanJob.project_id",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    authorizations: Mapped[list["Authorization"]] = relationship(
        back_populates="project", cascade="all, delete-orphan", passive_deletes=True
    )

    def __repr__(self) -> str:
        return f"<Project {self.name}>"
