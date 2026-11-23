import uuid
from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import ClientStatus, db_enum

if TYPE_CHECKING:
    from app.models.project import Project
    from app.models.user import User


class Client(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """An organisation that SecureRoot performs assessments for."""

    __tablename__ = "clients"
    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_clients_organization_id_name"),
        # Target of the projects(client_id, organization_id) composite FK, so a
        # project can never sit under another organisation's client.
        UniqueConstraint("id", "organization_id", name="uq_clients_id_organization_id"),
    )

    # Tenant (2026-11-23). Names are unique per organisation, not platform-wide.
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    industry: Mapped[str | None] = mapped_column(String(100))
    contact_name: Mapped[str | None] = mapped_column(String(150))
    contact_email: Mapped[str | None] = mapped_column(String(255))
    notes: Mapped[str | None] = mapped_column(Text)
    website: Mapped[str | None] = mapped_column(String(255))
    phone: Mapped[str | None] = mapped_column(String(32))
    country: Mapped[str | None] = mapped_column(String(100))
    city: Mapped[str | None] = mapped_column(String(100))
    # Client-facing summary; `notes` stays internal.
    description: Mapped[str | None] = mapped_column(Text)
    status: Mapped[ClientStatus] = mapped_column(
        db_enum(ClientStatus, "client_status"),
        nullable=False,
        default=ClientStatus.ACTIVE,
        server_default=text("'active'"),
        index=True,
    )

    # Keep the client if the creating user is removed.
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), index=True
    )

    created_by: Mapped["User | None"] = relationship(back_populates="created_clients")
    projects: Mapped[list["Project"]] = relationship(
        foreign_keys="Project.client_id",
        back_populates="client", cascade="all, delete-orphan", passive_deletes=True
    )

    def __repr__(self) -> str:
        return f"<Client {self.name}>"
