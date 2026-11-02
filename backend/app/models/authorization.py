import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import AuthorizationStatus, db_enum

if TYPE_CHECKING:
    from app.models.project import Project
    from app.models.scope import ScopeApproval, ScopeEntry
    from app.models.user import User


class Authorization(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Written permission from a client for a project to be assessed.

    This row records *that* an authorization document exists and what it
    says about validity. It does not verify the document: `document_reference`
    is a label (contract number, file name, ticket id) chosen by the admin,
    never an uploaded file and never proof of authenticity.
    """

    __tablename__ = "authorizations"
    __table_args__ = (
        UniqueConstraint("project_id", "reference", name="uq_authorizations_project_id_reference"),
        # Referenced by the composite FK on scope_entries so an entry can only
        # join an authorization and an asset from the same project.
        UniqueConstraint("id", "project_id", name="uq_authorizations_id_project_id"),
        CheckConstraint("valid_from <= valid_until", name="valid_window"),
    )

    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Human reference for the document, unique within the project.
    reference: Mapped[str] = mapped_column(String(100), nullable=False)
    # Organisation granting permission and the named signatory.
    authorized_party: Mapped[str] = mapped_column(String(200), nullable=False)
    authorized_by_name: Mapped[str] = mapped_column(String(150), nullable=False)
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    valid_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    document_reference: Mapped[str | None] = mapped_column(String(500))
    status: Mapped[AuthorizationStatus] = mapped_column(
        db_enum(AuthorizationStatus, "authorization_status"),
        nullable=False,
        default=AuthorizationStatus.DRAFT,
        server_default=text("'draft'"),
        index=True,
    )
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    revoke_reason: Mapped[str | None] = mapped_column(Text)

    project: Mapped["Project"] = relationship(back_populates="authorizations")
    created_by: Mapped["User | None"] = relationship(foreign_keys=[created_by_id])
    revoked_by: Mapped["User | None"] = relationship(foreign_keys=[revoked_by_id])
    scope_entries: Mapped[list["ScopeEntry"]] = relationship(
        back_populates="authorization",
        foreign_keys="ScopeEntry.authorization_id",
        primaryjoin="Authorization.id == ScopeEntry.authorization_id",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="ScopeEntry.created_at",
    )
    approvals: Mapped[list["ScopeApproval"]] = relationship(
        back_populates="authorization",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="ScopeApproval.version",
    )

    # ---- derived, read-only views used by the response schema -------------
    @property
    def effective_status(self) -> str:
        """Lifecycle as it stands *now*. Expiry is computed, never stored."""
        if self.status is AuthorizationStatus.REVOKED:
            return "revoked"
        if self.status is AuthorizationStatus.DRAFT:
            return "draft"
        now = datetime.now(UTC)
        if now < self.valid_from:
            return "pending"
        if now > self.valid_until:
            return "expired"
        return "active"

    @property
    def current_approval(self) -> "ScopeApproval | None":
        for approval in self.approvals:
            if approval.invalidated_at is None:
                return approval
        return None

    @property
    def current_approval_id(self) -> uuid.UUID | None:
        approval = self.current_approval
        return approval.id if approval is not None else None

    @property
    def current_approval_version(self) -> int | None:
        approval = self.current_approval
        return approval.version if approval is not None else None

    def __repr__(self) -> str:
        return f"<Authorization {self.reference} ({self.status.value})>"
