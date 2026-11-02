"""Scope entries (what an authorization covers) and immutable approval records."""
import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UUIDPrimaryKeyMixin
from app.models.enums import ScopeDecision, db_enum

if TYPE_CHECKING:
    from app.models.asset import Asset
    from app.models.authorization import Authorization
    from app.models.user import User


class ScopeEntry(UUIDPrimaryKeyMixin, Base):
    """One asset's standing under one authorization: included or excluded.

    Entries are immutable: to change a decision, delete the entry and add a
    new one (both actions invalidate the current approval). The duplicate
    rule is one entry per (authorization, asset), so an authorization can
    never hold an ambiguous include+exclude pair for the same asset.
    """

    __tablename__ = "scope_entries"
    __table_args__ = (
        UniqueConstraint(
            "authorization_id", "asset_id", name="uq_scope_entries_authorization_id_asset_id"
        ),
        # Both composite FKs carry project_id, so the database itself refuses an
        # entry whose authorization and asset belong to different projects.
        ForeignKeyConstraint(
            ["authorization_id", "project_id"],
            ["authorizations.id", "authorizations.project_id"],
            name="fk_scope_entries_authorization_id_project_id_authorizations",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["asset_id", "project_id"],
            ["assets.id", "assets.project_id"],
            name="fk_scope_entries_asset_id_project_id_assets",
            ondelete="CASCADE",
        ),
    )

    authorization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), nullable=False, index=True
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    decision: Mapped[ScopeDecision] = mapped_column(
        db_enum(ScopeDecision, "scope_decision"), nullable=False
    )
    # Mandatory for exclusions (enforced by the schema layer).
    reason: Mapped[str | None] = mapped_column(Text)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    authorization: Mapped["Authorization"] = relationship(
        back_populates="scope_entries",
        foreign_keys=[authorization_id],
        primaryjoin="ScopeEntry.authorization_id == Authorization.id",
    )
    asset: Mapped["Asset"] = relationship(
        foreign_keys=[asset_id], primaryjoin="ScopeEntry.asset_id == Asset.id"
    )
    created_by: Mapped["User | None"] = relationship(foreign_keys=[created_by_id])

    @property
    def asset_type(self):
        return self.asset.asset_type

    @property
    def asset_target(self) -> str:
        return self.asset.target

    def __repr__(self) -> str:
        return f"<ScopeEntry {self.decision.value} asset={self.asset_id}>"


class ScopeApproval(UUIDPrimaryKeyMixin, Base):
    """Immutable record of one approval of an authorization's scope.

    Rows are only ever inserted or marked invalidated; they are never edited
    or deleted by the application, so the history answers "what was approved,
    by whom, when, and is it still current".
    """

    __tablename__ = "scope_approvals"
    __table_args__ = (
        UniqueConstraint(
            "authorization_id", "version", name="uq_scope_approvals_authorization_id_version"
        ),
        # At most one *current* approval per authorization.
        Index(
            "ix_scope_approvals_current",
            "authorization_id",
            unique=True,
            postgresql_where=text("invalidated_at IS NULL"),
        ),
    )

    authorization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("authorizations.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    approved_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    # Copied at approval time so the history survives user removal.
    approved_by_name: Mapped[str] = mapped_column(String(150), nullable=False)
    approved_by_email: Mapped[str] = mapped_column(String(255), nullable=False)
    approved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    # Frozen copies of what was approved.
    authorization_snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    entries_snapshot: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    invalidated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    invalidation_reason: Mapped[str | None] = mapped_column(String(200))

    authorization: Mapped["Authorization"] = relationship(back_populates="approvals")
    approved_by: Mapped["User | None"] = relationship(foreign_keys=[approved_by_id])

    @property
    def is_current(self) -> bool:
        return self.invalidated_at is None

    def __repr__(self) -> str:
        return f"<ScopeApproval v{self.version} auth={self.authorization_id}>"
