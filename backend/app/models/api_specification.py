"""Imported OpenAPI specifications of `api` assets (Day 23).

One row per imported *version*. Rows are append-only: a replacement import
inserts the next version and marks the previous one superseded; nothing is
edited and nothing is physically deleted by the application (archival sets
`archived_at`). The canonical document is stored as normalised JSON text in
PostgreSQL — the same database that already holds approval snapshots and
finding evidence — so imports are transactional with their audit event and
scoped by the asset/project foreign keys. No filesystem, no object storage,
no filenames.

The document never grants anything: an imported endpoint is documentation,
not an approved target. Scope stays with `scope_entries` / `scope_approvals`.
"""
import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.asset import Asset
    from app.models.project import Project
    from app.models.user import User


class ApiSpecification(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "api_specifications"
    __table_args__ = (
        UniqueConstraint("asset_id", "version", name="uq_api_specifications_asset_id_version"),
        # At most one *current* (not superseded, not archived) version per asset.
        Index(
            "ix_api_specifications_current",
            "asset_id",
            unique=True,
            postgresql_where=text("superseded_at IS NULL AND archived_at IS NULL"),
        ),
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Denormalised from the asset so every guard can check project membership
    # without a join, exactly like scope_entries.project_id.
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    source_format: Mapped[str] = mapped_column(String(10), nullable=False)       # "json" | "yaml"
    spec_version: Mapped[str] = mapped_column(String(20), nullable=False)        # e.g. "3.0.3", "3.1.0"
    title: Mapped[str | None] = mapped_column(String(300))
    label: Mapped[str | None] = mapped_column(String(100))                       # analyst-supplied note, never a path
    # Canonical document: parsed, local refs validated, sensitive example /
    # default values replaced by "[REDACTED]", serialised as sorted JSON.
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)      # of the canonical text
    submitted_sha256: Mapped[str] = mapped_column(String(64), nullable=False)    # of the bytes as submitted (not stored)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    validation_status: Mapped[str] = mapped_column(String(20), nullable=False)   # "valid" | "valid_with_warnings"
    validation_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    servers: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))
    inventory: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))
    path_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    operation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    redaction_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    superseded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    archived_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    archive_reason: Mapped[str | None] = mapped_column(String(200))

    asset: Mapped["Asset"] = relationship()
    project: Mapped["Project"] = relationship()
    created_by: Mapped["User | None"] = relationship(foreign_keys=[created_by_id])
    archived_by: Mapped["User | None"] = relationship(foreign_keys=[archived_by_id])

    @property
    def is_current(self) -> bool:
        return self.superseded_at is None and self.archived_at is None
