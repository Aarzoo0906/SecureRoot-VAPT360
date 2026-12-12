"""Outbound notifications (2026-12-12; migration f2c4e6a8b0d3).

    organizations ─< notification_channels ─< notification_deliveries

* notification_channels: where an organisation wants to be told about events (email, Slack, Teams, Zoho Cliq, Jira).
  `secret_ref` is only the NAME of an operator-mounted secret file (app/modules/notifications/secrets.py): webhook
  URLs and tokens are never stored, returned or logged. `events` is the list of notification event keys the channel
  subscribes to; `project_id` optionally limits it to one project. `active_since` is set on creation and whenever
  the channel is re-enabled, so a channel never receives events from before it was switched on.
* notification_deliveries: one row per (channel, audit event) the dispatcher considered: sent, failed or skipped.
  The unique constraint makes dispatch idempotent. Written by the dispatcher only (operator command).

Both tables carry organization_id and are under RLS (tenant_isolation).
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, String, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

KINDS = ("email", "slack", "teams", "zoho_cliq", "jira")
SEVERITIES = ("critical", "high", "medium", "low", "informational")
DELIVERY_STATUSES = ("sent", "failed", "skipped")
_REF = "'^[a-z0-9][a-z0-9_-]{0,63}$'"


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class NotificationChannel(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "notification_channels"
    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_notification_channels_org_name"),
        CheckConstraint(_in("kind", KINDS), name="kind_values"),
        CheckConstraint(_in("min_severity", SEVERITIES), name="min_severity_values"),
        CheckConstraint(f"(kind = 'email' AND secret_ref IS NULL) OR (kind <> 'email' AND secret_ref IS NOT NULL "
                        f"AND secret_ref ~ {_REF})", name="secret_ref_shape"),
        CheckConstraint("char_length(name) BETWEEN 1 AND 100", name="name_length"),
        CheckConstraint("jsonb_typeof(events) = 'array' AND jsonb_typeof(config) = 'object'", name="json_shapes"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    secret_ref: Mapped[str | None] = mapped_column(String(64))             # NAME of an operator secret file only
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    events: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))
    min_severity: Mapped[str] = mapped_column(String(20), nullable=False, default="high", server_default="high")
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    active_since: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))


class NotificationDelivery(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "notification_deliveries"
    __table_args__ = (
        UniqueConstraint("channel_id", "audit_event_id", name="uq_notification_deliveries_channel_event"),
        CheckConstraint(_in("status", DELIVERY_STATUSES), name="status_values"),
        CheckConstraint("error_code IS NULL OR error_code ~ '^[a-z0-9_]{1,60}$'", name="error_code_format"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    channel_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("notification_channels.id", ondelete="CASCADE"), nullable=False, index=True)
    audit_event_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    event_key: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(10), nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(60))
    attempted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
