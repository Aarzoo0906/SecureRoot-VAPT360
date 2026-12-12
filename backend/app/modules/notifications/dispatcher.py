"""Notification dispatcher: turns new audit events into channel deliveries.

Run by the operator (``python -m app.cli notify-dispatch``), as the table owner, across organisations; each channel
only ever sees its own organisation's events. For every enabled channel it takes the matching audit events that are
newer than the channel's ``active_since``, inside the look-back window and have no delivery row yet, and writes one
delivery row per event: sent, failed or skipped. The unique (channel, audit event) constraint makes a second run a
no-op. A failed delivery is recorded and NOT retried.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.audit_event import AuditEvent
from app.models.notification import NotificationChannel, NotificationDelivery
from app.modules.notifications import channels
from app.modules.notifications.events import audit_types_for, build_note
from app.services import audit_service

LOOK_BACK = timedelta(hours=24)
MAX_EVENTS_PER_CHANNEL = 100


@dataclass
class DispatchResult:
    sent: int = 0
    failed: int = 0
    skipped: int = 0


def dispatch_pending(db: Session, *, now: datetime | None = None, sender=channels.deliver) -> DispatchResult:
    settings = get_settings()
    now = now or datetime.now(UTC)
    result = DispatchResult()
    rows = db.scalars(select(NotificationChannel).where(NotificationChannel.is_enabled.is_(True))
                      .order_by(NotificationChannel.created_at)).all()
    for channel in rows:
        types = audit_types_for(channel.events)
        if not types:
            continue
        done = select(NotificationDelivery.audit_event_id).where(NotificationDelivery.channel_id == channel.id)
        stmt = (select(AuditEvent)
                .where(AuditEvent.organization_id == channel.organization_id, AuditEvent.event_type.in_(types),
                       AuditEvent.occurred_at >= max(channel.active_since, now - LOOK_BACK), AuditEvent.id.notin_(done))
                .order_by(AuditEvent.occurred_at, AuditEvent.id).limit(MAX_EVENTS_PER_CHANNEL))
        if channel.project_id is not None:
            stmt = stmt.where(AuditEvent.project_id == channel.project_id)
        for event in db.scalars(stmt).all():
            note, key, code = build_note(db, event, subscribed=channel.events, min_severity=channel.min_severity,
                                         public_url=settings.public_app_url)
            status = "skipped"
            if note is not None:
                try:
                    sender(kind=channel.kind, config=channel.config, secret_ref=channel.secret_ref,
                           organization_id=channel.organization_id, note=note, settings=settings)
                    status, code = "sent", None
                except channels.ChannelError as exc:
                    status, code = "failed", exc.code
            db.add(NotificationDelivery(organization_id=channel.organization_id, channel_id=channel.id,
                                        audit_event_id=event.id, event_key=key[:40], status=status, error_code=code))
            if status != "skipped":
                audit_service.record(db, f"notification.{status}", outcome="success" if status == "sent" else "failure",
                                     organization_id=channel.organization_id, project_id=event.project_id,
                                     detail=f"{key} notification to channel {channel.name} ({channel.kind})",
                                     metadata={"channel_id": str(channel.id), "kind": channel.kind, "event_key": key,
                                               "error_code": code})
            db.commit()           # per event: a crash never re-sends what was already delivered
            setattr(result, status, getattr(result, status) + 1)
    return result
