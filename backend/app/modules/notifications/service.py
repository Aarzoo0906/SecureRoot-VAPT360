"""Notification channel management (organisation level, administrators only). Every change is audited; no function
here returns or records a secret. Another organisation's channel is "not found"."""
from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.notification import KINDS, SEVERITIES, NotificationChannel, NotificationDelivery
from app.models.project import Project
from app.models.user import User
from app.modules.notifications import channels, egress
from app.modules.notifications import schemas as s
from app.modules.notifications.events import EVENTS
from app.modules.notifications.secrets import secret_exists
from app.services import audit_service, email_service


class NotificationError(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


def _available(row: NotificationChannel) -> bool:
    if row.kind == "email":
        return email_service.configured()
    return secret_exists(get_settings().notification_secrets_dir, row.organization_id, row.secret_ref)


def _out(row: NotificationChannel) -> s.ChannelOut:
    return s.ChannelOut.model_validate(row).model_copy(update={"secret_available": _available(row)})


def meta() -> s.MetaOut:
    settings = get_settings()
    return s.MetaOut(kinds=list(KINDS), events=[s.EventInfo(key=k, label=v[0]) for k, v in EVENTS.items()],
                     severities=list(SEVERITIES), email_configured=email_service.configured(),
                     secrets_configured=bool(settings.notification_secrets_dir),
                     egress_allowlist_empty=not egress.parse_allowed_hosts(settings.notification_allowed_hosts))


def _get(db: Session, organization_id: uuid.UUID | None, channel_id: uuid.UUID) -> NotificationChannel:
    row = db.get(NotificationChannel, channel_id)
    if row is None or organization_id is None or row.organization_id != organization_id:
        raise NotificationError(404, "channel_not_found")
    return row


def _check_project(db: Session, organization_id: uuid.UUID, project_id: uuid.UUID | None) -> None:
    if project_id is None:
        return
    owner = db.scalar(select(Project.organization_id).where(Project.id == project_id))
    if owner != organization_id:
        raise NotificationError(404, "project_not_found")


def _check_name(db: Session, organization_id: uuid.UUID, name: str, ignore: uuid.UUID | None = None) -> None:
    other = db.scalar(select(NotificationChannel.id).where(NotificationChannel.organization_id == organization_id,
                                                           NotificationChannel.name == name))
    if other is not None and other != ignore:
        raise NotificationError(409, "channel_name_taken")


def _audit(db: Session, user: User, event: str, row: NotificationChannel, **extra: Any) -> None:
    audit_service.record(db, event, outcome="success", actor=user, organization_id=row.organization_id,
                         project_id=row.project_id, detail=f"notification channel {row.name} ({row.kind})",
                         metadata={"channel_id": str(row.id), "kind": row.kind, "secret_ref": row.secret_ref,
                                   "is_enabled": row.is_enabled, "min_severity": row.min_severity,
                                   "events": ",".join(row.events), **extra})


def list_channels(db: Session, organization_id: uuid.UUID) -> list[s.ChannelOut]:
    rows = db.scalars(select(NotificationChannel).where(NotificationChannel.organization_id == organization_id)
                      .order_by(NotificationChannel.name)).all()
    return [_out(r) for r in rows]


def create_channel(db: Session, user: User, data: s.ChannelCreate) -> s.ChannelOut:
    org = user.organization_id
    if org is None:
        raise NotificationError(404, "channel_not_found")
    _check_project(db, org, data.project_id)
    _check_name(db, org, data.name)
    row = NotificationChannel(organization_id=org, project_id=data.project_id, name=data.name, kind=data.kind,
                              secret_ref=data.secret_ref, config=data.config, events=data.events,
                              min_severity=data.min_severity, is_enabled=data.is_enabled,
                              active_since=datetime.now(UTC), created_by_id=user.id)
    db.add(row)
    db.flush()
    _audit(db, user, "notification.channel_created", row)
    db.commit()
    db.refresh(row)
    return _out(row)


def update_channel(db: Session, user: User, channel_id: uuid.UUID, data: s.ChannelUpdate) -> s.ChannelOut:
    row = _get(db, user.organization_id, channel_id)
    changes = data.model_dump(exclude_unset=True)
    merged = {"name": row.name, "kind": row.kind, "secret_ref": row.secret_ref, "config": row.config,
              "events": row.events, "min_severity": row.min_severity, "project_id": row.project_id,
              "is_enabled": row.is_enabled}
    # None means "keep" for fields that cannot be null; project_id and secret_ref may be cleared explicitly.
    merged.update({k: v for k, v in changes.items() if v is not None or k in ("project_id", "secret_ref")})
    try:
        valid = s.ChannelCreate(**merged)
    except ValidationError:
        raise NotificationError(422, "channel_invalid") from None
    _check_project(db, row.organization_id, valid.project_id)
    _check_name(db, row.organization_id, valid.name, ignore=row.id)
    before = {"secret_ref": row.secret_ref, "is_enabled": row.is_enabled, "min_severity": row.min_severity,
              "events": row.events, "name": row.name}
    if valid.is_enabled and not row.is_enabled:
        row.active_since = datetime.now(UTC)       # nothing from the time it was switched off is sent
    row.name, row.secret_ref, row.config, row.events = valid.name, valid.secret_ref, valid.config, valid.events
    row.min_severity, row.project_id, row.is_enabled = valid.min_severity, valid.project_id, valid.is_enabled
    db.flush()
    _audit(db, user, "notification.channel_updated", row, before=json.dumps(before, sort_keys=True))
    db.commit()
    db.refresh(row)
    return _out(row)


def delete_channel(db: Session, user: User, channel_id: uuid.UUID) -> None:
    row = _get(db, user.organization_id, channel_id)
    _audit(db, user, "notification.channel_deleted", row)
    db.delete(row)
    db.commit()


def list_deliveries(db: Session, user: User, channel_id: uuid.UUID, limit: int = 20) -> list[NotificationDelivery]:
    row = _get(db, user.organization_id, channel_id)
    return list(db.scalars(select(NotificationDelivery).where(NotificationDelivery.channel_id == row.id)
                           .order_by(NotificationDelivery.attempted_at.desc()).limit(limit)))


def send_test(db: Session, user: User, channel_id: uuid.UUID, *, sender=channels.deliver) -> s.TestResult:
    """One fixed test message, sent now. The outcome is audited with a fixed code only."""
    row = _get(db, user.organization_id, channel_id)
    settings = get_settings()
    note = channels.Note(event_key="test", subject="Test notification from AutoInspect by SecureRoot",
                         lines=(f"Channel: {row.name}", "This message confirms the channel is configured. No action is needed."),
                         link=settings.public_app_url.rstrip("/") + "/#/dashboard")
    code: str | None = None
    try:
        sender(kind=row.kind, config=row.config, secret_ref=row.secret_ref, organization_id=row.organization_id,
               note=note, settings=settings)
    except channels.ChannelError as exc:
        code = exc.code
    audit_service.record(db, "notification.test_sent", outcome="success" if code is None else "failure", actor=user,
                         organization_id=row.organization_id, detail=f"test notification to channel {row.name} ({row.kind})",
                         metadata={"channel_id": str(row.id), "kind": row.kind, "error_code": code})
    db.commit()
    return s.TestResult(ok=code is None, error_code=code)
