"""Append-only audit trail.

`record` is the single write path. It redacts metadata values, bounds the
detail text, and only flushes: the caller's transaction decides when the
event becomes durable, so an event is committed together with the state
change it describes. There is no update or delete function on purpose.
"""
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.audit_event import AuditEvent
from app.models.user import User
from app.workers.redaction import redact_mapping, redact_text

ActorType = Literal["user", "worker", "system"]
Outcome = Literal["success", "failure", "denied"]

MAX_DETAIL = 500
MAX_METADATA_KEYS = 30


def record(
    db: Session,
    event_type: str,
    *,
    outcome: Outcome,
    detail: str,
    actor: User | None = None,
    worker_id: str | None = None,
    project_id: uuid.UUID | None = None,
    scan_job_id: uuid.UUID | None = None,
    asset_id: uuid.UUID | None = None,
    metadata: dict[str, Any] | None = None,
    organization_id: uuid.UUID | None = None,
) -> AuditEvent:
    if actor is not None:
        actor_type: ActorType = "user"
    elif worker_id is not None:
        actor_type = "worker"
    else:
        actor_type = "system"

    # Tenant (2026-11-23): explicit, else the project's, else the actor's
    # organisation. NULL only for platform events (worker lifecycle, platform
    # administration by a super admin).
    if organization_id is None and project_id is not None:
        from app.models.project import Project
        organization_id = db.scalar(select(Project.organization_id).where(Project.id == project_id))
    if organization_id is None and scan_job_id is not None:
        from app.models.project import Project
        from app.models.scan_job import ScanJob
        organization_id = db.scalar(select(Project.organization_id).join(ScanJob, ScanJob.project_id == Project.id)
                                    .where(ScanJob.id == scan_job_id))
    if organization_id is None and actor is not None:
        organization_id = actor.organization_id

    safe_meta = redact_mapping(dict(list((metadata or {}).items())[:MAX_METADATA_KEYS]))
    event = AuditEvent(
        # Client-side clock: PostgreSQL now() is the transaction start time,
        # which would give every event in one transaction the same stamp.
        occurred_at=datetime.now(UTC),
        event_type=event_type[:64],
        actor_type=actor_type,
        actor_id=actor.id if actor is not None else None,
        organization_id=organization_id,
        worker_id=worker_id,
        project_id=project_id,
        scan_job_id=scan_job_id,
        asset_id=asset_id,
        outcome=outcome,
        detail=redact_text(" ".join(detail.split()))[:MAX_DETAIL] or event_type,
        metadata_=safe_meta,
    )
    db.add(event)
    db.flush()
    return event


def list_events(
    db: Session,
    *,
    project_id: uuid.UUID | None = None,
    scan_job_id: uuid.UUID | None = None,
    event_type: str | None = None,
    limit: int = 100,
    offset: int = 0,
    organization_id: uuid.UUID | None = None,
    platform: bool = False,
) -> list[AuditEvent]:
    """`organization_id`: that tenant's events. `platform=True`: platform-level
    events only (organization_id IS NULL). One of the two is always required."""
    stmt = select(AuditEvent).order_by(AuditEvent.occurred_at.desc(), AuditEvent.id)
    if platform:
        stmt = stmt.where(AuditEvent.organization_id.is_(None))
    elif organization_id is not None:
        stmt = stmt.where(AuditEvent.organization_id == organization_id)
    else:
        raise ValueError("list_events needs an organisation or the platform scope")
    if project_id is not None:
        stmt = stmt.where(AuditEvent.project_id == project_id)
    if scan_job_id is not None:
        stmt = stmt.where(AuditEvent.scan_job_id == scan_job_id)
    if event_type is not None:
        stmt = stmt.where(AuditEvent.event_type == event_type)
    return list(db.scalars(stmt.limit(limit).offset(offset)))
