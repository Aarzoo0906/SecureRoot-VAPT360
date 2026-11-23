import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.audit import AuditEventResponse
from app.services import audit_service

# Read-only. There is deliberately no POST/PATCH/DELETE: audit rows are
# written by services and workers and never edited.
router = APIRouter(prefix="/audit-events", tags=["audit"])


@router.get("", response_model=list[AuditEventResponse])
def list_audit_events(
    project_id: uuid.UUID | None = Query(default=None),
    scan_job_id: uuid.UUID | None = Query(default=None),
    event_type: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Organisation Admin: their own organisation's events only (2026-11-23)."""
    events = audit_service.list_events(
        db, project_id=project_id, scan_job_id=scan_job_id, event_type=event_type, limit=limit, offset=offset,
        organization_id=current_user.organization_id,
    )
    return [
        AuditEventResponse(
            id=e.id, occurred_at=e.occurred_at, event_type=e.event_type, actor_type=e.actor_type,
            actor_id=e.actor_id, worker_id=e.worker_id, project_id=e.project_id, scan_job_id=e.scan_job_id,
            asset_id=e.asset_id, outcome=e.outcome, detail=e.detail, metadata=e.metadata_,
        )
        for e in events
    ]
