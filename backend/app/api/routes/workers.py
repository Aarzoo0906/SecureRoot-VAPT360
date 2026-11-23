"""Background worker status (operational readiness milestone).

GET /api/v1/workers/status: any authenticated user. It is system-level
information (is anything able to execute queued jobs?), so it is not
project-filtered, and it reveals no project data: counts, states and
timestamps only. The per-worker list, which includes the id of the job a
worker is running, is returned to administrators only.
"""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.user import User
from app.schemas.worker import WorkerStatusResponse, WorkerSummary
from app.services import worker_registry_service

router = APIRouter(prefix="/workers", tags=["workers"])

MESSAGES = {
    "operational": "Background worker operational.",
    "unavailable": "No background worker is currently available. New assessments may remain queued.",
    "stale": "Worker heartbeat is stale. Background job execution may be interrupted.",
}


@router.get("/status", response_model=WorkerStatusResponse)
def worker_status(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    summary = worker_registry_service.status_summary(db, stale_seconds=get_settings().worker_stale_seconds)
    # Per-worker detail is shared platform infrastructure: super admin only
    # (2026-11-23). Every signed-in user still sees the aggregate status.
    is_admin = current_user.role is UserRole.SUPER_ADMIN
    return WorkerStatusResponse(
        status=summary.status,
        any_healthy=summary.healthy_workers > 0,
        healthy_workers=summary.healthy_workers,
        starting_workers=summary.starting_workers,
        shutting_down_workers=summary.shutting_down_workers,
        stale_workers=summary.stale_workers,
        any_stale=summary.stale_workers > 0,
        last_heartbeat_at=summary.last_heartbeat_at,
        stale_after_seconds=summary.stale_after_seconds,
        checked_at=summary.checked_at,
        message=MESSAGES[summary.status],
        workers=[WorkerSummary(**w) for w in summary.workers] if is_admin else None,
    )
