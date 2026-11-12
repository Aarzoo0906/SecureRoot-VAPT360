"""Scan job orchestration: creation, lifecycle transitions, cancellation.

Creation is the only place a job enters the system and it always goes
through `scope_service.validate_asset_for_scan`. The project row is locked
for the whole operation; every authorization and scope mutation takes the
same lock, so a revocation or scope change cannot interleave between the
check and the insert.

No scanner is executed here. Transitions other than `cancel` are reserved
for backend code (the future worker) and are not reachable over HTTP.
"""
import re
import uuid
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.enums import ScanStatus, UserRole
from app.models.scan_job import ScanJob
from app.models.user import User
from app.schemas.scan_job import ScanJobCreate
from app.services import audit_service, scan_profile_service, scope_service
from app.services.authorization_service import utcnow
from app.services.exceptions import (
    ConflictError,
    NotFoundError,
    PermissionDenied,
    QueueUnavailable,
    ValidationFailed,
)
from app.services.project_service import get_project, lock_project
from app.services.queue import QueueSubmissionError, get_queue

TERMINAL_STATES: frozenset[ScanStatus] = frozenset(
    {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}
)

# The only legal moves. Terminal states have no exits.
TRANSITIONS: dict[ScanStatus, frozenset[ScanStatus]] = {
    ScanStatus.QUEUED: frozenset({ScanStatus.RUNNING, ScanStatus.CANCELLED, ScanStatus.FAILED}),
    ScanStatus.RUNNING: frozenset({ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}),
    ScanStatus.COMPLETED: frozenset(),
    ScanStatus.FAILED: frozenset(),
    ScanStatus.CANCELLED: frozenset(),
}

MAX_ERROR_LENGTH = 500
_TRACE_MARKERS = ("traceback", "file \"", "  at ", "stack:")


def sanitize_error(message: str | None) -> str | None:
    """Keep a one-line, bounded, trace-free summary for API consumers."""
    if message is None:
        return None
    first_line = message.strip().splitlines()[0] if message.strip() else ""
    lowered = first_line.lower()
    if any(marker in lowered for marker in _TRACE_MARKERS):
        first_line = "Scan failed; see server logs"
    first_line = re.sub(r"\s+", " ", first_line)
    return first_line[:MAX_ERROR_LENGTH] or None


# --------------------------------------------------------------------------
# Reads
# --------------------------------------------------------------------------
def get_scan_job(db: Session, job_id: uuid.UUID) -> ScanJob:
    job = db.get(ScanJob, job_id)
    if job is None:
        raise NotFoundError("Scan job not found")
    return job


def list_scan_jobs_for_project(
    db: Session,
    project_id: uuid.UUID,
    *,
    limit: int,
    offset: int,
    status: ScanStatus | None = None,
) -> list[ScanJob]:
    get_project(db, project_id)  # 404 if the parent does not exist
    stmt = select(ScanJob).where(ScanJob.project_id == project_id)
    if status is not None:
        stmt = stmt.where(ScanJob.status == status)
    stmt = stmt.order_by(ScanJob.created_at.desc()).limit(limit).offset(offset)
    return list(db.scalars(stmt))


# --------------------------------------------------------------------------
# Creation
# --------------------------------------------------------------------------
def create_scan_job(
    db: Session, project_id: uuid.UUID, data: ScanJobCreate, requested_by: User
) -> ScanJob:
    # 1. Project exists; lock it so authorization state cannot change under us.
    project = lock_project(db, project_id)

    # 2-3. Asset exists and belongs to this project.
    asset = db.get(Asset, data.asset_id)
    if asset is None:
        raise NotFoundError("Asset not found")
    if asset.project_id != project.id:
        raise ValidationFailed("Asset belongs to a different project")

    # 4-5. Profile exists, is enabled and supports the asset type.
    profile = scan_profile_service.get_profile(db, data.profile_id)
    scan_profile_service.assert_profile_usable(profile, asset.asset_type)
    config = scan_profile_service.effective_config(profile, data.config_overrides)

    # 7-8. Authorization and scope approval, evaluated now, under the lock.
    # Raises ScanNotAuthorized; nothing is created in that case.
    decision = scope_service.validate_asset_for_scan(db, asset.id, profile.module)

    job = ScanJob(
        project_id=project.id,
        asset_id=asset.id,
        profile_id=profile.id,
        module=profile.module,
        scanner=profile.scanner_adapter,
        config=config,
        status=ScanStatus.QUEUED,
        requested_by_id=requested_by.id,
        authorization_id=decision.authorization_id,
        scope_approval_id=decision.approval_id,
        queued_at=utcnow(),
    )
    db.add(job)
    try:
        db.commit()  # releases the project lock
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("Scan job could not be recorded") from exc
    db.refresh(job)

    # Announce to the queue. The row already exists, so a failure here is
    # recorded on the job instead of leaving a phantom queued entry.
    _submit(db, job)
    return job


def _submit(db: Session, job: ScanJob) -> None:
    if job.queue_reference is not None:
        return  # never submit twice
    try:
        reference = get_queue().submit(job)
    except QueueSubmissionError as exc:
        transition(db, job, ScanStatus.FAILED, error_message="Queue submission failed")
        raise QueueUnavailable("Scan job was recorded but could not be queued; it is marked failed") from exc
    job.queue_reference = reference
    audit_service.record(
        db, "scan_job.queued", outcome="success", detail="scan job queued",
        actor=db.get(User, job.requested_by_id) if job.requested_by_id else None,
        project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
        metadata={"module": job.module.value, "scanner": job.scanner, "queue_reference": reference},
    )
    db.commit()
    db.refresh(job)


# --------------------------------------------------------------------------
# Lifecycle
# --------------------------------------------------------------------------
def transition(
    db: Session,
    job: ScanJob,
    new_status: ScanStatus,
    *,
    error_message: str | None = None,
    actor: User | None = None,
    worker_id: str | None = None,
) -> ScanJob:
    """The only way a job's status changes. Enforces TRANSITIONS and stamps
    lifecycle timestamps. Backend-only; routes expose just `cancel`."""
    if new_status not in TRANSITIONS[job.status]:
        raise ConflictError(
            f"Cannot move scan job from '{job.status.value}' to '{new_status.value}'"
        )
    now: datetime = utcnow()
    job.status = new_status
    if new_status is ScanStatus.RUNNING:
        job.started_at = now
        job.worker_id = worker_id
    if new_status in TERMINAL_STATES:
        job.finished_at = now
    if new_status is ScanStatus.CANCELLED:
        job.cancelled_at = now
        job.cancelled_by_id = actor.id if actor is not None else None
    if new_status is ScanStatus.FAILED:
        job.error_message = sanitize_error(error_message) or "Scan failed"
    db.commit()
    db.refresh(job)
    return job


def cancel_scan_job(db: Session, job_id: uuid.UUID, actor: User, reason: str | None = None) -> ScanJob:
    """Users may cancel only queued jobs; a running job needs the worker to
    stop it (worker milestone). Admins may cancel any queued job, analysts
    only their own."""
    job = get_scan_job(db, job_id)
    if actor.role is not UserRole.ADMIN and job.requested_by_id != actor.id:
        raise PermissionDenied("Only an administrator or the requesting user can cancel this job")
    if job.status is not ScanStatus.QUEUED:
        raise ConflictError(f"Only queued jobs can be cancelled (job is '{job.status.value}')")
    if reason:
        job.error_message = sanitize_error(f"Cancelled: {reason}")
    audit_service.record(
        db, "scan_job.cancelled", outcome="success", detail=f"cancelled by user: {reason or 'no reason given'}",
        actor=actor, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
    )
    return transition(db, job, ScanStatus.CANCELLED, actor=actor)


def claim_next_job(db: Session, worker_id: str, *, lease_seconds: int = 900) -> ScanJob | None:
    """Worker-side claim for the database queue. Atomically moves the oldest
    queued job to running under a lease; concurrent workers skip each
    other's rows, so a job can only ever be claimed once."""
    job = db.scalar(
        select(ScanJob)
        .where(ScanJob.status == ScanStatus.QUEUED)
        .order_by(ScanJob.queued_at, ScanJob.created_at)
        .with_for_update(skip_locked=True)
        .limit(1)
    )
    if job is None:
        return None
    now = utcnow()
    job.lease_expires_at = now + timedelta(seconds=lease_seconds)
    job.heartbeat_at = now
    return transition(db, job, ScanStatus.RUNNING, worker_id=worker_id)


def renew_lease(
    db: Session, job_id: uuid.UUID, worker_id: str, *, lease_seconds: int = 900
) -> bool:
    """Extend the lease with one ownership-checked UPDATE. Returns False when
    the job is not running under `worker_id` any more (recovered by another
    worker, cancelled, or finished), in which case nothing is changed.

    The ownership predicate is in the SQL itself, so two workers can never
    both believe they hold the lease: the row's `worker_id` is the single
    source of truth and the UPDATE is atomic."""
    now = utcnow()
    result = db.execute(
        update(ScanJob)
        .where(
            ScanJob.id == job_id,
            ScanJob.status == ScanStatus.RUNNING,
            ScanJob.worker_id == worker_id,
        )
        .values(heartbeat_at=now, lease_expires_at=now + timedelta(seconds=lease_seconds))
    )
    db.commit()
    return result.rowcount == 1


def heartbeat(db: Session, job: ScanJob, worker_id: str, *, lease_seconds: int = 900) -> None:
    """ORM convenience over `renew_lease` for code that holds the job object.
    Raises ConflictError when this worker does not own the job."""
    if not renew_lease(db, job.id, worker_id, lease_seconds=lease_seconds):
        raise ConflictError("Cannot heartbeat a job this worker does not own")
    db.refresh(job)
