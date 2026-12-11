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
from collections.abc import Collection
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.enums import ScanModule, ScanStatus, UserRole
from app.models.scan_job import JOB_OUTCOMES, ScanJob
from app.models.user import User
from app.schemas.scan_job import ScanJobCreate
from app.services import audit_service, scan_profile_service, scope_service
from app.workers.redaction import redact_text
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
    # Day 27 fix: redact before anything is cut, so a credential in an adapter
    # or service message can never be persisted (or half-persisted) here.
    message = redact_text(message) or ""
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
ACTIVE_STATUSES = (ScanStatus.QUEUED, ScanStatus.RUNNING)


def assert_no_active_duplicate(db: Session, asset_id: uuid.UUID, profile_id: uuid.UUID, config: dict) -> None:
    """Refuse a job identical to one still queued or running (RW-12).

    Callers must hold the project lock (`lock_project`) so the check and the
    insert are serialised with any other creation for the same project.
    """
    active = db.execute(
        select(ScanJob.id, ScanJob.config).where(
            ScanJob.asset_id == asset_id,
            ScanJob.profile_id == profile_id,
            ScanJob.status.in_(ACTIVE_STATUSES),
        )
    ).all()
    if any((existing or {}) == (config or {}) for _, existing in active):
        raise ConflictError("An identical scan of this image is already queued or running")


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

    # 6. Mobile static analysis needs the uploaded binary of this very asset;
    # no other profile takes one.
    artifact_id = None
    if profile.scanner_adapter == "mobsf-static":
        from app.services import mobile_artifact_service

        artifact_id = mobile_artifact_service.require_for_job(db, data.artifact_id, asset).id
    elif data.artifact_id is not None:
        raise ValidationFailed("artifact_id is only accepted for mobile static analysis")
    if profile.module is ScanModule.CONTAINER:
        # Phase 3: feature flag, registered + enabled registry, operator allowlist (re-checked by the worker).
        from app.services import container_registry_lookup
        container_registry_lookup.assert_scannable(db, asset)

    # 7-8. Authorization and scope approval, evaluated now, under the lock.
    # Raises ScanNotAuthorized; nothing is created in that case.
    decision = scope_service.validate_asset_for_scan(db, asset.id, profile.module)

    # 9. RW-12: one active container scan per image, profile and effective
    # configuration. Every queued job is created here, under the project lock
    # taken in step 1, so a concurrent request waits for this transaction and
    # then sees its job (READ COMMITTED re-reads per statement). Finished,
    # failed and cancelled jobs never block a retry; a different platform or
    # profile is a different scan.
    if profile.module is ScanModule.CONTAINER:
        assert_no_active_duplicate(db, asset.id, profile.id, config)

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
        artifact_id=artifact_id,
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
    """Admins may cancel any job, analysts only their own.

    * QUEUED: cancelled at once (outcome `cancelled`).
    * RUNNING (final sprint Day 1): a cancellation *request* is recorded. The
      owning worker sees it at its next lease renewal, stops the scanner's
      process tree and finishes the job as CANCELLED. Nothing of a partial
      run is ingested. Asking twice is harmless.
    * Finished jobs cannot be cancelled (409)."""
    job = get_scan_job(db, job_id)
    if actor.role is not UserRole.ADMIN and job.requested_by_id != actor.id:
        raise PermissionDenied("Only an administrator or the requesting user can cancel this job")
    # P1-4 (2026-12-11): row-lock and re-read before deciding. Without the lock a worker could claim the job
    # (QUEUED -> RUNNING, committed) between our read and our write, and we would then overwrite RUNNING with
    # CANCELLED while the scanner runs. With it, a concurrent claim (SKIP LOCKED) skips this row, or we wait for
    # the claim to commit and see RUNNING, in which case a cancellation *request* is recorded below.
    job = _lock_job(db, job.id)
    if job.status is ScanStatus.RUNNING:
        if job.cancel_requested_at is None:
            job.cancel_requested_at = utcnow()
            job.cancel_requested_by_id = actor.id
            audit_service.record(
                db, "scan_job.cancel_requested", outcome="success",
                detail=f"cancellation requested while running: {reason or 'no reason given'}",
                actor=actor, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
            )
            db.commit()
            db.refresh(job)
        return job
    if job.status is not ScanStatus.QUEUED:
        raise ConflictError(f"Only queued or running jobs can be cancelled (job is '{job.status.value}')")
    if reason:
        job.error_message = sanitize_error(f"Cancelled: {reason}")
    job.outcome = "cancelled"
    audit_service.record(
        db, "scan_job.cancelled", outcome="success", detail=f"cancelled by user: {reason or 'no reason given'}",
        actor=actor, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
    )
    return transition(db, job, ScanStatus.CANCELLED, actor=actor)


def _lock_job(db: Session, job_id: uuid.UUID) -> ScanJob:
    """SELECT ... FOR UPDATE with a fresh read (the identity map must not keep a stale status)."""
    job = db.scalar(select(ScanJob).where(ScanJob.id == job_id).with_for_update()
                    .execution_options(populate_existing=True))
    if job is None:  # pragma: no cover - the caller loaded it a moment ago under the same RLS context
        raise NotFoundError("Scan job not found")
    return job


def stop_jobs_for_withdrawn_authorization(
    db: Session, authorization_id: uuid.UUID, *, reason: str, actor: User | None = None,
    asset_id: uuid.UUID | None = None,
) -> dict[str, int]:
    """P1-4: an authorization (or an asset's place in its scope) no longer permits testing.

    RUNNING jobs under it get a cancellation request, which the owning worker sees at its next lease renewal
    (WORKER_HEARTBEAT_SECONDS) and acts on by stopping the scanner's process tree. QUEUED jobs are left as they
    are, by design ("existing jobs are not rewritten by authorization changes"): the worker re-validates
    authorization and scope at claim time and refuses them with an audited outcome (revoked / expired /
    scope_rejected) before any network activity. `asset_id` limits this to one asset. Nothing is deleted; each
    request is audited with the reason. Row locks serialise with the worker. Flushes, does not commit."""
    query = (select(ScanJob)
             .where(ScanJob.authorization_id == authorization_id, ScanJob.status == ScanStatus.RUNNING)
             .order_by(ScanJob.id).with_for_update().execution_options(populate_existing=True))
    if asset_id is not None:
        query = query.where(ScanJob.asset_id == asset_id)
    counts = {"cancel_requested": 0, "already_requested": 0}
    now = utcnow()
    for job in db.scalars(query).all():
        if job.status is not ScanStatus.RUNNING:
            continue
        if job.cancel_requested_at is not None:
            counts["already_requested"] += 1
            continue
        job.cancel_requested_at = now
        job.cancel_requested_by_id = actor.id if actor is not None else None
        audit_service.record(db, "scan_job.cancel_requested", outcome="success",
                             detail=f"cancellation requested while running because {reason}", actor=actor,
                             project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
                             metadata={"reason": reason, "authorization_id": str(authorization_id)})
        counts["cancel_requested"] += 1
    db.flush()
    return counts


def cancel_requested(db: Session, job_id: uuid.UUID) -> bool:
    """Has a user asked to stop this (running) job? One indexed lookup."""
    return db.scalar(select(ScanJob.cancel_requested_at).where(ScanJob.id == job_id)) is not None


def claim_next_job(
    db: Session, worker_id: str, *, lease_seconds: int = 900, modules: Collection[ScanModule] | None = None
) -> ScanJob | None:
    """Worker-side claim for the database queue. Atomically moves the oldest
    queued job to running under a lease; concurrent workers skip each
    other's rows, so a job can only ever be claimed once.

    C-01 (2026-12-10): `modules` restricts the claim to the modules the
    calling worker can run. The filter is in the SQL, so a worker never loads
    or locks a job of a module it does not know, and that job does not block
    the jobs queued behind it (it waits for a capable worker). None keeps the
    previous behaviour (any module); an empty collection claims nothing."""
    query = select(ScanJob).where(ScanJob.status == ScanStatus.QUEUED)
    if modules is not None:
        wanted = sorted({ScanModule(m) for m in modules}, key=lambda m: m.value)
        if not wanted:
            return None
        query = query.where(ScanJob.module.in_(wanted))
    job = db.scalar(
        query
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
    worker, cancelled, or finished) or its lease has already expired, in
    which case nothing is changed.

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
            # An expired lease is a lost lease, even if nobody recovered the
            # job yet: the owner must not resurrect it (operational readiness).
            ScanJob.lease_expires_at > now,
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


# --------------------------------------------------------------------------
# Strict ownership (operational readiness milestone)
#
# Every status change a worker makes goes through one of the functions
# below. Each one carries the full ownership predicate in SQL:
#
#     status = 'running' AND worker_id = :me AND lease_expires_at > now
#
# so a worker that lost its lease (expired, recovered, cancelled, reassigned)
# changes nothing, and two workers can never both finish the same job.
# None of them commits: the caller commits together with its audit events.
# --------------------------------------------------------------------------
def _owned(job_id: uuid.UUID, worker_id: str, now: datetime):
    return (
        ScanJob.id == job_id,
        ScanJob.status == ScanStatus.RUNNING,
        ScanJob.worker_id == worker_id,
        ScanJob.lease_expires_at > now,
    )


def lock_owned_job(db: Session, job_id: uuid.UUID, worker_id: str) -> ScanJob | None:
    """Row-lock the job if, and only if, `worker_id` still owns a live lease.

    Held until the caller's commit or rollback. Recovery selects with
    SKIP LOCKED, so it cannot fail the job while the owner is ingesting and
    completing it; after the commit the job is terminal and recovery ignores
    it. Returns None when ownership is gone."""
    return db.scalar(
        select(ScanJob).where(*_owned(job_id, worker_id, utcnow())).with_for_update()
        .execution_options(populate_existing=True)
    )


def finish_owned_job(
    db: Session, job_id: uuid.UUID, worker_id: str, new_status: ScanStatus, *, error_message: str | None = None,
    outcome: str | None = None,
) -> bool:
    """Move an owned RUNNING job to COMPLETED, FAILED or (user-requested)
    CANCELLED, record its outcome and release its lease, in one conditional
    UPDATE. Returns False (nothing changed) when the worker no longer owns a
    live lease. Does not commit."""
    if new_status not in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED):
        raise ValueError("a worker may only complete, fail or cancel a job")
    if outcome is not None and outcome not in JOB_OUTCOMES:
        raise ValueError(f"unknown job outcome '{outcome}'")
    now = utcnow()
    values: dict = {"status": new_status, "finished_at": now, "lease_expires_at": None, "updated_at": now,
                    "outcome": outcome or {ScanStatus.COMPLETED: "succeeded", ScanStatus.FAILED: "execution_failed",
                                           ScanStatus.CANCELLED: "cancelled"}[new_status]}
    if new_status is ScanStatus.CANCELLED:
        values.update(cancelled_at=now, cancelled_by_id=ScanJob.cancel_requested_by_id,
                      error_message=sanitize_error(error_message) or "Cancelled by user while running")
    if new_status is ScanStatus.FAILED:
        values["error_message"] = sanitize_error(error_message) or "Scan failed"
    result = db.execute(
        update(ScanJob).where(*_owned(job_id, worker_id, now)).values(**values)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        return False
    job = db.get(ScanJob, job_id)
    if job is not None:
        db.refresh(job)  # the identity map must not keep the pre-update status
    return True


def recover_expired_jobs(db: Session, *, limit: int = 50) -> list[tuple[ScanJob, str | None]]:
    """Fail RUNNING jobs whose lease has expired; never retry them.

    Bounded (`limit` per pass). SKIP LOCKED leaves rows an owner is
    finalising alone, and the UPDATE repeats the expiry predicate, so a
    lease renewed between the SELECT and the UPDATE is never overwritten.
    Returns (job, previous_worker_id) pairs. Does not commit."""
    now = utcnow()
    candidates = list(db.scalars(
        select(ScanJob)
        .where(ScanJob.status == ScanStatus.RUNNING, ScanJob.lease_expires_at < now)
        .order_by(ScanJob.lease_expires_at)
        .limit(limit)
        .with_for_update(skip_locked=True)
    ))
    recovered: list[tuple[ScanJob, str | None]] = []
    for job in candidates:
        previous = job.worker_id
        result = db.execute(
            update(ScanJob)
            .where(ScanJob.id == job.id, ScanJob.status == ScanStatus.RUNNING, ScanJob.lease_expires_at < now)
            .values(status=ScanStatus.FAILED, finished_at=now, updated_at=now, outcome="lease_expired",
                    error_message="worker lease expired; execution outcome unknown")
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 1:
            db.refresh(job)
            recovered.append((job, previous))
    return recovered


def fail_jobs_of_previous_instance(db: Session, worker_id: str) -> list[ScanJob]:
    """A worker id being taken over (its previous process stopped or went
    stale) may still own RUNNING jobs. Nobody is executing them any more:
    fail them now instead of waiting for their leases to expire. Called only
    after the registry has granted the takeover. Does not commit."""
    now = utcnow()
    jobs = list(db.scalars(
        select(ScanJob).where(ScanJob.status == ScanStatus.RUNNING, ScanJob.worker_id == worker_id)
        .with_for_update(skip_locked=True)
    ))
    failed = []
    for job in jobs:
        result = db.execute(
            update(ScanJob)
            .where(ScanJob.id == job.id, ScanJob.status == ScanStatus.RUNNING, ScanJob.worker_id == worker_id)
            .values(status=ScanStatus.FAILED, finished_at=now, updated_at=now, lease_expires_at=None,
                    outcome="worker_restarted", error_message="worker restarted; execution outcome unknown")
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 1:
            db.refresh(job)
            failed.append(job)
    return failed
