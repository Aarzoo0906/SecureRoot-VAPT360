"""Worker liveness registry: registration, heartbeat, state, stale detection.

All timestamps here come from the database clock (`now()`), so freshness is
judged by one clock no matter how many worker hosts there are. Every write
by a worker is conditioned on its `instance_id`, the random token of the
process that registered, so a duplicate process can never corrupt a live
row (see app/models/worker_instance.py).

Nothing in this module exposes host data: the status summary carries
counts, states and timestamps only.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import and_, delete, func, literal_column, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.models.worker_instance import ACTIVE_STATES, WORKER_STATES, WorkerInstance
from app.services import audit_service, scan_job_service

# A status summary looks at workers seen within this window, plus the most
# recent one ever, so a crash from last month does not keep the UI "stale"
# forever and a long-dead deployment is reported as "unavailable".
STATUS_WINDOW = timedelta(hours=24)
STALE_SCAN_LIMIT = 50


class WorkerIdInUse(RuntimeError):
    """Another live process already holds this worker id."""


@dataclass
class Registration:
    worker: WorkerInstance
    took_over: bool
    failed_jobs: list = field(default_factory=list)


def db_now(db: Session) -> datetime:
    return db.execute(select(func.now())).scalar_one()


def effective_state(row: WorkerInstance, now: datetime, stale_seconds: int) -> str:
    """Stored state, except that an active row whose heartbeat is too old
    is reported as stale (abrupt termination)."""
    if row.state in ACTIVE_STATES and row.last_heartbeat_at < now - timedelta(seconds=stale_seconds):
        return "stale"
    return row.state


# --------------------------------------------------------------------------
# Worker side
# --------------------------------------------------------------------------
def register(
    db: Session, worker_id: str, instance_id: uuid.UUID, *, version: str | None,
    stale_seconds: int, retention_days: int,
) -> Registration:
    """Insert the worker's row in state `starting`, or take over a row of the
    same id whose previous process is stopped or stale. Refuses (raises
    WorkerIdInUse) when that id has a fresh heartbeat. Commits."""
    now = db_now(db)
    # Housekeeping, bounded by the retention setting: one row per process
    # start would otherwise accumulate for ever.
    db.execute(delete(WorkerInstance).where(
        WorkerInstance.state.in_(("stopped", "stale")),
        WorkerInstance.last_heartbeat_at < now - timedelta(days=retention_days),
        WorkerInstance.worker_id != worker_id,
    ))
    cutoff = now - timedelta(seconds=stale_seconds)
    values = dict(worker_id=worker_id, instance_id=instance_id, state="starting", version=version,
                  started_at=now, last_heartbeat_at=now, stopped_at=None, current_job_id=None, jobs_processed=0)
    stmt = pg_insert(WorkerInstance).values(**values)
    stmt = stmt.on_conflict_do_update(
        index_elements=[WorkerInstance.worker_id],
        set_={k: stmt.excluded[k] for k in values if k != "worker_id"},
        where=or_(WorkerInstance.state.in_(("stopped", "stale")), WorkerInstance.last_heartbeat_at < cutoff),
    ).returning(WorkerInstance.id, literal_column("(xmax = 0)").label("inserted"))
    row = db.execute(stmt).first()
    if row is None:
        db.rollback()
        raise WorkerIdInUse(f"worker id '{worker_id}' is held by a live worker (heartbeat within {stale_seconds}s)")
    took_over = not row.inserted
    failed = scan_job_service.fail_jobs_of_previous_instance(db, worker_id) if took_over else []
    for job in failed:
        audit_service.record(
            db, "worker.recovery", outcome="failure",
            detail="job owned by a previous process of this worker id; marked failed at restart",
            worker_id=worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
            metadata={"reason": "worker_restarted"},
        )
    audit_service.record(
        db, "worker.registered", outcome="success",
        detail="worker registered" + (" (took over a stopped or stale registration)" if took_over else ""),
        worker_id=worker_id,
        metadata={"took_over": took_over, "jobs_failed_at_takeover": len(failed), "version": version or ""},
    )
    db.commit()
    worker = db.scalar(select(WorkerInstance).where(WorkerInstance.worker_id == worker_id)
                       .execution_options(populate_existing=True))
    return Registration(worker=worker, took_over=took_over, failed_jobs=failed)


def _mine(worker_id: str, instance_id: uuid.UUID):
    return and_(WorkerInstance.worker_id == worker_id, WorkerInstance.instance_id == instance_id,
                WorkerInstance.state != "stopped")


def heartbeat(
    db: Session, worker_id: str, instance_id: uuid.UUID, *, state: str, current_job_id: uuid.UUID | None,
) -> bool:
    """Refresh last_heartbeat_at and restate the worker's own view of its
    state (which also repairs a `stale` mark set while it was frozen).
    False means this process no longer owns the row (taken over or
    stopped). Commits."""
    if state not in ACTIVE_STATES:
        raise ValueError(f"heartbeat state must be one of {ACTIVE_STATES}")
    result = db.execute(
        update(WorkerInstance).where(_mine(worker_id, instance_id))
        .values(last_heartbeat_at=func.now(), state=state, current_job_id=current_job_id)
        .execution_options(synchronize_session=False)
    )
    db.commit()
    return result.rowcount == 1


def set_state(db: Session, worker_id: str, instance_id: uuid.UUID, state: str) -> bool:
    """Owned state change (healthy, shutting_down, stopped). Commits."""
    if state not in WORKER_STATES or state == "stale":
        raise ValueError("a worker cannot mark itself stale")
    values: dict = {"state": state, "last_heartbeat_at": func.now()}
    if state == "stopped":
        values.update(stopped_at=func.now(), current_job_id=None)
    result = db.execute(
        update(WorkerInstance).where(_mine(worker_id, instance_id)).values(**values)
        .execution_options(synchronize_session=False)
    )
    db.commit()
    return result.rowcount == 1


def record_job_finished(db: Session, worker_id: str, instance_id: uuid.UUID) -> None:
    db.execute(
        update(WorkerInstance).where(_mine(worker_id, instance_id))
        .values(jobs_processed=WorkerInstance.jobs_processed + 1, current_job_id=None)
        .execution_options(synchronize_session=False)
    )
    db.commit()


def mark_stale_workers(db: Session, *, detector_worker_id: str, stale_seconds: int) -> list[str]:
    """Persist `stale` for active rows whose heartbeat is too old, with one
    audit event each (bounded per pass). The detector never marks itself.
    Commits when anything changed."""
    now = db_now(db)
    candidates = list(db.scalars(
        select(WorkerInstance)
        .where(WorkerInstance.state.in_(ACTIVE_STATES),
               WorkerInstance.last_heartbeat_at < now - timedelta(seconds=stale_seconds),
               WorkerInstance.worker_id != detector_worker_id)
        .order_by(WorkerInstance.last_heartbeat_at).limit(STALE_SCAN_LIMIT)
        .with_for_update(skip_locked=True)
    ))
    marked = []
    for row in candidates:
        previous = row.state
        row.state = "stale"
        audit_service.record(
            db, "worker.stale_detected", outcome="failure",
            detail=f"worker {row.worker_id} missed its heartbeat for more than {stale_seconds}s",
            worker_id=detector_worker_id,
            metadata={"stale_worker_id": row.worker_id, "previous_state": previous,
                      "last_heartbeat_at": row.last_heartbeat_at.isoformat()},
        )
        marked.append(row.worker_id)
    if marked:
        db.commit()
    return marked


# --------------------------------------------------------------------------
# Read side (API)
# --------------------------------------------------------------------------
@dataclass
class WorkerStatusSummary:
    status: str                       # operational | stale | unavailable
    healthy_workers: int
    starting_workers: int
    shutting_down_workers: int
    stale_workers: int
    last_heartbeat_at: datetime | None
    stale_after_seconds: int
    checked_at: datetime
    workers: list[dict]


def status_summary(db: Session, *, stale_seconds: int) -> WorkerStatusSummary:
    now = db_now(db)
    recent = list(db.scalars(
        select(WorkerInstance).where(WorkerInstance.last_heartbeat_at >= now - STATUS_WINDOW)
        .order_by(WorkerInstance.last_heartbeat_at.desc())
    ))
    latest = db.scalar(select(WorkerInstance).order_by(WorkerInstance.last_heartbeat_at.desc()).limit(1))
    rows = recent or ([latest] if latest is not None else [])
    counts = {"healthy": 0, "starting": 0, "shutting_down": 0, "stale": 0}
    workers = []
    for row in rows:
        state = effective_state(row, now, stale_seconds)
        if state in counts:
            counts[state] += 1
        workers.append({
            "worker_id": row.worker_id, "state": state, "started_at": row.started_at,
            "last_heartbeat_at": row.last_heartbeat_at, "stopped_at": row.stopped_at,
            "current_job_id": row.current_job_id, "jobs_processed": row.jobs_processed,
        })
    if counts["healthy"]:
        status = "operational"
    elif rows and effective_state(rows[0], now, stale_seconds) == "stale":
        status = "stale"   # the most recent worker died without stopping
    else:
        status = "unavailable"
    return WorkerStatusSummary(
        status=status, healthy_workers=counts["healthy"], starting_workers=counts["starting"],
        shutting_down_workers=counts["shutting_down"], stale_workers=counts["stale"],
        last_heartbeat_at=rows[0].last_heartbeat_at if rows else None,
        stale_after_seconds=stale_seconds, checked_at=now, workers=workers,
    )
