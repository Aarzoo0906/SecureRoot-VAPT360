"""Queue abstraction for scan jobs.

The database is the system of record: a job exists as a `scan_jobs` row with
status `queued` before any backend sees it, so it can never be lost or
duplicated by the broker. Backends only *announce* work.

Backends
--------
* `DatabaseQueue` (default, `QUEUE_BACKEND=database`): no broker. Workers
  claim work with `scan_job_service.claim_next_job`, which uses
  `SELECT ... FOR UPDATE SKIP LOCKED`, so several workers can poll safely.
* Redis/RQ is reserved (`QUEUE_BACKEND=redis_rq`) for the worker milestone.
  It is not wired in today: no Redis service exists in docker-compose and the
  dependency is not installed, so selecting it fails fast at startup rather
  than silently doing nothing.

No backend executes anything. Submission returns an opaque reference that is
stored exactly once on the job.
"""
from typing import Protocol

from app.core.config import get_settings
from app.models.scan_job import ScanJob


class QueueSubmissionError(Exception):
    """The backend could not accept the job. The caller marks the job failed."""


class QueueBackend(Protocol):
    name: str

    def submit(self, job: ScanJob) -> str:
        """Announce `job` and return a backend reference. Must be idempotent
        at the caller level: callers only submit jobs without a reference."""
        ...


class DatabaseQueue:
    """The scan_jobs table is the queue. The reference is the job id itself."""

    name = "database"

    def submit(self, job: ScanJob) -> str:
        if job.queue_reference is not None:
            raise QueueSubmissionError("job already submitted")
        return f"db:{job.id}"


def get_queue() -> QueueBackend:
    backend = get_settings().queue_backend
    if backend == "database":
        return DatabaseQueue()
    raise RuntimeError(f"queue backend '{backend}' is not available in this build")
