"""Worker status responses (operational readiness milestone).

System-level operational data, not project data. Every authenticated user
sees the summary; only administrators see the per-worker list. Neither
contains hostnames, addresses, paths, settings or credentials.
"""
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel

WorkerState = Literal["starting", "healthy", "shutting_down", "stopped", "stale"]


class WorkerSummary(BaseModel):
    worker_id: str
    state: WorkerState
    started_at: datetime
    last_heartbeat_at: datetime
    stopped_at: datetime | None
    current_job_id: uuid.UUID | None
    jobs_processed: int


class WorkerStatusResponse(BaseModel):
    status: Literal["operational", "stale", "unavailable"]
    any_healthy: bool
    healthy_workers: int
    starting_workers: int
    shutting_down_workers: int
    stale_workers: int
    any_stale: bool
    last_heartbeat_at: datetime | None
    stale_after_seconds: int
    checked_at: datetime
    message: str
    # Administrators only; null for everyone else.
    workers: list[WorkerSummary] | None = None
