import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class AuditEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    occurred_at: datetime
    event_type: str
    actor_type: str
    actor_id: uuid.UUID | None
    worker_id: str | None
    project_id: uuid.UUID | None
    scan_job_id: uuid.UUID | None
    asset_id: uuid.UUID | None
    outcome: str
    detail: str
    metadata: dict[str, Any]
