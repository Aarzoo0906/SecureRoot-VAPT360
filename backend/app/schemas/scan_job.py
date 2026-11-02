import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import ScanModule, ScanStatus


class ScanJobCreate(BaseModel):
    """Body for POST /projects/{project_id}/scan-jobs.

    Only the asset, the profile and optional overrides are accepted. Status,
    queue data, worker, timestamps, requester and the authorization that
    permits the job are all determined server-side (extra="forbid")."""

    model_config = ConfigDict(extra="forbid")

    asset_id: uuid.UUID
    profile_id: uuid.UUID
    # Validated against the profile's module schema after merging.
    config_overrides: dict[str, Any] | None = None

    @field_validator("config_overrides")
    @classmethod
    def _overrides_shape(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        if len(value) > 20:
            raise ValueError("config_overrides may contain at most 20 keys")
        return value


class ScanJobCancel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)

    @field_validator("reason")
    @classmethod
    def _clean(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return " ".join(value.split()) or None


class ScanJobResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    asset_id: uuid.UUID
    profile_id: uuid.UUID | None
    module: ScanModule
    scanner: str
    status: ScanStatus
    config: dict[str, Any]
    requested_by_id: uuid.UUID | None
    authorization_id: uuid.UUID | None
    scope_approval_id: uuid.UUID | None
    queue_reference: str | None
    worker_id: str | None
    queued_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    cancelled_at: datetime | None
    cancelled_by_id: uuid.UUID | None
    error_message: str | None
    created_at: datetime
    updated_at: datetime
