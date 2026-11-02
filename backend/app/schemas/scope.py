"""Scope entry, scope approval and asset authorization-status schemas."""
import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.enums import AssetType, AuthorizationStatus, ScanModule, ScopeDecision


class ScopeEntryCreate(BaseModel):
    """Body for POST /authorizations/{authorization_id}/scope. The project is
    implied by the authorization; the asset must already belong to it."""

    model_config = ConfigDict(extra="forbid")

    asset_id: uuid.UUID
    decision: ScopeDecision
    reason: str | None = Field(default=None, max_length=2000)

    @field_validator("reason")
    @classmethod
    def _clean_reason(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = " ".join(value.split())
        return value or None

    @model_validator(mode="after")
    def _exclusions_need_reason(self) -> "ScopeEntryCreate":
        if self.decision is ScopeDecision.EXCLUDED and self.reason is None:
            raise ValueError("reason is required when decision is excluded")
        return self


class ScopeEntryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    authorization_id: uuid.UUID
    project_id: uuid.UUID
    asset_id: uuid.UUID
    asset_type: AssetType
    asset_target: str
    decision: ScopeDecision
    reason: str | None
    created_by_id: uuid.UUID | None
    created_at: datetime


class ScopeApprovalResponse(BaseModel):
    """One immutable approval revision. `is_current` is false once any later
    change to the authorization or its scope has invalidated it."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    authorization_id: uuid.UUID
    version: int
    approved_by_id: uuid.UUID | None
    approved_by_name: str
    approved_by_email: str
    approved_at: datetime
    authorization_snapshot: dict[str, Any]
    entries_snapshot: list[dict[str, Any]]
    invalidated_at: datetime | None
    invalidation_reason: str | None
    is_current: bool


class AuthorizationEvaluation(BaseModel):
    """How one authorization in the project bears on the asset."""

    authorization_id: uuid.UUID
    reference: str
    status: AuthorizationStatus
    outcome: str
    detail: str


class AssetAuthorizationStatus(BaseModel):
    """Answer to "may this asset be scanned right now, and why (not)?"."""

    asset_id: uuid.UUID
    project_id: uuid.UUID
    asset_type: AssetType
    target: str
    scan_module: ScanModule | None
    approved: bool
    reason: str
    detail: str
    authorization_id: uuid.UUID | None
    authorization_reference: str | None
    approval_id: uuid.UUID | None
    approval_version: int | None
    approved_by_id: uuid.UUID | None
    approved_at: datetime | None
    evaluated_at: datetime
    evaluations: list[AuthorizationEvaluation]
