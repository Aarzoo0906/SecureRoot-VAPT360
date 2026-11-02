"""Authorization schemas.

An authorization record is metadata about a written permission: who granted
it, for which project, and for which period. It is NOT the document itself
and the API never verifies the document; `document_reference` is a label.
"""
import uuid
from datetime import datetime
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.enums import AuthorizationStatus

# "expired" and "pending" are derived at evaluation time and never stored.
EffectiveStatus = Literal["draft", "pending", "active", "expired", "revoked"]


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    value = " ".join(value.split())
    return value or None


def _window_ordered(valid_from: datetime | None, valid_until: datetime | None) -> None:
    if valid_from is not None and valid_until is not None and valid_from > valid_until:
        raise ValueError("valid_from must be on or before valid_until")


class AuthorizationCreate(BaseModel):
    """Body for POST /projects/{project_id}/authorizations. The project comes
    from the URL only; approver identity and timestamps are never accepted."""

    model_config = ConfigDict(extra="forbid")

    reference: str = Field(min_length=1, max_length=100)
    authorized_party: str = Field(min_length=1, max_length=200)
    authorized_by_name: str = Field(min_length=1, max_length=150)
    valid_from: AwareDatetime
    valid_until: AwareDatetime
    document_reference: str | None = Field(default=None, max_length=500)
    status: Literal["draft", "active"] = "draft"

    @field_validator("reference", "authorized_party", "authorized_by_name")
    @classmethod
    def _required_text(cls, value: str) -> str:
        cleaned = _clean(value)
        if cleaned is None:
            raise ValueError("must not be blank")
        return cleaned

    @field_validator("document_reference")
    @classmethod
    def _optional_text(cls, value: str | None) -> str | None:
        return _clean(value)

    @model_validator(mode="after")
    def _check_window(self) -> "AuthorizationCreate":
        _window_ordered(self.valid_from, self.valid_until)
        return self


class AuthorizationUpdate(BaseModel):
    """PATCH semantics. The project cannot be changed and `revoked` cannot be
    set here (use the revoke endpoint so the reason is recorded). Any change
    invalidates the current scope approval."""

    model_config = ConfigDict(extra="forbid")

    reference: str | None = Field(default=None, min_length=1, max_length=100)
    authorized_party: str | None = Field(default=None, min_length=1, max_length=200)
    authorized_by_name: str | None = Field(default=None, min_length=1, max_length=150)
    valid_from: AwareDatetime | None = None
    valid_until: AwareDatetime | None = None
    document_reference: str | None = Field(default=None, max_length=500)
    status: Literal["draft", "active"] | None = None

    @field_validator("reference", "authorized_party", "authorized_by_name")
    @classmethod
    def _required_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = _clean(value)
        if cleaned is None:
            raise ValueError("must not be blank")
        return cleaned

    @field_validator("document_reference")
    @classmethod
    def _optional_text(cls, value: str | None) -> str | None:
        return _clean(value)

    @model_validator(mode="after")
    def _at_least_one_field(self) -> "AuthorizationUpdate":
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        for name in ("reference", "authorized_party", "authorized_by_name", "valid_from",
                     "valid_until", "status"):
            if name in self.model_fields_set and getattr(self, name) is None:
                raise ValueError(f"{name} cannot be null")
        _window_ordered(self.valid_from, self.valid_until)
        return self


class AuthorizationRevoke(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=2000)

    @field_validator("reason")
    @classmethod
    def _reason_not_blank(cls, value: str) -> str:
        cleaned = _clean(value)
        if cleaned is None:
            raise ValueError("reason must not be blank")
        return cleaned


class AuthorizationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    reference: str
    authorized_party: str
    authorized_by_name: str
    valid_from: datetime
    valid_until: datetime
    document_reference: str | None
    status: AuthorizationStatus
    # Derived server-side from status + validity window at response time.
    effective_status: EffectiveStatus
    created_by_id: uuid.UUID | None
    revoked_at: datetime | None
    revoked_by_id: uuid.UUID | None
    revoke_reason: str | None
    # The approval that is current right now, if any.
    current_approval_id: uuid.UUID | None
    current_approval_version: int | None
    created_at: datetime
    updated_at: datetime
