"""Notification channel API schemas. Requests are closed (extra="forbid"); responses never carry a secret, a webhook
URL, a token or a file path: only the secret reference NAME and whether the operator has mounted it."""
from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, TypeAdapter, ValidationError, field_validator, model_validator

from app.modules.notifications.events import EVENTS
from app.modules.notifications.secrets import SECRET_REF

Kind = Literal["email", "slack", "teams", "zoho_cliq", "jira"]
Severity = Literal["critical", "high", "medium", "low", "informational"]
MAX_RECIPIENTS = 10
_PROJECT_KEY = re.compile(r"^[A-Z][A-Z0-9_]{1,9}$")
_ISSUE_TYPE = re.compile(r"^[A-Za-z][A-Za-z0-9 -]{0,39}$")
_EMAIL = TypeAdapter(EmailStr)


def normalise_config(kind: str, config: dict[str, Any]) -> dict[str, Any]:
    """The only keys each kind accepts, validated. Raises ValueError."""
    if kind == "email":
        if set(config) != {"recipients"} or not isinstance(config["recipients"], list):
            raise ValueError("an email channel needs config.recipients (a list of addresses)")
        recipients = []
        for raw in config["recipients"]:
            try:
                recipients.append(str(_EMAIL.validate_python(raw)).lower())
            except ValidationError:
                raise ValueError("config.recipients contains an invalid email address") from None
        recipients = sorted(set(recipients))
        if not 1 <= len(recipients) <= MAX_RECIPIENTS:
            raise ValueError(f"config.recipients takes 1 to {MAX_RECIPIENTS} addresses")
        return {"recipients": recipients}
    if kind == "jira":
        if not set(config) <= {"project_key", "issue_type"} or "project_key" not in config:
            raise ValueError("a Jira channel needs config.project_key and optionally config.issue_type")
        key, issue_type = config["project_key"], config.get("issue_type") or "Task"
        if not isinstance(key, str) or not _PROJECT_KEY.match(key):
            raise ValueError("config.project_key must be a Jira project key such as SEC")
        if not isinstance(issue_type, str) or not _ISSUE_TYPE.match(issue_type):
            raise ValueError("config.issue_type must be an issue type name such as Task")
        return {"project_key": key, "issue_type": issue_type}
    if config:
        raise ValueError(f"a {kind} channel takes no config: its webhook URL lives in the operator's secret file")
    return {}


class ChannelCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    kind: Kind
    secret_ref: str | None = Field(default=None, max_length=64)
    config: dict[str, Any] = Field(default_factory=dict)
    events: list[str] = Field(min_length=1, max_length=len(EVENTS))
    min_severity: Severity = "high"
    project_id: uuid.UUID | None = None
    is_enabled: bool = True

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator("events")
    @classmethod
    def _events(cls, value: list[str]) -> list[str]:
        unknown = sorted(set(value) - set(EVENTS))
        if unknown:
            raise ValueError(f"unknown event(s): {', '.join(unknown)}")
        return sorted(set(value))

    @model_validator(mode="after")
    def _shape(self) -> "ChannelCreate":
        if self.kind == "email":
            if self.secret_ref is not None:
                raise ValueError("an email channel takes no secret_ref")
        elif self.secret_ref is None or not SECRET_REF.match(self.secret_ref):
            raise ValueError("secret_ref must be a secret NAME: 1-64 of a-z, 0-9, '_' and '-' (never the URL or token)")
        self.config = normalise_config(self.kind, self.config)
        return self


class ChannelUpdate(BaseModel):
    """Everything but `kind` can change. Omitted fields keep their value."""
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=100)
    secret_ref: str | None = Field(default=None, max_length=64)
    config: dict[str, Any] | None = None
    events: list[str] | None = None
    min_severity: Severity | None = None
    project_id: uuid.UUID | None = None
    is_enabled: bool | None = None


class ChannelOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    kind: Kind
    secret_ref: str | None
    config: dict[str, Any]
    events: list[str]
    min_severity: Severity
    project_id: uuid.UUID | None
    is_enabled: bool
    active_since: datetime
    created_at: datetime
    updated_at: datetime
    # True when the channel can load what it needs: the secret file exists (webhooks, Jira) or SMTP is configured (email).
    secret_available: bool = False


class DeliveryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    event_key: str
    status: Literal["sent", "failed", "skipped"]
    error_code: str | None
    attempted_at: datetime


class EventInfo(BaseModel):
    key: str
    label: str


class MetaOut(BaseModel):
    kinds: list[str]
    events: list[EventInfo]
    severities: list[str]
    email_configured: bool
    secrets_configured: bool
    egress_allowlist_empty: bool


class TestResult(BaseModel):
    ok: bool
    error_code: str | None = None
