import re
import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.enums import SELECTABLE_PROJECT_TYPES, ProjectPriority, ProjectStatus, ProjectType


PROJECT_CODE_MAX = 50
# Letters, digits, hyphen, underscore; starts and ends with a letter or digit.
_CODE = re.compile(r"^[A-Z0-9](?:[A-Z0-9_-]*[A-Z0-9])?$")


def _normalise_code(value: str | None) -> str | None:
    """Trim and upper-case; blank means "no code". Raises on a bad shape."""
    if value is None:
        return None
    value = value.strip().upper()
    if not value:
        return None
    if len(value) < 2 or not _CODE.match(value):
        raise ValueError("code must be 2-50 letters, digits, hyphens or underscores "
                         "and start and end with a letter or digit (e.g. NEXA-VAPT-001)")
    return value


def _dates_ordered(start: date | None, end: date | None) -> None:
    if start is not None and end is not None and end < start:
        raise ValueError("end_date must be on or after start_date")


class ProjectCreate(BaseModel):
    """Body for POST /clients/{client_id}/projects. The parent client comes
    from the URL only; a client_id in the body is rejected (extra=forbid)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    code: str | None = Field(default=None, max_length=PROJECT_CODE_MAX)
    project_type: ProjectType | None = None
    priority: ProjectPriority = ProjectPriority.MEDIUM
    description: str | None = Field(default=None, max_length=10_000)
    status: ProjectStatus = ProjectStatus.PLANNING
    start_date: date | None = None
    end_date: date | None = None

    @field_validator("project_type")
    @classmethod
    def _active_project_type(cls, value: ProjectType | None) -> ProjectType | None:
        if value is not None and value not in SELECTABLE_PROJECT_TYPES:
            raise ValueError(f"project_type '{value.value}' is no longer offered")
        return value

    @field_validator("code")
    @classmethod
    def _code(cls, value: str | None) -> str | None:
        return _normalise_code(value)

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator("description")
    @classmethod
    def _strip_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip() or None

    @model_validator(mode="after")
    def _check_dates(self) -> "ProjectCreate":
        _dates_ordered(self.start_date, self.end_date)
        return self


class ProjectUpdate(BaseModel):
    """PATCH semantics. Moving a project to another client is not supported."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    code: str | None = Field(default=None, max_length=PROJECT_CODE_MAX)
    project_type: ProjectType | None = None
    priority: ProjectPriority | None = None
    description: str | None = Field(default=None, max_length=10_000)
    status: ProjectStatus | None = None
    start_date: date | None = None
    end_date: date | None = None

    @field_validator("project_type")
    @classmethod
    def _active_project_type(cls, value: ProjectType | None) -> ProjectType | None:
        if value is not None and value not in SELECTABLE_PROJECT_TYPES:
            raise ValueError(f"project_type '{value.value}' is no longer offered")
        return value

    @field_validator("code")
    @classmethod
    def _code(cls, value: str | None) -> str | None:
        return _normalise_code(value)

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator("description")
    @classmethod
    def _strip_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip() or None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> "ProjectUpdate":
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        # Required on the record: an explicit null cannot clear them.
        for required in ("name", "status", "priority"):
            if required in self.model_fields_set and getattr(self, required) is None:
                raise ValueError(f"{required} cannot be cleared")
        # Only validate ordering when both are supplied here; the service
        # re-checks against stored values for partial updates.
        _dates_ordered(self.start_date, self.end_date)
        return self


class ProjectResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    client_id: uuid.UUID
    name: str
    code: str | None
    project_type: ProjectType | None
    priority: ProjectPriority
    description: str | None
    status: ProjectStatus
    start_date: date | None
    end_date: date | None
    created_by_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    # The caller's effective access on this project (min of global role and membership; admins: write), so the UI
    # can hide write actions the API would refuse. Filled by GET /projects/{id} only; the API stays authoritative.
    my_access: Literal["read", "write"] | None = None
