import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None


class _ClientFields(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    industry: str | None = Field(default=None, max_length=100)
    contact_name: str | None = Field(default=None, max_length=150)
    contact_email: EmailStr | None = Field(default=None, max_length=255)
    notes: str | None = Field(default=None, max_length=10_000)

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator("industry", "contact_name", "notes")
    @classmethod
    def _strip_optional(cls, value: str | None) -> str | None:
        return _clean(value)


class ClientCreate(_ClientFields):
    pass


class ClientUpdate(BaseModel):
    """PATCH semantics: only supplied fields change; explicit null clears."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    industry: str | None = Field(default=None, max_length=100)
    contact_name: str | None = Field(default=None, max_length=150)
    contact_email: EmailStr | None = Field(default=None, max_length=255)
    notes: str | None = Field(default=None, max_length=10_000)

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator("industry", "contact_name", "notes")
    @classmethod
    def _strip_optional(cls, value: str | None) -> str | None:
        return _clean(value)

    @model_validator(mode="after")
    def _at_least_one_field(self) -> "ClientUpdate":
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        return self


class ClientResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    industry: str | None
    contact_name: str | None
    contact_email: str | None
    notes: str | None
    created_by_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
