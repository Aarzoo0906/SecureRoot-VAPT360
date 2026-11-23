import re
import uuid
from datetime import datetime
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

from app.models.enums import ClientStatus

WEBSITE_MAX = 255
PHONE_MAX = 32
DESCRIPTION_MAX = 5_000

# Digits, spaces and the usual separators, optional leading "+"; at least 5 digits.
_PHONE_CHARS = re.compile(r"^\+?[0-9 ()\-.]+$")
_OPTIONAL_TEXT = ("industry", "contact_name", "notes", "country", "city", "description")


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None


def _check_website(value: str | None) -> str | None:
    value = _clean(value)
    if value is None:
        return None
    if any(ch.isspace() for ch in value):
        raise ValueError("website must not contain spaces")
    parts = urlsplit(value)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError("website must be a full http:// or https:// address")
    if parts.username or parts.password:
        raise ValueError("website must not contain credentials")
    return value


def _check_phone(value: str | None) -> str | None:
    value = _clean(value)
    if value is None:
        return None
    if not _PHONE_CHARS.match(value) or sum(ch.isdigit() for ch in value) < 5:
        raise ValueError("phone may contain digits, spaces, + - ( ) . and must have at least 5 digits")
    return value


class _ClientFields(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    industry: str | None = Field(default=None, max_length=100)
    contact_name: str | None = Field(default=None, max_length=150)
    contact_email: EmailStr | None = Field(default=None, max_length=255)
    notes: str | None = Field(default=None, max_length=10_000)
    website: str | None = Field(default=None, max_length=WEBSITE_MAX)
    phone: str | None = Field(default=None, max_length=PHONE_MAX)
    country: str | None = Field(default=None, max_length=100)
    city: str | None = Field(default=None, max_length=100)
    description: str | None = Field(default=None, max_length=DESCRIPTION_MAX)
    status: ClientStatus = ClientStatus.ACTIVE

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator(*_OPTIONAL_TEXT)
    @classmethod
    def _strip_optional(cls, value: str | None) -> str | None:
        return _clean(value)

    @field_validator("website")
    @classmethod
    def _website(cls, value: str | None) -> str | None:
        return _check_website(value)

    @field_validator("phone")
    @classmethod
    def _phone(cls, value: str | None) -> str | None:
        return _check_phone(value)


class ClientCreate(_ClientFields):
    pass


class ClientUpdate(BaseModel):
    """PATCH semantics: only supplied fields change; explicit null clears
    (except `name` and `status`, which are required on the record)."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    industry: str | None = Field(default=None, max_length=100)
    contact_name: str | None = Field(default=None, max_length=150)
    contact_email: EmailStr | None = Field(default=None, max_length=255)
    notes: str | None = Field(default=None, max_length=10_000)
    website: str | None = Field(default=None, max_length=WEBSITE_MAX)
    phone: str | None = Field(default=None, max_length=PHONE_MAX)
    country: str | None = Field(default=None, max_length=100)
    city: str | None = Field(default=None, max_length=100)
    description: str | None = Field(default=None, max_length=DESCRIPTION_MAX)
    status: ClientStatus | None = None

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator(*_OPTIONAL_TEXT)
    @classmethod
    def _strip_optional(cls, value: str | None) -> str | None:
        return _clean(value)

    @field_validator("website")
    @classmethod
    def _website(cls, value: str | None) -> str | None:
        return _check_website(value)

    @field_validator("phone")
    @classmethod
    def _phone(cls, value: str | None) -> str | None:
        return _check_phone(value)

    @model_validator(mode="after")
    def _at_least_one_field(self) -> "ClientUpdate":
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        for required in ("name", "status"):
            if required in self.model_fields_set and getattr(self, required) is None:
                raise ValueError(f"{required} cannot be cleared")
        return self


class ClientResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    industry: str | None
    contact_name: str | None
    contact_email: str | None
    notes: str | None
    website: str | None
    phone: str | None
    country: str | None
    city: str | None
    description: str | None
    status: ClientStatus
    created_by_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
