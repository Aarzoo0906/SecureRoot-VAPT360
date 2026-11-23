"""Schemas for organisations, invitations, user administration and the
password/session flows (2026-11-23)."""
import re
import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.enums import UserRole
from app.models.organization import OrganizationStatus
from app.schemas.auth import PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH, RegisterRequest

_SLUG = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def _clean_name(value: str) -> str:
    value = value.strip()
    if not value:
        raise ValueError("name must not be blank")
    return value


class OrganizationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    slug: str = Field(min_length=1, max_length=63)
    contact_email: EmailStr | None = Field(default=None, max_length=255)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return _clean_name(value)

    @field_validator("slug")
    @classmethod
    def _slug(cls, value: str) -> str:
        value = value.strip().lower()
        if not _SLUG.match(value):
            raise ValueError("slug: lowercase letters, digits and hyphens (1-63, no leading/trailing hyphen)")
        return value


class OrganizationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=200)
    contact_email: EmailStr | None = Field(default=None, max_length=255)
    status: OrganizationStatus | None = None   # super admin only (route-enforced)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str | None) -> str | None:
        return None if value is None else _clean_name(value)


class OrganizationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    slug: str
    status: OrganizationStatus
    contact_email: str | None
    created_at: datetime
    updated_at: datetime


class OrganizationStats(BaseModel):
    users: int = 0
    active_users: int = 0
    clients: int = 0
    projects: int = 0
    scan_jobs: int = 0
    open_findings: int = 0


class PlatformOrganization(OrganizationResponse):
    stats: OrganizationStats


class PlatformOverview(BaseModel):
    organizations: int
    active_organizations: int
    suspended_organizations: int
    users: int
    projects: int
    scan_jobs: int
    open_findings: int
    worker_status: str
    healthy_workers: int


class OrgUser(BaseModel):
    """What an administrator may see about a user (no secrets, no hashes)."""
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    email: str
    full_name: str
    role: UserRole
    is_active: bool
    organization_id: uuid.UUID | None
    created_at: datetime


class UserAdminUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: UserRole | None = None
    is_active: bool | None = None


class InvitationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr = Field(max_length=255)
    role: UserRole = UserRole.ANALYST


class InvitationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    organization_id: uuid.UUID
    email: str
    role: UserRole
    created_at: datetime
    expires_at: datetime
    accepted_at: datetime | None
    revoked_at: datetime | None
    status: str = "open"


class InvitationCreated(BaseModel):
    invitation: InvitationResponse
    emailed: bool
    # Development only (APP_ENV=development and no SMTP configured): the link
    # the administrator can pass on manually. Never set in other environments.
    dev_invite_url: str | None = None


class TokenBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=20, max_length=200)


class InvitationPreview(BaseModel):
    organization_name: str
    email: str
    role: UserRole
    expires_at: datetime


class InvitationAccept(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=20, max_length=200)
    full_name: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)

    @field_validator("full_name")
    @classmethod
    def _name(cls, value: str) -> str:
        return RegisterRequest._strip_name(value)

    @field_validator("password")
    @classmethod
    def _pwd(cls, value: str) -> str:
        return RegisterRequest._password_not_trivial(value)


class PasswordResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr = Field(max_length=255)


class PasswordResetRequested(BaseModel):
    detail: str = "If an account exists for this email, a reset link has been sent."
    dev_reset_url: str | None = None   # development only, see InvitationCreated


class PasswordResetConfirm(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=20, max_length=200)
    new_password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)

    @field_validator("new_password")
    @classmethod
    def _pwd(cls, value: str) -> str:
        return RegisterRequest._password_not_trivial(value)
