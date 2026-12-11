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


class PlatformRecentOrganization(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    status: OrganizationStatus
    created_at: datetime
    users: int = 0


class PlatformActivityItem(BaseModel):
    occurred_at: datetime
    event_type: str
    detail: str
    actor_name: str | None = None


class PlatformActivityDay(BaseModel):
    day: str            # YYYY-MM-DD (UTC)
    events: int
    organizations_created: int


class PlatformOrganizationUsers(BaseModel):
    name: str
    users: int
    active_users: int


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
    # Platform administration metrics (2026-11-26). Real data only: counts,
    # organisation names and platform audit events; never tenant findings.
    active_users: int = 0
    pending_invitations: int = 0
    recent_organizations: list[PlatformRecentOrganization] = Field(default_factory=list)
    recent_activity: list[PlatformActivityItem] = Field(default_factory=list)
    daily_activity: list[PlatformActivityDay] = Field(default_factory=list)
    users_by_organization: list[PlatformOrganizationUsers] = Field(default_factory=list)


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
    # Team Members page (2026-11-26). Filled by GET /organization/users.
    last_login_at: datetime | None = None
    invited_by_name: str | None = None
    invited_by_email: str | None = None
    invited_at: datetime | None = None
    # Projects reachable through memberships; null for Organisation Admins (all projects).
    project_count: int | None = None



class PlatformUser(OrgUser):
    """A tenant user as the platform super admin sees it (2026-11-25)."""
    organization_name: str
    organization_slug: str
    organization_status: str
    updated_at: datetime
    # Only Organisation Admin accounts are managed at platform level.
    manageable: bool
    # True when deactivating would leave an active organisation without an
    # active Organisation Admin (the API refuses that with 409).
    last_active_admin: bool


class PlatformUserDetail(PlatformUser):
    password_changed_at: datetime | None
    invited_by_email: str | None
    invitation_accepted_at: datetime | None


class PlatformUserStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    is_active: bool


class UserProjectAssignment(BaseModel):
    """One EXPLICIT project membership of a user (Task 5, 2026-11-25)."""
    project_id: uuid.UUID
    # Organisation route: the project's name and code. Platform (Super Admin)
    # route: always null; names and codes are tenant data (migration d5f7a9c1e3b2).
    project_name: str | None
    project_code: str | None
    project_status: str
    organization_id: uuid.UUID
    organization_name: str
    project_role: str            # the membership role: analyst | viewer
    effective_role: str          # min(account role, membership role): what the user can actually do
    origin: str                  # manual | backfill | invitation
    assigned_at: datetime


class UserActivityEvent(BaseModel):
    """One audit event about a user, for the user details drawer (2026-11-26)."""
    occurred_at: datetime
    event_type: str
    detail: str
    actor_name: str | None = None


class UserProjectAccess(BaseModel):
    """Which projects a user reaches, and how (Task 5, 2026-11-25).

    Organisation Admins reach every project of their organisation through
    their ACCOUNT role (`organization_wide_access`), never through membership
    rows; analysts and viewers only through the explicit `assignments`."""
    user_id: uuid.UUID
    email: str
    full_name: str
    account_role: UserRole
    is_active: bool
    organization_id: uuid.UUID
    organization_name: str
    organization_wide_access: bool
    organization_project_count: int
    assignments: list[UserProjectAssignment]


class UserAdminUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: UserRole | None = None
    is_active: bool | None = None
    # Required (true) to promote someone to Organisation Admin (2026-11-26).
    confirm_admin: bool = False


class ProjectAccessGrant(BaseModel):
    """One project chosen when inviting an employee."""
    model_config = ConfigDict(extra="forbid")
    project_id: uuid.UUID
    role: str = Field(default="analyst", pattern="^(analyst|viewer)$")


class InvitationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr = Field(max_length=255)
    role: UserRole = UserRole.ANALYST
    full_name: str | None = Field(default=None, max_length=150)
    # Applied as project memberships only when the invitation is accepted.
    project_access: list[ProjectAccessGrant] = Field(default_factory=list, max_length=100)
    # Required (true) for an Organisation Admin invitation sent by an Organisation Admin.
    confirm_admin: bool = False

    @field_validator("full_name")
    @classmethod
    def _strip_name(cls, v: str | None) -> str | None:
        return (v or "").strip() or None


class InvitationProjectAccess(BaseModel):
    project_id: uuid.UUID
    project_name: str
    role: str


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
    full_name: str | None = None
    # Organisation route only (2026-11-26); empty at platform level.
    invited_by_name: str | None = None
    invited_by_email: str | None = None
    project_access: list[InvitationProjectAccess] = Field(default_factory=list)



class PlatformInvitation(InvitationResponse):
    """An Organisation Admin invitation as the platform super admin sees it
    (2026-11-25). Never carries the token or its hash."""
    organization_name: str
    organization_slug: str
    invited_by_email: str | None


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
