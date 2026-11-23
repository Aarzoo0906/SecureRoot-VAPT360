"""Project membership schemas (Day 28)."""
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from app.models.enums import UserRole

MemberRole = Literal["analyst", "viewer"]


class ProjectMemberCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: uuid.UUID
    role: MemberRole


class ProjectMemberUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: MemberRole


class ProjectMemberResponse(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    user_id: uuid.UUID
    user_email: str
    user_full_name: str
    user_global_role: UserRole
    user_is_active: bool
    role: MemberRole
    # min(global role, membership role): what the user can actually do here.
    effective_role: MemberRole
    origin: Literal["backfill", "manual"]
    created_by_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
