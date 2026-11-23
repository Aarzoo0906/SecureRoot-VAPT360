import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.models.enums import UserRole


class UserResponse(BaseModel):
    """Public representation of a user. `password_hash` is intentionally absent
    and cannot be added by accident: only listed fields are serialised."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    full_name: str
    role: UserRole
    is_active: bool
    organization_id: uuid.UUID | None = None   # None only for a platform super admin
    created_at: datetime


# The authenticated principal exposed by /auth/me and /users/me is the same
# shape; the alias documents intent at call sites.
CurrentUserResponse = UserResponse
