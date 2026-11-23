"""Route-level project access guards (Day 28).

Thin HTTP wrappers around `app.services.access_service`: 404 when the
resource or its project is missing OR not visible to the caller (same body,
so existence never leaks), 403 when the caller is a member with too low a
project role. The project is always taken from the resource row itself.
"""
from __future__ import annotations

import uuid
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.project import Project
from app.models.user import User
from app.services import access_service
from app.services.access_service import Need
from app.services.exceptions import NotFoundError, PermissionDenied

READ, WRITE = Need.READ, Need.WRITE


def ensure_project(db: Session, user: User, project_id: uuid.UUID, need: Need = READ,
                   *, not_found: str = "Project not found") -> Project:
    try:
        return access_service.require_project(db, user, project_id, need, not_found=not_found)
    except NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, exc.detail) from None
    except PermissionDenied as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, exc.detail) from None


def ensure_resource(db: Session, user: User, model: type, resource_id: uuid.UUID, need: Need = READ,
                    *, not_found: str) -> Any:
    """Load `model` by id and check its project; 404 for missing or invisible."""
    row = db.get(model, resource_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, not_found)
    ensure_project(db, user, getattr(row, "project_id", None) or uuid.UUID(int=0), need, not_found=not_found)
    return row
