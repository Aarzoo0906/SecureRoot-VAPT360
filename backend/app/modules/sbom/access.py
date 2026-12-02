"""Project and asset access for the SBOM routes (checkpoint 3B).

No new authorisation logic: `project()` is the platform's own
`app.api.access.ensure_project` (organisation boundary first, then project
membership; 404 for missing or invisible, 403 for too low a project role),
and an asset is accepted only if it belongs to that already-authorised
project. The organisation always comes from the authenticated user; no
request parameter can name one.
"""
from __future__ import annotations

import uuid

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.api.access import ensure_project
from app.models.asset import Asset
from app.models.project import Project
from app.models.user import User
from app.services.access_service import Need


class ProjectAccess:
    def __init__(self, db: Session) -> None:
        self.db = db

    def project(self, user: User, project_id: uuid.UUID, need: Need, *, not_found: str = "Project not found") -> Project:
        return ensure_project(self.db, user, project_id, need, not_found=not_found)

    def asset_in_project(self, project: Project, asset_id: uuid.UUID) -> Asset:
        asset = self.db.get(Asset, asset_id)
        if asset is None or asset.project_id != project.id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found")
        return asset
