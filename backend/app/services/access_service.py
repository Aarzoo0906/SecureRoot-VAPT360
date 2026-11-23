"""Tenant- and project-level access control (Day 28 + multi-tenancy 2026-11-23).

Policy
------
* Organisation boundary FIRST: a user only ever reaches projects (and
  everything they own) of their own organisation. Anything in another
  organisation is "not found" (404), identical to a non-existent id.
* SUPER_ADMIN: platform operator. Belongs to no organisation and has NO
  access to tenant assessment data (every project is invisible). Platform
  administration lives in app/api/routes/platform.py.
* ADMIN (Organisation Admin): every project of their own organisation,
  without membership.
* ANALYST / VIEWER: only projects of their organisation where they hold a
  membership. Effective role = min(global role, membership role); a
  membership never elevates anyone.
* Membership but too low a role for the action -> 403.
* A suspended organisation's users are refused at authentication
  (app/api/deps.py), before any of this runs.

There is deliberately NO switch that disables these checks (the Day 28
`PROJECT_ISOLATION_ENABLED` rollback switch was removed with multi-tenancy).

Every project-owned resource resolves its project from the database row,
never from a client-supplied id. PostgreSQL row-level security (migration
c3f9a7d2e5b8) enforces the organisation boundary again underneath.

The worker does NOT use this module: execution is authorized by the client
authorization + scope approval recorded on the job.
"""
from __future__ import annotations

import enum
import uuid
from typing import Iterable

from sqlalchemy import false, select
from sqlalchemy.orm import Session

from app.models.client import Client
from app.models.enums import UserRole
from app.models.project import Project
from app.models.project_member import ProjectMember
from app.models.user import User
from app.services.exceptions import NotFoundError, PermissionDenied


class Need(enum.IntEnum):
    READ = 1    # viewer and above
    WRITE = 2   # analyst and above (assessment and finding work)


_RANK = {"viewer": Need.READ, "analyst": Need.WRITE}
_GLOBAL_RANK = {UserRole.VIEWER: Need.READ, UserRole.ANALYST: Need.WRITE}


def is_super_admin(user: User) -> bool:
    return user.role is UserRole.SUPER_ADMIN


def is_org_admin(user: User) -> bool:
    return user.role is UserRole.ADMIN


# Kept for callers that ask "may this user administer the organisation?".
is_operator = is_org_admin


def same_organization(user: User, organization_id: uuid.UUID | None) -> bool:
    return (not is_super_admin(user) and user.organization_id is not None
            and organization_id is not None and organization_id == user.organization_id)


def effective_level(db: Session, user: User, project: Project | uuid.UUID) -> Need | None:
    """The user's level on the project, or None for no access."""
    if not isinstance(project, Project):
        project = db.get(Project, project)
        if project is None:
            return None
    if not same_organization(user, project.organization_id):
        return None
    if is_org_admin(user):
        return Need.WRITE
    role = db.scalar(select(ProjectMember.role).where(ProjectMember.project_id == project.id,
                                                      ProjectMember.user_id == user.id))
    if role is None:
        return None
    return min(_RANK[role], _GLOBAL_RANK.get(user.role, Need.READ))


def require_project(db: Session, user: User, project_id: uuid.UUID, need: Need = Need.READ,
                    *, not_found: str = "Project not found") -> Project:
    """Load the project for `user` or raise. 404 for missing OR inaccessible
    (including any project of another organisation)."""
    project = db.get(Project, project_id)
    if project is None:
        raise NotFoundError(not_found)
    level = effective_level(db, user, project)
    if level is None:
        raise NotFoundError(not_found)
    if level < need:
        raise PermissionDenied("Your project role does not allow this action")
    return project


def require_owned(db: Session, user: User, project_id: uuid.UUID | None, need: Need = Need.READ,
                  *, not_found: str) -> None:
    """For a resource already loaded: its project must be reachable."""
    if project_id is None:
        raise NotFoundError(not_found)
    require_project(db, user, project_id, need, not_found=not_found)


def require_client(db: Session, user: User, client_id: uuid.UUID, *, admin: bool = False,
                   not_found: str = "Client not found") -> Client:
    """A client of the caller's organisation (404 otherwise). `admin=True`
    additionally requires the Organisation Admin role (403)."""
    client = db.get(Client, client_id)
    if client is None or not same_organization(user, client.organization_id):
        raise NotFoundError(not_found)
    if not is_org_admin(user):
        visible = visible_client_ids(db, user)
        if client.id not in visible:
            raise NotFoundError(not_found)
        if admin:
            raise PermissionDenied("Only an organisation admin can do this")
    return client


def visible_project_ids(db: Session, user: User) -> set[uuid.UUID]:
    """Projects the user may see. Always a concrete set (never "everything")."""
    if is_super_admin(user) or user.organization_id is None:
        return set()
    org_projects = select(Project.id).where(Project.organization_id == user.organization_id)
    if is_org_admin(user):
        return set(db.scalars(org_projects))
    return set(db.scalars(
        select(ProjectMember.project_id).where(ProjectMember.user_id == user.id,
                                               ProjectMember.project_id.in_(org_projects))
    ))


def filter_projects(stmt, column, db: Session, user: User):
    """Restrict a select() on `column` (a project_id column) to visible projects."""
    ids = visible_project_ids(db, user)
    return stmt.where(column.in_(ids)) if ids else stmt.where(false())


def can_see_all(user: User) -> bool:  # noqa: ARG001 - kept for API compatibility
    """No caller ever sees across organisations."""
    return False


def visible_client_ids(db: Session, user: User) -> set[uuid.UUID]:
    if is_super_admin(user) or user.organization_id is None:
        return set()
    if is_org_admin(user):
        return set(db.scalars(select(Client.id).where(Client.organization_id == user.organization_id)))
    ids = visible_project_ids(db, user)
    if not ids:
        return set()
    return set(db.scalars(select(Project.client_id).where(Project.id.in_(ids))))


def keep_visible(items: Iterable, project_ids: set[uuid.UUID] | None, attr: str = "project_id") -> list:
    items = list(items)
    if project_ids is None:
        return items
    return [i for i in items if getattr(i, attr) in project_ids]
