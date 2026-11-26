"""Project membership management (Day 28). Admin-only at the API layer.

Rules
-----
* One membership per (project, user); duplicates are refused (409), the
  database enforces it too.
* Global admins are never members (they reach every project by policy).
* Inactive accounts cannot be added (422); existing memberships of a user who
  is later deactivated stay listed, flagged inactive, and grant nothing
  because the account cannot authenticate.
* A membership role may not exceed the user's global role (a global viewer
  can only be a `viewer` member) - nothing is silently elevated.
* Every change writes an audit event with ids and roles only.
"""
from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.enums import UserRole
from app.models.project import Project
from app.models.project_member import ProjectMember
from app.models.user import User
from app.services import audit_service
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed

_ALLOWED_FOR_GLOBAL = {UserRole.ANALYST: {"analyst", "viewer"}, UserRole.VIEWER: {"viewer"}}
# Public name (2026-11-26): also used to validate project access chosen at invitation time.
ALLOWED_PROJECT_ROLES = _ALLOWED_FOR_GLOBAL


def _project(db: Session, project_id: uuid.UUID) -> Project:
    project = db.get(Project, project_id)
    if project is None:
        raise NotFoundError("Project not found")
    return project


def _check_role(user: User, role: str) -> None:
    if user.role is UserRole.ADMIN:
        raise ValidationFailed("Administrators reach every project and cannot be project members")
    if role not in _ALLOWED_FOR_GLOBAL.get(user.role, set()):
        raise ValidationFailed(f"A user with the global role '{user.role.value}' can only be a "
                               f"{' or '.join(sorted(_ALLOWED_FOR_GLOBAL[user.role]))} member")


_RANK = {"viewer": 1, "analyst": 2}


def effective_role(account_role, project_role: str) -> str:
    """What a membership really allows: never more than the account role."""
    account = getattr(account_role, "value", account_role)
    if account == "admin":
        return "admin"
    return project_role if _RANK.get(project_role, 0) <= _RANK.get(account, 0) else account


def user_project_assignments(db: Session, user: User) -> list[tuple[ProjectMember, Project]]:
    """A user's explicit memberships inside their own organisation, in one
    query (Task 5). Runs in the caller's tenant context, so RLS applies."""
    return list(db.execute(
        select(ProjectMember, Project).join(Project, Project.id == ProjectMember.project_id)
        .where(ProjectMember.user_id == user.id, Project.organization_id == user.organization_id)
        .order_by(Project.name, Project.id)).all())


def list_members(db: Session, project_id: uuid.UUID) -> list[tuple[ProjectMember, User]]:
    _project(db, project_id)
    return list(db.execute(select(ProjectMember, User).join(User, User.id == ProjectMember.user_id)
                           .where(ProjectMember.project_id == project_id).order_by(User.email)).all())


def add_member(db: Session, project_id: uuid.UUID, user_id: uuid.UUID, role: str, actor: User) -> ProjectMember:
    project = _project(db, project_id)
    user = db.get(User, user_id)
    # Tenant boundary (2026-11-23): only users of the project's own organisation.
    if user is None or user.organization_id != project.organization_id:
        raise NotFoundError("User not found")
    if not user.is_active:
        # A deactivated account cannot sign in; granting it access would only
        # leave a dormant grant behind that silently revives on reactivation.
        raise ValidationFailed("This user account is inactive and cannot be added to a project")
    _check_role(user, role)
    if db.scalar(select(ProjectMember.id).where(ProjectMember.project_id == project.id, ProjectMember.user_id == user.id)):
        raise ConflictError("This user is already a member of the project")
    member = ProjectMember(project_id=project.id, user_id=user.id, role=role, origin="manual", created_by_id=actor.id)
    db.add(member)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ConflictError("This user is already a member of the project") from None
    audit_service.record(db, "project.member_added", outcome="success", detail=f"project member added as {role}",
                         actor=actor, project_id=project.id, metadata={"user_id": str(user.id), "role": role})
    db.commit()
    db.refresh(member)
    return member


def _get_member(db: Session, project_id: uuid.UUID, user_id: uuid.UUID) -> ProjectMember:
    _project(db, project_id)
    member = db.scalar(select(ProjectMember).where(ProjectMember.project_id == project_id, ProjectMember.user_id == user_id))
    if member is None:
        raise NotFoundError("Membership not found")
    return member


def change_role(db: Session, project_id: uuid.UUID, user_id: uuid.UUID, role: str, actor: User) -> ProjectMember:
    member = _get_member(db, project_id, user_id)
    user = db.get(User, user_id)
    _check_role(user, role)
    if member.role == role:
        return member
    previous = member.role
    member.role = role
    member.origin = "manual"  # an administrator has now confirmed this grant
    audit_service.record(db, "project.member_role_changed", outcome="success", detail=f"project member role {previous} -> {role}",
                         actor=actor, project_id=project_id, metadata={"user_id": str(user_id), "role": role, "previous_role": previous})
    db.commit()
    db.refresh(member)
    return member


def remove_member(db: Session, project_id: uuid.UUID, user_id: uuid.UUID, actor: User) -> None:
    member = _get_member(db, project_id, user_id)
    role = member.role
    db.delete(member)
    audit_service.record(db, "project.member_removed", outcome="success", detail="project member removed",
                         actor=actor, project_id=project_id, metadata={"user_id": str(user_id), "role": role})
    db.commit()
