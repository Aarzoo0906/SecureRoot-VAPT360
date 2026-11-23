"""Project membership and accessible-project listing (Day 28).

    GET    /projects                          analyst/admin: projects the caller can access
    GET    /projects/{id}/members             admin
    POST   /projects/{id}/members             admin  {user_id, role}
    PATCH  /projects/{id}/members/{user_id}   admin  {role}
    DELETE /projects/{id}/members/{user_id}   admin
"""
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst_or_admin
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.project import Project
from app.models.project_member import ProjectMember
from app.models.user import User
from app.schemas.project import ProjectResponse
from app.schemas.project_member import ProjectMemberCreate, ProjectMemberResponse, ProjectMemberUpdate
from app.services import access_service, membership_service
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed

router = APIRouter(prefix="/projects", tags=["project-members"])


def _http(exc) -> HTTPException:
    if isinstance(exc, NotFoundError):
        return HTTPException(status.HTTP_404_NOT_FOUND, exc.detail)
    if isinstance(exc, ValidationFailed):
        return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, exc.detail)
    return HTTPException(status.HTTP_409_CONFLICT, exc.detail)


def _response(member: ProjectMember, user: User) -> ProjectMemberResponse:
    effective = "viewer" if user.role is UserRole.VIEWER else member.role
    return ProjectMemberResponse(
        id=member.id, project_id=member.project_id, user_id=user.id, user_email=user.email, user_full_name=user.full_name,
        user_global_role=user.role, user_is_active=user.is_active, role=member.role, effective_role=effective,
        origin=member.origin, created_by_id=member.created_by_id, created_at=member.created_at, updated_at=member.updated_at)


@router.get("", response_model=list[ProjectResponse])
def list_accessible_projects(
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
    client_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100_000),
):
    """Every project the caller may open (all for admins), newest first."""
    stmt = select(Project)
    if client_id is not None:
        stmt = stmt.where(Project.client_id == client_id)
    stmt = access_service.filter_projects(stmt, Project.id, db, current_user)
    return list(db.scalars(stmt.order_by(Project.created_at.desc(), Project.id).limit(limit).offset(offset)))


@router.get("/{project_id}/members", response_model=list[ProjectMemberResponse])
def list_members(project_id: uuid.UUID, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        access_service.require_project(db, current_user, project_id, access_service.Need.WRITE)  # tenant boundary
        return [_response(m, u) for m, u in membership_service.list_members(db, project_id)]
    except NotFoundError as exc:
        raise _http(exc) from None


@router.post("/{project_id}/members", response_model=ProjectMemberResponse, status_code=status.HTTP_201_CREATED)
def add_member(project_id: uuid.UUID, payload: ProjectMemberCreate, current_user: User = Depends(require_admin),
               db: Session = Depends(get_db)):
    try:
        access_service.require_project(db, current_user, project_id, access_service.Need.WRITE)  # tenant boundary
        member = membership_service.add_member(db, project_id, payload.user_id, payload.role, current_user)
    except (NotFoundError, ValidationFailed, ConflictError) as exc:
        raise _http(exc) from None
    return _response(member, db.get(User, member.user_id))


@router.patch("/{project_id}/members/{user_id}", response_model=ProjectMemberResponse)
def change_member_role(project_id: uuid.UUID, user_id: uuid.UUID, payload: ProjectMemberUpdate,
                       current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        access_service.require_project(db, current_user, project_id, access_service.Need.WRITE)  # tenant boundary
        member = membership_service.change_role(db, project_id, user_id, payload.role, current_user)
    except (NotFoundError, ValidationFailed, ConflictError) as exc:
        raise _http(exc) from None
    return _response(member, db.get(User, member.user_id))


@router.delete("/{project_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(project_id: uuid.UUID, user_id: uuid.UUID, current_user: User = Depends(require_admin),
                  db: Session = Depends(get_db)) -> Response:
    try:
        access_service.require_project(db, current_user, project_id, access_service.Need.WRITE)  # tenant boundary
        membership_service.remove_member(db, project_id, user_id, current_user)
    except NotFoundError as exc:
        raise _http(exc) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)
