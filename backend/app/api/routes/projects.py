import uuid

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst_or_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.project import ProjectResponse, ProjectUpdate
from app.services import access_service, project_service
from app.services.exceptions import ConflictError, NotFoundError

router = APIRouter(prefix="/projects", tags=["projects"])


def _http(exc: NotFoundError | ConflictError) -> HTTPException:
    code = status.HTTP_404_NOT_FOUND if isinstance(exc, NotFoundError) else status.HTTP_409_CONFLICT
    return HTTPException(status_code=code, detail=exc.detail)


@router.get("/{project_id}", response_model=ProjectResponse)
def get_project(
    project_id: uuid.UUID,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    try:
        return access_service.require_project(db, current_user, project_id)  # 404 for non-members
    except NotFoundError as exc:
        raise _http(exc) from None


@router.patch("/{project_id}", response_model=ProjectResponse)
def update_project(
    project_id: uuid.UUID,
    payload: ProjectUpdate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        access_service.require_project(db, current_user, project_id, access_service.Need.WRITE)  # tenant boundary
        return project_service.update_project(db, project_id, payload)
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: uuid.UUID,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    try:
        access_service.require_project(db, current_user, project_id, access_service.Need.WRITE)  # tenant boundary
        project_service.delete_project(db, project_id)
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)
