import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst_or_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.client import ClientCreate, ClientResponse, ClientUpdate
from app.schemas.project import ProjectCreate, ProjectResponse
from app.services import client_service, project_service
from app.services.exceptions import ConflictError, NotFoundError

router = APIRouter(prefix="/clients", tags=["clients"])


def _http(exc: NotFoundError | ConflictError) -> HTTPException:
    code = status.HTTP_404_NOT_FOUND if isinstance(exc, NotFoundError) else status.HTTP_409_CONFLICT
    return HTTPException(status_code=code, detail=exc.detail)


@router.post("", response_model=ClientResponse, status_code=status.HTTP_201_CREATED)
def create_client(
    payload: ClientCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        return client_service.create_client(db, payload, created_by=current_user)
    except ConflictError as exc:
        raise _http(exc) from None


@router.get("", response_model=list[ClientResponse])
def list_clients(
    _: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    return client_service.list_clients(db, limit=limit, offset=offset)


@router.get("/{client_id}", response_model=ClientResponse)
def get_client(
    client_id: uuid.UUID,
    _: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    try:
        return client_service.get_client(db, client_id)
    except NotFoundError as exc:
        raise _http(exc) from None


@router.patch("/{client_id}", response_model=ClientResponse)
def update_client(
    client_id: uuid.UUID,
    payload: ClientUpdate,
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        return client_service.update_client(db, client_id, payload)
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None


@router.delete("/{client_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_client(
    client_id: uuid.UUID,
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    try:
        client_service.delete_client(db, client_id)
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- Nested project collection --------------------------------------------


@router.post(
    "/{client_id}/projects",
    response_model=ProjectResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["projects"],
)
def create_project(
    client_id: uuid.UUID,
    payload: ProjectCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        return project_service.create_project(db, client_id, payload, created_by=current_user)
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None


@router.get("/{client_id}/projects", response_model=list[ProjectResponse], tags=["projects"])
def list_client_projects(
    client_id: uuid.UUID,
    _: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    try:
        return project_service.list_projects_for_client(db, client_id, limit=limit, offset=offset)
    except NotFoundError as exc:
        raise _http(exc) from None
