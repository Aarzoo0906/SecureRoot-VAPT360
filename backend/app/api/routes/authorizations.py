import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.access import WRITE, ensure_project, ensure_resource
from app.models.authorization import Authorization
from app.api.deps import require_admin, require_analyst_or_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.authorization import (
    EffectiveStatus,
    AuthorizationCreate,
    AuthorizationResponse,
    AuthorizationRevoke,
    AuthorizationUpdate,
)
from app.services import authorization_service
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed

project_authorizations_router = APIRouter(prefix="/projects", tags=["authorizations"])
router = APIRouter(prefix="/authorizations", tags=["authorizations"])


def _http(exc: NotFoundError | ConflictError | ValidationFailed) -> HTTPException:
    if isinstance(exc, NotFoundError):
        code = status.HTTP_404_NOT_FOUND
    elif isinstance(exc, ValidationFailed):
        code = status.HTTP_422_UNPROCESSABLE_CONTENT
    else:
        code = status.HTTP_409_CONFLICT
    return HTTPException(status_code=code, detail=exc.detail)


@project_authorizations_router.post(
    "/{project_id}/authorizations",
    response_model=AuthorizationResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_authorization(
    project_id: uuid.UUID,
    payload: AuthorizationCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Record a written authorization for the project. This stores metadata
    about the document; it does not verify it and approves nothing by itself."""
    ensure_project(db, current_user, project_id, WRITE)   # tenant boundary
    try:
        return authorization_service.create_authorization(db, project_id, payload, current_user)
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None


@project_authorizations_router.get(
    "/{project_id}/authorizations", response_model=list[AuthorizationResponse]
)
def list_project_authorizations(
    project_id: uuid.UUID,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    status_: EffectiveStatus | None = Query(
        default=None, alias="status",
        description="Filter on the derived lifecycle state (pending/expired come from the validity window)",
    ),
):
    ensure_project(db, current_user, project_id)  # Day 28: project membership
    try:
        return authorization_service.list_authorizations_for_project(
            db, project_id, limit=limit, offset=offset, effective_status=status_
        )
    except NotFoundError as exc:
        raise _http(exc) from None


@router.get("/{authorization_id}", response_model=AuthorizationResponse)
def get_authorization(
    authorization_id: uuid.UUID,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    ensure_resource(db, current_user, Authorization, authorization_id, not_found="Authorization not found")  # Day 28: project membership
    try:
        return authorization_service.get_authorization(db, authorization_id)
    except NotFoundError as exc:
        raise _http(exc) from None


@router.patch("/{authorization_id}", response_model=AuthorizationResponse)
def update_authorization(
    authorization_id: uuid.UUID,
    payload: AuthorizationUpdate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Any change invalidates the current scope approval."""
    ensure_resource(db, current_user, Authorization, authorization_id, WRITE, not_found="Authorization not found")
    try:
        return authorization_service.update_authorization(db, authorization_id, payload, current_user)
    except (NotFoundError, ConflictError, ValidationFailed) as exc:
        raise _http(exc) from None


@router.post("/{authorization_id}/revoke", response_model=AuthorizationResponse)
def revoke_authorization(
    authorization_id: uuid.UUID,
    payload: AuthorizationRevoke,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Terminal: a revoked authorization can never approve anything again."""
    ensure_resource(db, current_user, Authorization, authorization_id, WRITE, not_found="Authorization not found")
    try:
        return authorization_service.revoke_authorization(
            db, authorization_id, payload, current_user
        )
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None
