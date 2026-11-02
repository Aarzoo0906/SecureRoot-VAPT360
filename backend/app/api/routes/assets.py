import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst_or_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.asset import AssetCreate, AssetResponse, AssetUpdate
from app.services import asset_service
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed

# Two routers so the nested collection lives under /projects and the item
# routes under /assets, matching the client/project pattern.
project_assets_router = APIRouter(prefix="/projects", tags=["assets"])
router = APIRouter(prefix="/assets", tags=["assets"])


def _http(exc: NotFoundError | ConflictError | ValidationFailed) -> HTTPException:
    if isinstance(exc, NotFoundError):
        code = status.HTTP_404_NOT_FOUND
    elif isinstance(exc, ValidationFailed):
        code = status.HTTP_422_UNPROCESSABLE_CONTENT
    else:
        code = status.HTTP_409_CONFLICT
    return HTTPException(status_code=code, detail=exc.detail)


@project_assets_router.post(
    "/{project_id}/assets", response_model=AssetResponse, status_code=status.HTTP_201_CREATED
)
def create_asset(
    project_id: uuid.UUID,
    payload: AssetCreate,
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Register an asset in the inventory. Does not approve it for scanning."""
    try:
        return asset_service.create_asset(db, project_id, payload)
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None


@project_assets_router.get("/{project_id}/assets", response_model=list[AssetResponse])
def list_project_assets(
    project_id: uuid.UUID,
    _: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    try:
        return asset_service.list_assets_for_project(db, project_id, limit=limit, offset=offset)
    except NotFoundError as exc:
        raise _http(exc) from None


@router.get("/{asset_id}", response_model=AssetResponse)
def get_asset(
    asset_id: uuid.UUID,
    _: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    try:
        return asset_service.get_asset(db, asset_id)
    except NotFoundError as exc:
        raise _http(exc) from None


@router.patch("/{asset_id}", response_model=AssetResponse)
def update_asset(
    asset_id: uuid.UUID,
    payload: AssetUpdate,
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        return asset_service.update_asset(db, asset_id, payload)
    except (NotFoundError, ConflictError, ValidationFailed) as exc:
        raise _http(exc) from None


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(
    asset_id: uuid.UUID,
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    try:
        asset_service.delete_asset(db, asset_id)
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)
