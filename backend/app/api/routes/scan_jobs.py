import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import require_analyst_or_admin
from app.db.session import get_db
from app.models.enums import ScanStatus
from app.models.user import User
from app.schemas.scan_job import ScanJobCancel, ScanJobCreate, ScanJobResponse
from app.services import scan_job_service
from app.services.exceptions import (
    ConflictError,
    NotFoundError,
    PermissionDenied,
    QueueUnavailable,
    ScanNotAuthorized,
    ServiceError,
    ValidationFailed,
)

project_scan_jobs_router = APIRouter(prefix="/projects", tags=["scan-jobs"])
router = APIRouter(prefix="/scan-jobs", tags=["scan-jobs"])


def _http(exc: ServiceError) -> HTTPException:
    if isinstance(exc, NotFoundError):
        code = status.HTTP_404_NOT_FOUND
    elif isinstance(exc, ValidationFailed):
        code = status.HTTP_422_UNPROCESSABLE_CONTENT
    elif isinstance(exc, PermissionDenied):
        code = status.HTTP_403_FORBIDDEN
    elif isinstance(exc, QueueUnavailable):
        code = status.HTTP_503_SERVICE_UNAVAILABLE
    elif isinstance(exc, ScanNotAuthorized):
        return HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Scan not authorized ({exc.reason}): {exc.detail}",
        )
    else:
        code = status.HTTP_409_CONFLICT
    return HTTPException(status_code=code, detail=exc.detail)


@project_scan_jobs_router.post(
    "/{project_id}/scan-jobs", response_model=ScanJobResponse, status_code=status.HTTP_201_CREATED
)
def create_scan_job(
    project_id: uuid.UUID,
    payload: ScanJobCreate,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Queue a scan of one asset with one profile. The asset must be approved
    for the profile's module by the authorization workflow; nothing is
    executed by this call."""
    try:
        return scan_job_service.create_scan_job(db, project_id, payload, current_user)
    except ServiceError as exc:
        raise _http(exc) from None


@project_scan_jobs_router.get("/{project_id}/scan-jobs", response_model=list[ScanJobResponse])
def list_project_scan_jobs(
    project_id: uuid.UUID,
    _: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
    status_filter: ScanStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    try:
        return scan_job_service.list_scan_jobs_for_project(
            db, project_id, limit=limit, offset=offset, status=status_filter
        )
    except NotFoundError as exc:
        raise _http(exc) from None


@router.get("/{job_id}", response_model=ScanJobResponse)
def get_scan_job(
    job_id: uuid.UUID,
    _: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    try:
        return scan_job_service.get_scan_job(db, job_id)
    except NotFoundError as exc:
        raise _http(exc) from None


@router.post("/{job_id}/cancel", response_model=ScanJobResponse)
def cancel_scan_job(
    job_id: uuid.UUID,
    payload: ScanJobCancel | None = None,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Cancel a queued job. Admins may cancel any; analysts only their own."""
    reason = payload.reason if payload is not None else None
    try:
        return scan_job_service.cancel_scan_job(db, job_id, current_user, reason)
    except ServiceError as exc:
        raise _http(exc) from None
