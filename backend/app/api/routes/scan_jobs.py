import uuid
from datetime import date
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.api.access import WRITE, ensure_project, ensure_resource
from app.models.scan_job import ScanJob
from app.api.deps import require_tenant_member, require_analyst_or_admin
from app.core import rate_limit
from app.db.session import get_db
from app.models.enums import ScanModule, ScanStatus
from app.models.user import User
from app.schemas.scan_job import ComparisonCategory, ScanComparison, ScanJobCancel, ScanJobCreate, ScanJobResponse
from app.services import scan_history_service, scan_job_service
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
    ensure_project(db, current_user, project_id, WRITE)  # Day 28: project membership
    rate_limit.enforce(rate_limit.SCAN_JOB_CREATE, str(current_user.id))
    try:
        return scan_job_service.create_scan_job(db, project_id, payload, current_user)
    except ServiceError as exc:
        raise _http(exc) from None


def _responses(db: Session, jobs: list) -> list[ScanJobResponse]:
    extra = scan_history_service.enrich(db, jobs)
    return [ScanJobResponse.model_validate(j).model_copy(update=extra.get(j.id, {})) for j in jobs]


@project_scan_jobs_router.get("/{project_id}/scan-jobs", response_model=list[ScanJobResponse])
def list_project_scan_jobs(
    project_id: uuid.UUID,
    response: Response,
    current_user: User = Depends(require_tenant_member),
    db: Session = Depends(get_db),
    status_filter: list[ScanStatus] | None = Query(default=None, alias="status"),
    asset_id: uuid.UUID | None = Query(default=None),
    module: ScanModule | None = Query(default=None),
    scanner: str | None = Query(default=None, min_length=1, max_length=100, pattern=r"^[a-z0-9][a-z0-9-]*$"),
    requested_by_id: uuid.UUID | None = Query(default=None),
    queued_from: date | None = Query(default=None),
    queued_to: date | None = Query(default=None),
    order: Literal["desc", "asc"] = Query(default="desc"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100_000),
):
    """Project scan history (Day 20, extended Day 26): newest first by queue
    time, optional filters, total in `X-Total-Count`. Rows carry the finding
    count (completed jobs only), requester name and profile name."""
    ensure_project(db, current_user, project_id)  # Day 28: project membership
    filters = scan_history_service.HistoryFilters(
        statuses=status_filter or [], asset_id=asset_id, module=module, scanner=scanner,
        requested_by_id=requested_by_id, queued_from=queued_from, queued_to=queued_to, order=order)
    try:
        jobs, total = scan_history_service.search_jobs(db, project_id, filters, limit=limit, offset=offset)
    except (NotFoundError, ValidationFailed) as exc:
        raise _http(exc) from None
    response.headers["X-Total-Count"] = str(total)
    return _responses(db, jobs)


@project_scan_jobs_router.get("/{project_id}/scan-jobs/{job_id}/comparison", response_model=ScanComparison)
def compare_scan_jobs(
    project_id: uuid.UUID,
    job_id: uuid.UUID,
    baseline_job_id: uuid.UUID = Query(...),
    category: ComparisonCategory | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=100_000),
    current_user: User = Depends(require_tenant_member),
    db: Session = Depends(get_db),
):
    """Compare a completed job with an earlier completed baseline of the same
    asset, module and scanner. Read-only: no finding status or history is
    changed. Missing findings are "no longer observed", never "resolved"."""
    ensure_project(db, current_user, project_id)  # Day 28: project membership
    try:
        return scan_history_service.compare_jobs(db, project_id, job_id, baseline_job_id,
                                                 category=category, limit=limit, offset=offset)
    except ServiceError as exc:
        raise _http(exc) from None


@router.get("/{job_id}", response_model=ScanJobResponse)
def get_scan_job(
    job_id: uuid.UUID,
    current_user: User = Depends(require_tenant_member),
    db: Session = Depends(get_db),
):
    ensure_resource(db, current_user, ScanJob, job_id, not_found="Scan job not found")  # Day 28: project membership
    try:
        job = scan_job_service.get_scan_job(db, job_id)
    except NotFoundError as exc:
        raise _http(exc) from None
    return _responses(db, [job])[0]


@router.post("/{job_id}/rerun", response_model=ScanJobResponse, status_code=status.HTTP_201_CREATED)
def rerun_scan_job(
    job_id: uuid.UUID,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Queue a NEW job repeating a finished one (same asset, profile,
    configuration and, where relevant, the same input document). Current
    authorization and scope are evaluated now; the original job is untouched.
    Refused (409) whenever the original assessment cannot be reproduced."""
    ensure_resource(db, current_user, ScanJob, job_id, WRITE, not_found="Scan job not found")  # Day 28: project membership
    rate_limit.enforce(rate_limit.SCAN_JOB_CREATE, str(current_user.id))  # same budget as new jobs
    try:
        job = scan_history_service.rerun_scan_job(db, job_id, current_user)
    except ServiceError as exc:
        raise _http(exc) from None
    return _responses(db, [job])[0]


@router.post("/{job_id}/cancel", response_model=ScanJobResponse)
def cancel_scan_job(
    job_id: uuid.UUID,
    payload: ScanJobCancel | None = None,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Cancel a queued job, or request cancellation of a running one (the
    worker stops the scanner and finishes it as cancelled). Admins may cancel
    any job; analysts only their own."""
    ensure_resource(db, current_user, ScanJob, job_id, WRITE, not_found="Scan job not found")  # Day 28: project membership
    reason = payload.reason if payload is not None else None
    try:
        return scan_job_service.cancel_scan_job(db, job_id, current_user, reason)
    except ServiceError as exc:
        raise _http(exc) from None
