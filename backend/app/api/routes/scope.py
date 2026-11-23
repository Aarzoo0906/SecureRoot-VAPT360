import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.api.access import WRITE, ensure_project, ensure_resource
from app.models.authorization import Authorization
from app.models.asset import Asset
from app.api.deps import require_admin, require_analyst_or_admin
from app.db.session import get_db
from app.models.enums import ScanModule
from app.models.user import User
from app.schemas.scope import (
    AssetAuthorizationStatus,
    AuthorizationEvaluation,
    ScopeApprovalResponse,
    ScopeEntryCreate,
    ScopeEntryResponse,
)
from app.services import scope_service
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed

router = APIRouter(prefix="/authorizations", tags=["scope"])
asset_router = APIRouter(prefix="/assets", tags=["scope"])


def _http(exc: NotFoundError | ConflictError | ValidationFailed) -> HTTPException:
    if isinstance(exc, NotFoundError):
        code = status.HTTP_404_NOT_FOUND
    elif isinstance(exc, ValidationFailed):
        code = status.HTTP_422_UNPROCESSABLE_CONTENT
    else:
        code = status.HTTP_409_CONFLICT
    return HTTPException(status_code=code, detail=exc.detail)


@router.post(
    "/{authorization_id}/scope",
    response_model=ScopeEntryResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_scope_entry(
    authorization_id: uuid.UUID,
    payload: ScopeEntryCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Include or exclude an asset of the same project. Invalidates the
    current approval."""
    ensure_resource(db, current_user, Authorization, authorization_id, WRITE, not_found="Authorization not found")
    try:
        return scope_service.add_scope_entry(db, authorization_id, payload, current_user)
    except (NotFoundError, ConflictError, ValidationFailed) as exc:
        raise _http(exc) from None


@router.get("/{authorization_id}/scope", response_model=list[ScopeEntryResponse])
def list_scope_entries(
    authorization_id: uuid.UUID,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    ensure_resource(db, current_user, Authorization, authorization_id, not_found="Authorization not found")  # Day 28: project membership
    try:
        return scope_service.list_scope_entries(db, authorization_id)
    except NotFoundError as exc:
        raise _http(exc) from None


@router.delete("/{authorization_id}/scope/{entry_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_scope_entry(
    authorization_id: uuid.UUID,
    entry_id: uuid.UUID,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    """Invalidates the current approval."""
    ensure_resource(db, current_user, Authorization, authorization_id, WRITE, not_found="Authorization not found")
    try:
        scope_service.remove_scope_entry(db, authorization_id, entry_id, current_user)
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{authorization_id}/approve",
    response_model=ScopeApprovalResponse,
    status_code=status.HTTP_201_CREATED,
)
def approve_scope(
    authorization_id: uuid.UUID,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Record a new immutable approval revision. The approver and timestamp
    come from the server, never from the request."""
    ensure_resource(db, current_user, Authorization, authorization_id, WRITE, not_found="Authorization not found")
    try:
        return scope_service.approve_scope(db, authorization_id, current_user)
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None


@router.get("/{authorization_id}/approvals", response_model=list[ScopeApprovalResponse])
def list_approvals(
    authorization_id: uuid.UUID,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Full approval history, newest first; invalidated revisions included."""
    ensure_resource(db, current_user, Authorization, authorization_id, not_found="Authorization not found")  # Day 28: project membership
    try:
        return scope_service.list_approvals(db, authorization_id)
    except NotFoundError as exc:
        raise _http(exc) from None


@asset_router.get("/{asset_id}/authorization-status", response_model=AssetAuthorizationStatus)
def asset_authorization_status(
    asset_id: uuid.UUID,
    module: ScanModule | None = Query(
        default=None, description="Assessment workflow to check asset-type support for"
    ),
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Explain whether the asset may be assessed right now and why (not).
    Read-only with respect to authorization data; performs no network activity."""
    ensure_resource(db, current_user, Asset, asset_id, not_found="Asset not found")  # Day 28: project membership
    try:
        decision = scope_service.get_asset_authorization_status(db, asset_id, module=module)
    except NotFoundError as exc:
        raise _http(exc) from None
    return AssetAuthorizationStatus(
        asset_id=decision.asset_id,
        project_id=decision.project_id,
        asset_type=decision.asset_type,
        target=decision.target,
        scan_module=decision.scan_module,
        approved=decision.approved,
        reason=decision.reason,
        detail=decision.detail,
        authorization_id=decision.authorization_id,
        authorization_reference=decision.authorization_reference,
        approval_id=decision.approval_id,
        approval_version=decision.approval_version,
        approved_by_id=decision.approved_by_id,
        approved_at=decision.approved_at,
        evaluated_at=decision.evaluated_at,
        evaluations=[AuthorizationEvaluation(**vars(e)) for e in decision.evaluations],
    )
