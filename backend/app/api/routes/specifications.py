"""OpenAPI specification endpoints (Day 23).

    POST   /assets/{asset_id}/specifications/validate   analyst, admin   parse + validate, nothing stored
    POST   /assets/{asset_id}/specifications            analyst, admin   import as the next version (201)
    GET    /assets/{asset_id}/specifications            analyst, admin   version history (metadata only)
    GET    /specifications/{id}                         analyst, admin   metadata
    GET    /specifications/{id}/document                analyst, admin   canonical, redacted document
    GET    /specifications/{id}/inventory               analyst, admin   endpoint inventory (paginated)
    POST   /specifications/{id}/archive                 admin            logical deletion with reason

Permission rationale: importing a specification is assessment work on an
existing asset (like queueing a scan job), so analysts may validate and
import; archival changes what the team sees of an asset's history and is
reserved to administrators, like asset deletion. Viewers get 403 as for
every other assessment resource. The backend never fetches `spec_url`.

Errors never echo document content: 422 bodies carry `{detail, errors[]}`
where each error is a JSON-pointer-like path and a message.
"""
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.access import WRITE, ensure_project, ensure_resource
from app.models.asset import Asset
from app.models.api_specification import ApiSpecification
from app.api.deps import require_tenant_member, require_admin, require_analyst_or_admin
from app.db.session import get_db
from app.models.user import User
from app.schemas.api_specification import (
    InventoryPage,
    SpecificationArchiveRequest,
    SpecificationDocumentResponse,
    SpecificationImportRequest,
    SpecificationResponse,
    SpecificationValidateRequest,
    ValidationResultResponse,
)
from app.services import openapi_service
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed
from app.services.openapi_service import SpecificationInvalid

asset_router = APIRouter(prefix="/assets", tags=["specifications"])
router = APIRouter(prefix="/specifications", tags=["specifications"])


def _http(exc: NotFoundError | ConflictError | ValidationFailed) -> HTTPException:
    if isinstance(exc, NotFoundError):
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=exc.detail)
    if isinstance(exc, SpecificationInvalid):
        return HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail={"detail": exc.detail, "errors": exc.issues})
    if isinstance(exc, ValidationFailed):
        return HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=exc.detail)
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=exc.detail)


@asset_router.post("/{asset_id}/specifications/validate", response_model=ValidationResultResponse)
def validate_specification(
    asset_id: uuid.UUID,
    payload: SpecificationValidateRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Validate a document for this asset without saving it. Returns the
    structured result even when the document is invalid (HTTP 200, `valid: false`);
    only unparseable input is a 422."""
    ensure_resource(db, current_user, Asset, asset_id, WRITE, not_found="Asset not found")  # Day 28: project membership
    try:
        return openapi_service.validate_specification(db, asset_id, payload)
    except (NotFoundError, ValidationFailed) as exc:
        raise _http(exc) from None


@asset_router.post("/{asset_id}/specifications", response_model=SpecificationResponse, status_code=status.HTTP_201_CREATED)
def import_specification(
    asset_id: uuid.UUID,
    payload: SpecificationImportRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    ensure_resource(db, current_user, Asset, asset_id, WRITE, not_found="Asset not found")  # Day 28: project membership
    try:
        return openapi_service.import_specification(db, asset_id, payload, current_user)
    except (NotFoundError, ConflictError, ValidationFailed) as exc:
        raise _http(exc) from None


@asset_router.get("/{asset_id}/specifications", response_model=list[SpecificationResponse])
def list_specifications(
    asset_id: uuid.UUID,
    include_archived: bool = Query(default=False),
    current_user: User = Depends(require_tenant_member),
    db: Session = Depends(get_db),
):
    ensure_resource(db, current_user, Asset, asset_id, not_found="Asset not found")  # Day 28: project membership
    try:
        return openapi_service.list_specifications(db, asset_id, include_archived=include_archived)
    except (NotFoundError, ValidationFailed) as exc:
        raise _http(exc) from None


@router.get("/{specification_id}", response_model=SpecificationResponse)
def get_specification(
    specification_id: uuid.UUID,
    current_user: User = Depends(require_tenant_member),
    db: Session = Depends(get_db),
):
    ensure_resource(db, current_user, ApiSpecification, specification_id, not_found="Specification not found")  # Day 28: project membership
    try:
        return openapi_service.get_specification(db, specification_id)
    except NotFoundError as exc:
        raise _http(exc) from None


@router.get("/{specification_id}/document", response_model=SpecificationDocumentResponse)
def get_document(
    specification_id: uuid.UUID,
    current_user: User = Depends(require_tenant_member),
    db: Session = Depends(get_db),
):
    ensure_resource(db, current_user, ApiSpecification, specification_id, not_found="Specification not found")  # Day 28: project membership
    import json

    try:
        spec = openapi_service.get_specification(db, specification_id)
    except NotFoundError as exc:
        raise _http(exc) from None
    return {"id": spec.id, "version": spec.version, "content_sha256": spec.content_sha256, "redaction_count": spec.redaction_count, "document": json.loads(spec.content)}


@router.get("/{specification_id}/inventory", response_model=InventoryPage)
def get_inventory(
    specification_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(require_tenant_member),
    db: Session = Depends(get_db),
):
    ensure_resource(db, current_user, ApiSpecification, specification_id, not_found="Specification not found")  # Day 28: project membership
    try:
        spec = openapi_service.get_specification(db, specification_id)
    except NotFoundError as exc:
        raise _http(exc) from None
    return openapi_service.inventory_page(spec, limit=limit, offset=offset)


@router.post("/{specification_id}/archive", response_model=SpecificationResponse)
def archive_specification(
    specification_id: uuid.UUID,
    payload: SpecificationArchiveRequest,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    ensure_resource(db, current_user, ApiSpecification, specification_id, WRITE, not_found="Specification not found")
    try:
        return openapi_service.archive_specification(db, specification_id, current_user, payload.reason)
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None
