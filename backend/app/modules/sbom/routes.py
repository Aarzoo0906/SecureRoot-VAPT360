"""SBOM Management API (checkpoint 3B). Mounted only while FEATURE_SBOM_ENABLED=true.

    POST /api/v1/sbom/documents?project_id=&asset_id=&file_name=   analyst, admin (project write)   raw SBOM body
    GET  /api/v1/sbom/documents?project_id=&asset_id=&...          any tenant role (project read)   page of summaries
    GET  /api/v1/sbom/documents/{id}                               any tenant role (project read)   metadata, never content
    GET  /api/v1/sbom/documents/{id}/download                      any tenant role (project read)   the original bytes
    GET  /api/v1/sbom/documents/{id}/components                    any tenant role (project read)   page, source order
    GET  /api/v1/sbom/documents/{id}/dependencies                  any tenant role (project read)   page, stable order
    GET  /api/v1/sbom/components?project_id=&q=&...                any tenant role (project read)   project inventory page
    GET  /api/v1/sbom/components/{identity_key}?project_id=        any tenant role (project read)   entry, versions, occurrences
    GET  /api/v1/sbom/components/{identity_key}/relationships      any tenant role (project read)   cross-document relationships

The inventory (checkpoint 5A) is read-only and derived from the stored rows:
one entry per identity_key (a component at one version) over the project's
completed, non-archived documents. Ordinary reads are not audited, like the
other list endpoints.

Upload follows the platform's existing upload convention (APK, Greenbone):
the body is the raw file (no multipart parser is installed), Content-Length
is required and the body is streamed against the cap, so an oversized
upload is refused before it is buffered. The file name and Content-Type
are recorded as information only; the format is detected from the bytes.

Status codes: 201 imported; 422 the document was recorded as a failed
import (invalid or unsupported; the body carries the errors); 409 the same
document is already imported in the project; 413 too large; 411 no
Content-Length; 415 multipart body; 429 rate limit; 503 import capacity
busy (Retry-After). 404 for any project, asset or document the caller
cannot see (same body as a missing one); 403 for a role or project role
that does not allow the action; 401 unauthenticated.
"""
from __future__ import annotations

import hashlib
import uuid
from typing import Annotated, Literal, NoReturn

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response, status
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.api.deps import require_analyst_or_admin, require_tenant_member
from app.api.routes.mobile import _read_capped
from app.core import rate_limit
from app.core.config import get_settings
from app.db.session import get_db
from app.models.sbom import SbomDocument
from app.models.user import User
from app.modules.sbom import service
from app.modules.sbom.access import ProjectAccess
from app.modules.sbom.execution import ParserBusy, executor
from app.modules.sbom.repository import (
    DEFAULT_ORDER, Direction, DuplicateDocument, InventorySort, SbomRepository, SortOrder, SqlAlchemySbomRepository,
)
from app.modules.sbom.schemas import (
    SbomComponentOccurrence, SbomComponentOccurrencePage, SbomComponentPage, SbomComponentResponse, SbomComponentVersion,
    SbomDependencyPage, SbomDependencyResponse, SbomDocumentDetail, SbomDocumentPage, SbomDocumentSummary,
    SbomInventoryComponentDetail, SbomInventoryItem, SbomInventoryPage, SbomInventoryRelationship,
    SbomInventoryRelationshipPage,
)
from app.modules.sbom.validation.limits import limits_from_settings
from app.services.access_service import Need

router = APIRouter(prefix="/sbom", tags=["sbom"])

MAX_PAGE = 200
NOT_FOUND = "SBOM document not found"
COMPONENT_NOT_FOUND = "Component not found"
MAX_INVENTORY_OFFSET = 100_000
MAX_SEARCH_CHARS = 200
# sbom_components.identity_key: SHA-256, 64 lowercase hex characters (CHECK identity_key_format).
IdentityKey = Annotated[str, Path(pattern=r"^[0-9a-f]{64}$", description="Inventory entry key (64 lowercase hex)")]
_DOWNLOAD_TYPES = {
    ("cyclonedx", "json"): "application/vnd.cyclonedx+json",
    ("cyclonedx", "xml"): "application/vnd.cyclonedx+xml",
    ("spdx", "json"): "application/spdx+json",
    ("spdx", "tag_value"): "text/spdx",
}


def get_repository(db: Session = Depends(get_db)) -> SbomRepository:
    return SqlAlchemySbomRepository(db)


def get_access(db: Session = Depends(get_db)) -> ProjectAccess:
    return ProjectAccess(db)


def _readable_document(document_id: uuid.UUID, user: User, repo: SbomRepository, access: ProjectAccess) -> SbomDocument:
    """The document if the caller may read its project; 404 otherwise (same answer as for a missing id)."""
    document = repo.get_document(document_id)
    if document is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, NOT_FOUND)
    access.project(user, document.project_id, Need.READ, not_found=NOT_FOUND)
    return document


# ---------------------------------------------------------------- upload

@router.post("/documents", response_model=SbomDocumentDetail, status_code=status.HTTP_201_CREATED,
             responses={409: {"description": "Already imported in this project"},
                        413: {"description": "Larger than the upload limit"},
                        422: {"description": "Recorded as a failed import (invalid or unsupported document)"},
                        503: {"description": "Import capacity busy; retry later"}})
async def upload_document(
    request: Request,
    project_id: uuid.UUID = Query(),
    asset_id: uuid.UUID | None = Query(default=None),
    file_name: str | None = Query(default=None, max_length=255),
    current_user: User = Depends(require_analyst_or_admin),
    repo: SbomRepository = Depends(get_repository),
    access: ProjectAccess = Depends(get_access),
):
    # Authorisation before the body is read: a refused request never buffers a file.
    project = await run_in_threadpool(access.project, current_user, project_id, Need.WRITE)
    if asset_id is not None:
        await run_in_threadpool(access.asset_in_project, project, asset_id)
    rate_limit.enforce(rate_limit.SBOM_UPLOAD, str(current_user.id))
    content_type = request.headers.get("content-type")
    if (content_type or "").lower().startswith("multipart/"):
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "send the SBOM file itself as the request body, not a multipart form")
    max_bytes = get_settings().sbom_upload_max_bytes
    content = await _read_capped(request, max_bytes)

    upload = service.UploadedFile(file_name=service.clean_file_name(file_name), media_type=service.clean_media_type(content_type),
                                  content=content, sha256=hashlib.sha256(content).hexdigest())
    existing = await run_in_threadpool(repo.active_duplicate, project.id, upload.sha256)
    if existing is not None:
        await _refuse_duplicate(repo, current_user, project.id, asset_id, upload, existing)
    try:
        result = await executor.run(service.parse_and_store, repo, user=current_user, project_id=project.id,
                                    asset_id=asset_id, upload=upload, limits=limits_from_settings(max_bytes))
    except ParserBusy:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "SBOM import capacity is busy; try again shortly",
                            headers={"Retry-After": "30"}) from None
    except DuplicateDocument:                       # a concurrent upload of the same bytes won the race
        await _refuse_duplicate(repo, current_user, project.id, asset_id, upload, None)
    detail = await run_in_threadpool(SbomDocumentDetail.model_validate, result.document)
    if result.failed:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail={
            "message": "The SBOM could not be imported; the attempt was recorded without the file.",
            "document_id": str(detail.id), "import_status": detail.import_status,
            "validation_status": detail.validation_status, "detected_format": detail.original_format,
            "specification_version": detail.specification_version,
            "errors": detail.validation_errors, "warnings": detail.validation_warnings,
        })
    return detail


async def _refuse_duplicate(repo: SbomRepository, user: User, project_id: uuid.UUID, asset_id: uuid.UUID | None,
                            upload: service.UploadedFile, existing_id: uuid.UUID | None) -> NoReturn:
    await run_in_threadpool(service.record_duplicate, repo, user=user, project_id=project_id, asset_id=asset_id,
                            upload=upload, existing_id=existing_id)
    body: dict[str, str] = {"message": "This SBOM document is already imported in this project"}
    if existing_id is not None:     # only ever a document of a project the caller may write to
        body["existing_document_id"] = str(existing_id)
    raise HTTPException(status.HTTP_409_CONFLICT, detail=body)


# ---------------------------------------------------------------- reads

@router.get("/documents", response_model=SbomDocumentPage)
def list_documents(
    project_id: uuid.UUID = Query(),
    asset_id: uuid.UUID | None = Query(default=None),
    import_status: Literal["completed", "failed", "pending"] | None = Query(default=None),
    include_archived: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=MAX_PAGE),
    offset: int = Query(default=0, ge=0, le=100_000),
    current_user: User = Depends(require_tenant_member),
    repo: SbomRepository = Depends(get_repository),
    access: ProjectAccess = Depends(get_access),
):
    project = access.project(current_user, project_id, Need.READ)
    if asset_id is not None:
        access.asset_in_project(project, asset_id)
    rows, total = repo.list_documents(project.id, asset_id=asset_id, import_status=import_status,
                                      include_archived=include_archived, limit=limit, offset=offset)
    return SbomDocumentPage(items=[SbomDocumentSummary.model_validate(r) for r in rows], total=total, limit=limit, offset=offset)


@router.get("/documents/{document_id}", response_model=SbomDocumentDetail)
def get_document(document_id: uuid.UUID, current_user: User = Depends(require_tenant_member),
                 repo: SbomRepository = Depends(get_repository), access: ProjectAccess = Depends(get_access)):
    return SbomDocumentDetail.model_validate(_readable_document(document_id, current_user, repo, access))


@router.get("/documents/{document_id}/download", response_class=Response,
            responses={200: {"content": {"application/octet-stream": {}}, "description": "The original SBOM file"}})
def download_document(document_id: uuid.UUID, current_user: User = Depends(require_tenant_member),
                      repo: SbomRepository = Depends(get_repository), access: ProjectAccess = Depends(get_access)):
    """Viewers included (read-only). Failed imports have no stored file (404)."""
    document = _readable_document(document_id, current_user, repo, access)
    content = repo.document_content(document.id) if document.import_status == "completed" else None
    if content is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No stored file for this SBOM document (failed imports keep no file)")
    service.record_download(repo, user=current_user, document=document)
    media_type = _DOWNLOAD_TYPES.get((document.original_format, document.serialization), "application/octet-stream")
    return Response(content=content, media_type=media_type, headers={
        # file_name is sanitised to [A-Za-z0-9._ ()+-] at upload: safe inside the quotes.
        "Content-Disposition": f'attachment; filename="{service.clean_file_name(document.file_name)}"',
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    })


@router.get("/documents/{document_id}/components", response_model=SbomComponentPage)
def list_components(document_id: uuid.UUID, limit: int = Query(default=100, ge=1, le=MAX_PAGE),
                    offset: int = Query(default=0, ge=0, le=1_000_000), current_user: User = Depends(require_tenant_member),
                    repo: SbomRepository = Depends(get_repository), access: ProjectAccess = Depends(get_access)):
    document = _readable_document(document_id, current_user, repo, access)
    rows, total = repo.list_components(document.id, limit=limit, offset=offset)
    return SbomComponentPage(items=[SbomComponentResponse.model_validate(r) for r in rows], total=total, limit=limit, offset=offset)


@router.get("/documents/{document_id}/dependencies", response_model=SbomDependencyPage)
def list_dependencies(
    document_id: uuid.UUID,
    resolution_status: Literal["resolved", "unresolved_target", "unresolved_source", "unresolved"] | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=MAX_PAGE), offset: int = Query(default=0, ge=0, le=1_000_000),
    current_user: User = Depends(require_tenant_member), repo: SbomRepository = Depends(get_repository),
    access: ProjectAccess = Depends(get_access),
):
    document = _readable_document(document_id, current_user, repo, access)
    rows, total = repo.list_dependencies(document.id, resolution_status=resolution_status, limit=limit, offset=offset)
    return SbomDependencyPage(items=[SbomDependencyResponse.model_validate(r) for r in rows], total=total, limit=limit, offset=offset)


# ---------------------------------------------------------------- project-wide inventory (checkpoint 5A, read-only)

def _document_in_project(document_id: uuid.UUID, project_id: uuid.UUID, repo: SbomRepository) -> None:
    """A document filter must name a document of the already-authorised project (404 otherwise)."""
    document = repo.get_document(document_id)
    if document is None or document.project_id != project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, NOT_FOUND)


@router.get("/components", response_model=SbomInventoryPage)
def list_inventory(
    project_id: uuid.UUID = Query(),
    q: str | None = Query(default=None, max_length=MAX_SEARCH_CHARS,
                          description="Matched as literal text (case-insensitive) against name, group and purl"),
    component_type: str | None = Query(default=None, pattern=r"^[a-z][a-z0-9-]{0,39}$"),
    asset_id: uuid.UUID | None = Query(default=None),
    document_id: uuid.UUID | None = Query(default=None),
    sort: InventorySort = Query(default="name"),
    order: SortOrder | None = Query(default=None, description="Default: asc for name, desc for counts"),
    limit: int = Query(default=50, ge=1, le=MAX_PAGE),
    offset: int = Query(default=0, ge=0, le=MAX_INVENTORY_OFFSET),
    include_files: bool = Query(default=False, description="List `file` components (Syft lists every file of an "
                                "image). Off: packages only, unless component_type=file is asked for."),
    current_user: User = Depends(require_tenant_member),
    repo: SbomRepository = Depends(get_repository),
    access: ProjectAccess = Depends(get_access),
):
    """One entry per component version (identity_key) across the project's completed, non-archived SBOMs.
    An entry is listed when any of its occurrences matches the filters; its counts cover all occurrences.
    File entries are listed only on request (include_files, or component_type=file); they stay stored."""
    project = access.project(current_user, project_id, Need.READ)          # authorisation before any data access
    if asset_id is not None:
        access.asset_in_project(project, asset_id)
    if document_id is not None:
        _document_in_project(document_id, project.id, repo)
    rows, total = repo.list_inventory(project.id, q=(q or "").strip() or None, component_type=component_type,
                                      asset_id=asset_id, document_id=document_id, sort=sort,
                                      order=order or DEFAULT_ORDER[sort], limit=limit, offset=offset,
                                      include_files=include_files)
    return SbomInventoryPage(items=[SbomInventoryItem.model_validate(r) for r in rows], total=total, limit=limit, offset=offset)


@router.get("/components/{identity_key}", response_model=SbomInventoryComponentDetail)
def get_inventory_component(
    identity_key: IdentityKey,
    project_id: uuid.UUID = Query(),
    limit: int = Query(default=50, ge=1, le=MAX_PAGE, description="Occurrences per page"),
    offset: int = Query(default=0, ge=0, le=MAX_INVENTORY_OFFSET),
    current_user: User = Depends(require_tenant_member),
    repo: SbomRepository = Depends(get_repository),
    access: ProjectAccess = Depends(get_access),
):
    """The entry, other versions of the same package in the project, and its source occurrences
    (one database snapshot: the occurrence total always matches the entry's occurrence_count)."""
    project = access.project(current_user, project_id, Need.READ)
    detail = repo.component_detail(project.id, identity_key, limit=limit, offset=offset)
    if detail is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, COMPONENT_NOT_FOUND)
    occurrences = detail["occurrences"]
    return SbomInventoryComponentDetail.model_validate({
        **detail,
        "other_versions": [SbomComponentVersion.model_validate(v) for v in detail["other_versions"]],
        "occurrences": SbomComponentOccurrencePage(items=[SbomComponentOccurrence.model_validate(o) for o in occurrences["items"]],
                                                   total=occurrences["total"], limit=limit, offset=offset),
    })


@router.get("/components/{identity_key}/relationships", response_model=SbomInventoryRelationshipPage)
def list_inventory_relationships(
    identity_key: IdentityKey,
    project_id: uuid.UUID = Query(),
    direction: Direction = Query(default="dependencies",
                                 description="dependencies: what this component relates to; dependents: what relates to it"),
    limit: int = Query(default=50, ge=1, le=MAX_PAGE),
    offset: int = Query(default=0, ge=0, le=MAX_INVENTORY_OFFSET),
    current_user: User = Depends(require_tenant_member),
    repo: SbomRepository = Depends(get_repository),
    access: ProjectAccess = Depends(get_access),
):
    """Relationships of the entry across documents, deduplicated by (type, related entry); an unresolved
    end keeps its raw reference and has no identity."""
    project = access.project(current_user, project_id, Need.READ)
    found = repo.list_component_relationships(project.id, identity_key, direction=direction, limit=limit, offset=offset)
    if found is None:                         # existence, total and page come from one snapshot
        raise HTTPException(status.HTTP_404_NOT_FOUND, COMPONENT_NOT_FOUND)
    rows, total = found
    return SbomInventoryRelationshipPage(direction=direction, items=[SbomInventoryRelationship.model_validate(r) for r in rows],
                                         total=total, limit=limit, offset=offset)
