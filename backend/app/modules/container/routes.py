"""Container image scanning API (Phase 3).

Mounted only while FEATURE_CONTAINER_SCANNING_ENABLED, FEATURE_SBOM_ENABLED and FEATURE_SBOM_VULNERABILITIES_ENABLED
are all true (module.py). Project routes call ensure_project (through the SBOM module's ProjectAccess) before reading
anything; registry routes are scoped to the caller's own organisation (RLS enforces the same).

    GET    /container/registries                          organisation registries (tenant member)
    POST   /container/registries                          register a registry (admin; host must be operator-allowed)
    PATCH  /container/registries/{registry_id}            rename, enable/disable, change auth (admin)
    DELETE /container/registries/{registry_id}            remove (admin)
    GET    /container/images?project_id=                  image assets with latest scan, digest, SBOM
    GET    /container/images/{asset_id}?project_id=       detail: scan results, digest history, jobs
    POST   /container/scan-results/{result_id}/import?project_id=&analyse=   import the image SBOM (+ analysis)
    GET    /container/images/{asset_id}/vulnerabilities/export?project_id=&format=csv|json
    GET    /container/images/{asset_id}/report?project_id=  image security report (PDF; analyst/admin)

Scans themselves are ordinary scan jobs (POST /projects/{project_id}/scan-jobs with the container profile).
Errors are fixed codes; 404 for anything outside the caller's projects or organisation.
"""
from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst_or_admin, require_tenant_member
from app.core import rate_limit
from app.core.config import get_settings
from app.db.session import get_db
from app.models.container import ContainerImageScanResult
from app.models.user import User
from app.modules.container import schemas as s
from app.modules.container import service
from app.modules.sbom import service as sbom_service
from app.modules.sbom.access import ProjectAccess
from app.modules.sbom.execution import ParserBusy, executor
from app.modules.sbom.repository import DuplicateDocument, SqlAlchemySbomRepository
from app.modules.sbom.validation.limits import limits_from_settings
from app.services import audit_service
from app.services.access_service import Need

router = APIRouter(prefix="/container", tags=["container-scanning"])


def get_access(db: Session = Depends(get_db)) -> ProjectAccess:
    return ProjectAccess(db)


def _http(exc: service.ContainerError) -> HTTPException:
    return HTTPException(exc.status, exc.code)


def _org(user: User) -> uuid.UUID:
    if user.organization_id is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "registry_not_found")
    return user.organization_id


# ---------------------------------------------------------------- registries

@router.get("/registries", response_model=list[s.RegistryOut])
def list_registries(current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db)):
    return service.list_registries(db, _org(current_user))


@router.post("/registries", response_model=s.RegistryOut, status_code=status.HTTP_201_CREATED)
def create_registry(payload: s.RegistryCreate, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    _org(current_user)
    try:
        return service.create_registry(db, current_user, payload)
    except service.ContainerError as exc:
        raise _http(exc) from None


@router.get("/registries/{registry_id}", response_model=s.RegistryDetail)
def registry_detail(registry_id: uuid.UUID, current_user: User = Depends(require_tenant_member),
                    db: Session = Depends(get_db)):
    """2026-12-10: one registry of the caller's organisation (another organisation's id is 404, never 403).
    P1-3 (2026-12-11): its images, jobs, failures and counts cover only projects the caller may see."""
    _org(current_user)
    try:
        return service.registry_detail(db, current_user, registry_id)
    except service.ContainerError as exc:
        raise _http(exc) from None


@router.patch("/registries/{registry_id}", response_model=s.RegistryOut)
def update_registry(registry_id: uuid.UUID, payload: s.RegistryUpdate, current_user: User = Depends(require_admin),
                    db: Session = Depends(get_db)):
    _org(current_user)
    try:
        return service.update_registry(db, current_user, registry_id, payload)
    except service.ContainerError as exc:
        raise _http(exc) from None


@router.delete("/registries/{registry_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_registry(registry_id: uuid.UUID, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    _org(current_user)
    try:
        service.delete_registry(db, current_user, registry_id)
    except service.ContainerError as exc:
        raise _http(exc) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------- images

@router.get("/images", response_model=s.ImageList)
def list_images(project_id: uuid.UUID = Query(),
                q: str | None = Query(default=None, max_length=200, description="Name or image reference contains"),
                scan_state: Literal["scanned", "never_scanned"] | None = Query(default=None),
                criticality: Literal["critical", "high", "medium", "low"] | None = Query(default=None),
                sort: Literal["name", "last_scanned", "open_findings", "criticality"] = Query(default="name"),
                order: Literal["asc", "desc"] = Query(default="asc"),
                limit: int = Query(default=service.IMAGE_PAGE_DEFAULT, ge=1, le=service.IMAGE_PAGE_MAX),
                offset: int = Query(default=0, ge=0, le=100_000),
                current_user: User = Depends(require_tenant_member),
                db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    """A page of the project's container images (bounded; a fixed number of queries per page)."""
    project = access.project(current_user, project_id, Need.READ)
    return service.list_images(db, project, q=(q or "").strip() or None, scan_state=scan_state, criticality=criticality,
                               sort=sort, order=order, limit=limit, offset=offset)


@router.get("/images/{asset_id}", response_model=s.ImageDetail)
def image_detail(asset_id: uuid.UUID, project_id: uuid.UUID = Query(), current_user: User = Depends(require_tenant_member),
                 db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    try:
        return service.image_detail(db, project, asset_id)
    except service.ContainerError as exc:
        raise _http(exc) from None


@router.post("/scan-results/{result_id}/import", response_model=s.ImportOut,
             responses={409: {"description": "The scan result failed to import; scan again"},
                        422: {"description": "The image SBOM was recorded as a failed import"},
                        503: {"description": "Import capacity busy; retry later"}})
async def import_result(result_id: uuid.UUID, project_id: uuid.UUID = Query(), analyse: bool = Query(default=True),
                        current_user: User = Depends(require_analyst_or_admin), db: Session = Depends(get_db),
                        access: ProjectAccess = Depends(get_access)):
    project = await run_in_threadpool(access.project, current_user, project_id, Need.WRITE)
    try:
        row = await run_in_threadpool(service.result_in_project, db, project, result_id)
    except service.ContainerError as exc:
        raise _http(exc) from None
    if row.import_status == "failed":
        raise HTTPException(status.HTTP_409_CONFLICT, row.import_error_code or "import_failed")
    archived: list[uuid.UUID] = []
    if row.import_status == "pending":
        rate_limit.enforce(rate_limit.SBOM_UPLOAD, str(current_user.id))
        content = await run_in_threadpool(lambda: db.execute(select(ContainerImageScanResult.sbom_content).where(
            ContainerImageScanResult.id == row.id)).scalar_one())
        if content is None:            # imported concurrently by another request
            await run_in_threadpool(db.refresh, row)
        else:
            max_bytes = get_settings().sbom_upload_max_bytes
            if len(content) > max_bytes:
                await run_in_threadpool(service.finish_import, db, current_user, project, row, None,
                                        failed_code="sbom_too_large")
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "sbom_too_large")
            upload = service.upload_for(row, content)
            repo = SqlAlchemySbomRepository(db)
            document_id = await run_in_threadpool(repo.active_duplicate, project.id, upload.sha256)
            if document_id is None:
                try:
                    result = await executor.run(sbom_service.parse_and_store, repo, user=current_user,
                                                project_id=project.id, asset_id=row.asset_id, upload=upload,
                                                limits=limits_from_settings(max_bytes))
                except ParserBusy:
                    raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "sbom_import_busy",
                                        headers={"Retry-After": "30"}) from None
                except DuplicateDocument:
                    result = None
                    document_id = await run_in_threadpool(repo.active_duplicate, project.id, upload.sha256)
                if result is not None:
                    if result.failed:
                        await run_in_threadpool(service.finish_import, db, current_user, project, row,
                                                result.document.id, failed_code="sbom_invalid")
                        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "sbom_invalid")
                    document_id = result.document.id
            archived = await run_in_threadpool(service.finish_import, db, current_user, project, row, document_id,
                                               failed_code=None)
            await run_in_threadpool(db.refresh, row)
    analysis = await run_in_threadpool(service.start_analysis, db, current_user, project) if analyse else None
    out = await run_in_threadpool(s.ScanResultOut.model_validate, row)
    return s.ImportOut(result=out, document_id=row.sbom_document_id, archived_document_ids=archived, analysis=analysis)


@router.get("/images/{asset_id}/vulnerabilities/export")
def export_vulnerabilities(asset_id: uuid.UUID, project_id: uuid.UUID = Query(),
                           format: Literal["csv", "json"] = Query(default="csv"),
                           current_user: User = Depends(require_tenant_member), db: Session = Depends(get_db),
                           access: ProjectAccess = Depends(get_access)):
    project = access.project(current_user, project_id, Need.READ)
    try:
        detail = service.image_detail(db, project, asset_id)
    except service.ContainerError as exc:
        raise _http(exc) from None
    if detail.sbom_document_id is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "image_has_no_imported_sbom")
    rows, meta = service.export_rows(db, project, detail.sbom_document_id)
    audit_service.record(db, "container.vulnerabilities_exported", outcome="success", actor=current_user,
                         project_id=project.id, asset_id=asset_id, detail=f"image vulnerability export ({format})",
                         metadata={"format": format, "row_count": len(rows), "digest": detail.current_digest,
                                   "truncated": bool(meta.get("truncated"))})
    db.commit()
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    name = f"image-vulnerabilities-{(detail.current_digest or 'unknown')[7:19]}-{stamp}.{format}"
    headers = {"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store",
               "X-Content-Type-Options": "nosniff"}
    if format == "json":
        body = {"image": {"reference": detail.reference, "digest": detail.current_digest, "platform":
                          detail.latest_result.platform if detail.latest_result else None,
                          "sbom_document_id": str(detail.sbom_document_id)}, **meta, "rows": rows}
        return Response(json.dumps(body, indent=1, default=str), media_type="application/json", headers=headers)
    return Response(service.to_csv(rows), media_type="text/csv; charset=utf-8", headers=headers)


@router.get("/images/{asset_id}/report", responses={200: {"content": {"application/pdf": {}}},
                                                   503: {"description": "PDF rendering is not available"}})
def image_report(asset_id: uuid.UUID, project_id: uuid.UUID = Query(), current_user: User = Depends(require_analyst_or_admin),
                 db: Session = Depends(get_db), access: ProjectAccess = Depends(get_access)):
    """Container image security report (PDF), rendered by the same sandboxed renderer as the assessment report."""
    from app.reports.renderer import RendererUnavailable, render_html, render_pdf
    project = access.project(current_user, project_id, Need.READ)
    rate_limit.enforce(rate_limit.REPORT_PDF, str(current_user.id))
    try:
        context = service.report_context(db, current_user, project, asset_id)
    except service.ContainerError as exc:
        raise _http(exc) from None
    try:
        pdf = render_pdf(render_html(context, "image_report.html.j2"))
    except RendererUnavailable:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "pdf_renderer_unavailable") from None
    audit_service.record(db, "container.report_generated", outcome="success", actor=current_user, project_id=project.id,
                         asset_id=asset_id, detail="container image security report generated",
                         metadata={"report_id": context["report"]["id"], "digest": context["image"]["digest"],
                                   "rows": len(context["rows"]), "size_bytes": len(pdf)})
    db.commit()
    name = f"AutoInspect-Image-Report-{(context['image']['digest'] or 'unscanned')[7:19]}-{datetime.now(UTC):%Y%m%d}.pdf"
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
