"""Project PDF reports (Day 25).

    POST /api/v1/projects/{project_id}/reports/preview  -> JSON counts
    POST /api/v1/projects/{project_id}/reports/pdf      -> application/pdf

Generation: analysts and admins (Organisation Admin within their own
organisation). Since 2026-11-23 every generated PDF is STORED (table
`reports`, bytes in the database under row-level security) and can be listed
and downloaded again by anyone who can read the project, viewers included:

    GET /api/v1/projects/{project_id}/reports   -> history
    GET /api/v1/organization/reports            -> the organisation's history (org admin)
    GET /api/v1/reports/{id}                    -> metadata
    GET /api/v1/reports/{id}/download           -> application/pdf Everything is
project-scoped and read-only apart from one `report.generated` audit event
(identifiers and counts, never report content). The PDF is built in memory
and streamed once; nothing is stored on the server.

These are plain `def` routes, so FastAPI runs them in its threadpool and a
slow render never blocks the event loop.
"""
from __future__ import annotations

import logging
import threading
import time
import uuid
from datetime import UTC, datetime

import hashlib
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session, undefer

from app.api.access import WRITE, ensure_project, ensure_resource
from app.api.deps import get_current_user, require_admin, require_analyst_or_admin
from app.core import rate_limit
from app.db.session import get_db
from app.core.config import get_settings
from app.models.report import Report
from app.models.user import User
from app.reports import context as report_context
from app.reports import renderer
from app.schemas.report import FrameworkCatalogueEntry, ReportRecord, ReportRequest, ReportScopePreview
from app.services import audit_service
from app.services.exceptions import NotFoundError, ValidationFailed

log = logging.getLogger("vapt360.reports")
project_reports_router = APIRouter(prefix="/projects", tags=["reports"])
reports_router = APIRouter(prefix="/reports", tags=["reports"])
org_reports_router = APIRouter(prefix="/organization", tags=["reports"])


def _context_or_http(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, exc.detail) from None
    except ValidationFailed as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, exc.detail) from None


@project_reports_router.post("/{project_id}/reports/preview", response_model=ReportScopePreview)
def preview_report(
    project_id: uuid.UUID,
    payload: ReportRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """What a report with these options would contain (counts only)."""
    ensure_project(db, current_user, project_id, WRITE)  # Day 28: project membership
    return _context_or_http(report_context.preview, db, project_id, payload)


def _begin_snapshot(db: Session) -> None:
    """Start the next transaction as REPEATABLE READ, READ ONLY. Only when the session draws connections from
    the engine pool (the API); a session bound to an existing Connection (the test harness's outer
    transaction) cannot change isolation mid-transaction and keeps its own."""
    from sqlalchemy.engine import Engine
    if isinstance(db.get_bind(), Engine):
        db.connection(execution_options={"isolation_level": "REPEATABLE READ", "postgresql_readonly": True})


# P1-2: process-wide cap on concurrent PDF renders (see Settings.report_render_concurrency).
_RENDER_SLOTS = threading.BoundedSemaphore(get_settings().report_render_concurrency)


@project_reports_router.post(
    "/{project_id}/reports/pdf",
    response_class=Response,
    responses={200: {"content": {"application/pdf": {}}, "description": "The report"}},
)
def generate_pdf_report(
    project_id: uuid.UUID,
    payload: ReportRequest,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    ensure_project(db, current_user, project_id, WRITE)  # Day 28: project membership
    rate_limit.enforce(rate_limit.REPORT_PDF, str(current_user.id))
    now = datetime.now(UTC)
    report_id = report_context.new_report_id(now)
    # P1-2 (2026-12-11): 1) collect everything in ONE consistent snapshot (REPEATABLE READ, read-only), so
    # counts, tables and appendices agree even if records change meanwhile; 2) end that transaction and hand the
    # connection back to the pool BEFORE rendering (CPU-bound, up to minutes); 3) reopen a short transaction to
    # store the report and its audit event. The RLS context is re-applied to every new transaction.
    db.commit()
    _begin_snapshot(db)
    ctx = _context_or_http(report_context.build_context, db, project_id, payload,
                           generated_by=current_user, now=now, report_id=report_id)
    db.commit()
    db.close()   # connection back to the pool; current_user stays usable (loaded, expire_on_commit=False)
    started = time.monotonic()
    if not _RENDER_SLOTS.acquire(timeout=get_settings().report_render_queue_seconds):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "The report renderer is busy; please retry shortly",
                            headers={"Retry-After": "30"})
    try:
        pdf = renderer.render_pdf(renderer.render_html(ctx))
    except renderer.RendererUnavailable:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "PDF rendering is not available on this server") from None
    except Exception:  # never leak template, path or library details to the client
        log.exception("report %s rendering failed", report_id)
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR,
                            f"Report generation failed (reference {report_id})") from None
    finally:
        _RENDER_SLOTS.release()
    seconds = round(time.monotonic() - started, 2)

    audit_service.record(
        db, "report.generated", outcome="success", detail=f"PDF report {report_id} generated",
        actor=current_user, project_id=project_id,
        metadata={"report_id": report_id, "finding_count": ctx["summary"]["total"], "bytes": len(pdf),
                  "render_seconds": seconds, "assets_selected": ctx["scope"]["assets_selected"],
                  "all_severities": ctx["filters"]["all_severities"], "all_statuses": ctx["filters"]["all_statuses"],
                  "evidence": payload.include_evidence, "comments": payload.include_comments,
                  "history": payload.include_status_history,
                  "framework_mapping": payload.include_framework_mapping, "window": bool(payload.detected_from or payload.detected_to)},
    )
    filename = report_context.safe_filename(ctx["client"]["name"] or "client", ctx["project"]["name"] or "project", now.date())
    project = ensure_project(db, current_user, project_id, WRITE)
    db.add(Report(
        organization_id=project.organization_id, project_id=project_id, reference=report_id,
        report_type="asset" if payload.asset_ids and len(payload.asset_ids) == 1 else "project",
        status="completed", title=f"{ctx['project']['name'] or 'Project'} - vulnerability assessment",
        filename=filename, generated_by_id=current_user.id, generated_at=now,
        parameters=payload.model_dump(mode="json"), finding_count=ctx["summary"]["total"], size_bytes=len(pdf),
        sha256=hashlib.sha256(pdf).hexdigest(), content=pdf,
        expires_at=now + timedelta(days=get_settings().report_retention_days),
    ))
    db.commit()

    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Report-Id": report_id,
        },
    )


def _record(r: Report) -> ReportRecord:
    return ReportRecord(id=r.id, reference=r.reference, project_id=r.project_id, report_type=r.report_type, status=r.status,
                        title=r.title, filename=r.filename, generated_by_id=r.generated_by_id, generated_at=r.generated_at,
                        finding_count=r.finding_count, size_bytes=r.size_bytes, sha256=r.sha256, expires_at=r.expires_at,
                        parameters=r.parameters)


def _expire_if_due(db: Session, r: Report) -> None:
    """Retention: clear content past `expires_at`; the history row stays."""
    if r.status == "completed" and r.expires_at is not None and r.expires_at <= datetime.now(UTC):
        r.status, r.content = "expired", None
        db.commit()


@project_reports_router.get("/{project_id}/reports", response_model=list[ReportRecord])
def list_project_reports(project_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db),
                         limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0)):
    """Report history of the project. Viewers included (read access)."""
    ensure_project(db, current_user, project_id)
    rows = db.scalars(select(Report).where(Report.project_id == project_id)
                      .order_by(Report.generated_at.desc()).limit(limit).offset(offset))
    return [_record(r) for r in rows]


@org_reports_router.get("/reports", response_model=list[ReportRecord])
def list_organization_reports(current_user: User = Depends(require_admin), db: Session = Depends(get_db),
                              project_id: uuid.UUID | None = Query(default=None),
                              generated_from: datetime | None = Query(default=None),
                              generated_to: datetime | None = Query(default=None),
                              limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0)):
    """Every report of the caller's organisation (Organisation Admin)."""
    stmt = select(Report).where(Report.organization_id == current_user.organization_id)
    if project_id is not None:
        stmt = stmt.where(Report.project_id == project_id)
    if generated_from is not None:
        stmt = stmt.where(Report.generated_at >= generated_from)
    if generated_to is not None:
        stmt = stmt.where(Report.generated_at <= generated_to)
    return [_record(r) for r in db.scalars(stmt.order_by(Report.generated_at.desc()).limit(limit).offset(offset))]


@reports_router.get("/framework-catalogue", response_model=list[FrameworkCatalogueEntry])
def framework_catalogue(current_user: User = Depends(get_current_user)):
    """The frameworks a report's indicative mapping can show (static reference data, no tenant data)."""
    from app.reports import frameworks as framework_data
    return framework_data.catalogue()


@reports_router.get("/{report_id}", response_model=ReportRecord)
def get_report(report_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    r = ensure_resource(db, current_user, Report, report_id, not_found="Report not found")
    _expire_if_due(db, r)
    return _record(r)


@reports_router.get("/{report_id}/download", response_class=Response,
                    responses={200: {"content": {"application/pdf": {}}, "description": "The stored report"}})
def download_report(report_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Anyone who can read the report's project (viewers included); 404 otherwise."""
    ensure_resource(db, current_user, Report, report_id, not_found="Report not found")
    r = db.scalar(select(Report).options(undefer(Report.content)).where(Report.id == report_id))
    _expire_if_due(db, r)
    if r.status != "completed" or r.content is None:
        raise HTTPException(status.HTTP_410_GONE, "The report content has expired (retention); generate a new one")
    audit_service.record(db, "report.downloaded", outcome="success", detail=f"PDF report {r.reference} downloaded",
                         actor=current_user, project_id=r.project_id, metadata={"report_id": r.reference})
    db.commit()
    return Response(content=r.content, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{r.filename}"', "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff", "X-Report-Id": r.reference,
    })
