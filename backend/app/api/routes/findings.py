"""Findings API.

Authorization model (existing design, documented limitation): roles are
global. Every authenticated role (viewer, analyst, admin) may read findings
and their comments; analysts and admins may change status and add comments
(Day 24; comments are append-only, there is no edit or delete route). There is no per-project membership
table yet, so "project authorization" means every query is scoped to a
project that must exist, and a finding is looked up by id without revealing
anything about other projects' findings beyond existence (same policy as
scan jobs and assets today).
"""
from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.api.access import WRITE, ensure_project, ensure_resource
from app.api.deps import get_current_user, require_analyst_or_admin
from app.core import rate_limit
from app.db.session import get_db
from app.models.asset import Asset
from app.models.enums import ACTIVE_SCAN_MODULES, FindingStatus, Severity, ScanModule
from app.models.finding import Finding
from app.models.finding_occurrence import FindingOccurrence
from app.models.finding_status_change import FindingStatusChange
from app.models.project import Project
from app.models.user import User
from app.schemas.finding import (
    FindingBulkItem,
    FindingBulkStatusResult,
    FindingBulkStatusUpdate,
    FindingCommentCreate,
    FindingCommentPage,
    FindingCommentResponse,
    FindingDetailResponse,
    FindingOccurrenceResponse,
    FindingPage,
    FindingStatusChangeResponse,
    FindingStatusUpdate,
    FindingSummaryCounts,
    FindingSummaryItem,
    OccurrencePage,
    SortField,
    SortOrder,
)
from app.services import access_service, audit_service, finding_comment_service, finding_lifecycle
from app.services.exceptions import NotFoundError, ServiceError, ValidationFailed
from app.services.finding_service import MAX_EXCERPT, safe_metadata
from app.workers.redaction import redact_text

router = APIRouter(prefix="/findings", tags=["findings"])

MAX_LIMIT = 200


def _safe_excerpt(text: str | None) -> str | None:
    """Read-path guard (Day 24). Ingestion already stores redacted, bounded
    excerpts; this re-applies the same redaction and bound on the way out so a
    row written by any other path still cannot leak a credential."""
    if text is None:
        return None
    return (redact_text(text) or "")[:MAX_EXCERPT]


def _occurrence_response(row: FindingOccurrence) -> FindingOccurrenceResponse:
    data = FindingOccurrenceResponse.model_validate(row)
    return data.model_copy(update={
        "evidence_excerpt": _safe_excerpt(data.evidence_excerpt),
        "metadata": safe_metadata(data.metadata or {}),
    })
SEVERITY_RANK = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFORMATIONAL: 4}
ACTIVE_STATUSES = (FindingStatus.OPEN, FindingStatus.CONFIRMED, FindingStatus.IN_PROGRESS)


def _http(exc: ServiceError) -> HTTPException:
    if isinstance(exc, NotFoundError):
        return HTTPException(status.HTTP_404_NOT_FOUND, exc.detail)
    if isinstance(exc, ValidationFailed):
        return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, exc.detail)
    return HTTPException(status.HTTP_409_CONFLICT, exc.detail)


def _require_project(db: Session, project_id: uuid.UUID | None) -> None:
    if project_id is not None and db.get(Project, project_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")


def _get(db: Session, finding_id: uuid.UUID, *, for_update: bool = False) -> Finding:
    """Load a finding; with `for_update` the row is locked (`SELECT ... FOR
    UPDATE`) for the rest of the transaction so concurrent status changes
    queue up and each one validates against the status the previous one
    committed. The eager asset join is skipped under the lock because
    PostgreSQL refuses FOR UPDATE on the nullable side of an outer join."""
    if for_update:
        finding = db.scalar(select(Finding).where(Finding.id == finding_id).with_for_update())
    else:
        finding = db.get(Finding, finding_id, options=[joinedload(Finding.asset)])
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    return finding


def _severity_order():
    from sqlalchemy import case
    return case({s.value: rank for s, rank in SEVERITY_RANK.items()}, value=Finding.severity, else_=9)


def _apply_filters(stmt: Select, *, project_id, asset_id, severity, status_, scanner, search,
                   module=None, cwe_id=None) -> Select:
    if module is not None:   # assessment category (2026-11-23): the module's scanners
        from app.scanners.registry import registry
        stmt = stmt.where(Finding.scanner.in_([c.scanner_id for c in registry.list_capabilities(module=module)]))
    if cwe_id:
        stmt = stmt.where(Finding.cwe_id == cwe_id)
    if project_id is not None:
        stmt = stmt.where(Finding.project_id == project_id)
    if asset_id is not None:
        stmt = stmt.where(Finding.asset_id == asset_id)
    if severity:
        stmt = stmt.where(Finding.severity.in_(severity))
    if status_:
        stmt = stmt.where(Finding.status.in_(status_))
    if scanner:
        stmt = stmt.where(Finding.scanner == scanner)
    if search:
        # Plain substring match; LIKE wildcards in the user's text are literal.
        pattern = "%" + search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        stmt = stmt.where(or_(Finding.title.ilike(pattern, escape="\\"), Finding.location.ilike(pattern, escape="\\"),
                              Finding.scanner_reference.ilike(pattern, escape="\\")))
    return stmt


@router.get("/summary", response_model=FindingSummaryCounts)
def finding_summary(
    project_id: uuid.UUID | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Aggregate counts for dashboards. Counts only; no titles or evidence.
    Day 28: limited to the caller's projects."""
    if project_id is not None:
        ensure_project(db, current_user, project_id)
    base = select(Finding)
    if project_id is not None:
        base = base.where(Finding.project_id == project_id)
    else:
        base = access_service.filter_projects(base, Finding.project_id, db, current_user)
    sub = base.subquery()

    by_status = {s: 0 for s in FindingStatus}
    for value, count in db.execute(select(sub.c.status, func.count()).group_by(sub.c.status)):
        by_status[FindingStatus(value)] = count
    by_severity = {s: 0 for s in Severity}
    for value, count in db.execute(select(sub.c.severity, func.count()).group_by(sub.c.severity)):
        by_severity[Severity(value)] = count
    active = {s: 0 for s in Severity}
    for value, count in db.execute(
        select(sub.c.severity, func.count()).where(sub.c.status.in_([s.value for s in ACTIVE_STATUSES])).group_by(sub.c.severity)
    ):
        active[Severity(value)] = count
    scanners = {name: count for name, count in db.execute(select(sub.c.scanner, func.count()).group_by(sub.c.scanner))}
    assets_affected = db.execute(select(func.count(func.distinct(sub.c.asset_id)))).scalar_one()
    last_seen = db.execute(select(func.max(sub.c.last_seen_at))).scalar_one()
    return FindingSummaryCounts(
        project_id=project_id, total=sum(by_status.values()), by_status=by_status, by_severity=by_severity,
        active_by_severity=active, assets_affected=assets_affected, scanners=scanners, last_seen_at=last_seen,
    )


@router.get("", response_model=FindingPage)
def list_findings(
    project_id: uuid.UUID | None = Query(default=None),
    asset_id: uuid.UUID | None = Query(default=None),
    severity: list[Severity] | None = Query(default=None),
    status_: list[FindingStatus] | None = Query(default=None, alias="status"),
    scanner: str | None = Query(default=None, max_length=100),
    search: str | None = Query(default=None, min_length=1, max_length=100),
    module: ScanModule | None = Query(default=None),
    cwe_id: str | None = Query(default=None, pattern=r"^CWE-\d{1,6}$"),
    sort: SortField = Query(default="last_seen_at"),
    order: SortOrder = Query(default="desc"),
    limit: int = Query(default=50, ge=1, le=MAX_LIMIT),
    offset: int = Query(default=0, ge=0, le=100_000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # Only the four assessment categories are filters; retired cloud values stay
    # in the enum for historical rows but are refused here (as in reports).
    if module is not None and module not in ACTIVE_SCAN_MODULES:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                            detail="module must be one of: web, api, mobile, network")
    # Day 28: an explicit project must be visible; otherwise only visible projects are listed.
    if project_id is not None:
        ensure_project(db, current_user, project_id)
    filters = dict(project_id=project_id, asset_id=asset_id, severity=severity, status_=status_, scanner=scanner, search=search,
                   module=module, cwe_id=cwe_id)
    scope = lambda stmt: access_service.filter_projects(stmt, Finding.project_id, db, current_user)  # noqa: E731
    total = db.execute(scope(_apply_filters(select(func.count()).select_from(Finding), **filters))).scalar_one()
    stmt = scope(_apply_filters(select(Finding).options(joinedload(Finding.asset)), **filters))
    column: Any = _severity_order() if sort == "severity" else getattr(Finding, sort)
    stmt = stmt.order_by(column.asc() if order == "asc" else column.desc(), Finding.last_seen_at.desc(), Finding.id)
    rows = db.scalars(stmt.limit(limit).offset(offset)).all()
    return FindingPage(items=[FindingSummaryItem.model_validate(r) for r in rows], total=total, limit=limit, offset=offset)


def _detail(db: Session, finding: Finding) -> FindingDetailResponse:
    latest = db.scalars(
        select(FindingOccurrence).where(FindingOccurrence.finding_id == finding.id)
        .order_by(FindingOccurrence.seen_at.desc()).limit(1)
    ).first()
    correlated = 0
    if finding.correlation_key:
        correlated = db.execute(
            select(func.count()).select_from(Finding)
            .where(Finding.correlation_key == finding.correlation_key, Finding.id != finding.id,
                   Finding.project_id == finding.project_id)   # never across projects/tenants (2026-11-23)
        ).scalar_one()
    project = db.get(Project, finding.project_id)
    data = FindingDetailResponse.model_validate(finding)
    return data.model_copy(update={
        "evidence_excerpt": _safe_excerpt(latest.evidence_excerpt) if latest else None,
        "evidence_sha256": latest.evidence_sha256 if latest else None,
        "evidence_seen_at": latest.seen_at if latest else None,
        "evidence_scan_job_id": latest.scan_job_id if latest else None,
        "correlated_count": correlated,
        "project_name": project.name if project else None,
        "comment_count": finding_comment_service.count_comments(db, finding.id),
    })


@router.get("/{finding_id}", response_model=FindingDetailResponse)
def get_finding(finding_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ensure_resource(db, current_user, Finding, finding_id, not_found="Finding not found")  # Day 28: project membership
    return _detail(db, _get(db, finding_id))


@router.get("/{finding_id}/occurrences", response_model=OccurrencePage)
def list_occurrences(
    finding_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=MAX_LIMIT),
    offset: int = Query(default=0, ge=0, le=100_000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ensure_resource(db, current_user, Finding, finding_id, not_found="Finding not found")  # Day 28: project membership
    finding = _get(db, finding_id)
    base = select(FindingOccurrence).where(FindingOccurrence.finding_id == finding.id)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.scalars(base.order_by(FindingOccurrence.seen_at.desc(), FindingOccurrence.id).limit(limit).offset(offset)).all()
    return OccurrencePage(items=[_occurrence_response(r) for r in rows], total=total, limit=limit, offset=offset)


@router.get("/{finding_id}/history", response_model=list[FindingStatusChangeResponse])
def status_history(finding_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ensure_resource(db, current_user, Finding, finding_id, not_found="Finding not found")  # Day 28: project membership
    finding = _get(db, finding_id)
    rows = db.execute(
        select(FindingStatusChange, User.email).outerjoin(User, User.id == FindingStatusChange.changed_by_id)
        .where(FindingStatusChange.finding_id == finding.id)
        .order_by(FindingStatusChange.changed_at, FindingStatusChange.id)
    ).all()
    return [FindingStatusChangeResponse.model_validate(change).model_copy(update={"changed_by_email": email})
            for change, email in rows]


@router.patch("/{finding_id}/status", response_model=FindingDetailResponse)
def update_status(
    finding_id: uuid.UUID,
    payload: FindingStatusUpdate,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Move a finding through its lifecycle. Closing verdicts (resolved,
    accepted_risk, false_positive) need a reason. Same status: no change.
    The row is locked first, so two analysts acting at once are serialised:
    the second sees the first's result and is validated against it. With
    `expected_status` (what the analyst's screen showed), a request made
    against a status that has since changed is refused with 409."""
    ensure_resource(db, current_user, Finding, finding_id, WRITE, not_found="Finding not found")  # Day 28: project membership
    finding = _get(db, finding_id, for_update=True)
    if payload.expected_status is not None and finding.status is not payload.expected_status:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"finding status changed to {finding.status.value} since it was loaded; reload and review before changing it",
        )
    try:
        change = finding_lifecycle.change_status(
            db, finding, payload.status, actor=current_user, reason=payload.reason,
            risk_accepted_until=payload.risk_accepted_until,
        )
    except ServiceError as exc:
        raise _http(exc) from None
    if change is not None:
        audit_service.record(
            db, "finding.status_changed", outcome="success",
            detail=f"finding status {change.from_status.value if change.from_status else 'none'} -> {change.to_status.value}",
            actor=current_user, project_id=finding.project_id, asset_id=finding.asset_id,
            metadata={"finding_id": str(finding.id), "from_status": change.from_status.value if change.from_status else None,
                      "to_status": change.to_status.value, "reason_given": change.reason is not None},
        )
        db.commit()
        db.refresh(finding)
    return _detail(db, finding)



# --------------------------------------------------------------------------
# Bulk triage (2026-11-23). Each finding goes through exactly the same checks
# as PATCH /{id}/status (project write access, lifecycle rules, reason for
# closing verdicts, row lock, audit event). Per-item results; one failing
# finding never blocks the others. Inaccessible ids report "not found".
# --------------------------------------------------------------------------
@router.post("/bulk-status", response_model=FindingBulkStatusResult)
def bulk_update_status(
    payload: FindingBulkStatusUpdate,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    results: list[FindingBulkItem] = []
    for fid in payload.finding_ids:
        try:
            ensure_resource(db, current_user, Finding, fid, WRITE, not_found="Finding not found")
            finding = _get(db, fid, for_update=True)
            change = finding_lifecycle.change_status(db, finding, payload.status, actor=current_user, reason=payload.reason,
                                                     risk_accepted_until=payload.risk_accepted_until)
            if change is not None:
                audit_service.record(
                    db, "finding.status_changed", outcome="success",
                    detail=f"finding status {change.from_status.value if change.from_status else 'none'} -> {change.to_status.value} (bulk)",
                    actor=current_user, project_id=finding.project_id, asset_id=finding.asset_id,
                    metadata={"finding_id": str(finding.id), "from_status": change.from_status.value if change.from_status else None,
                              "to_status": change.to_status.value, "reason_given": change.reason is not None, "bulk": True},
                )
            db.commit()
            results.append(FindingBulkItem(id=fid, ok=True, changed=change is not None))
        except HTTPException as exc:
            db.rollback()
            results.append(FindingBulkItem(id=fid, ok=False, error=str(exc.detail)))
        except ServiceError as exc:
            db.rollback()
            results.append(FindingBulkItem(id=fid, ok=False, error=_http(exc).detail))
    return FindingBulkStatusResult(results=results, changed=sum(1 for r in results if r.changed),
                                   failed=sum(1 for r in results if not r.ok))

# --------------------------------------------------------------------------
# Analyst comments (Day 24). Read: every authenticated role. Write: analyst
# and admin. Append-only: there is deliberately no PATCH or DELETE.
# --------------------------------------------------------------------------
def _comment_response(comment, email: str | None, name: str | None, *, redacted: bool = False) -> FindingCommentResponse:
    return FindingCommentResponse.model_validate(comment).model_copy(
        update={"author_email": email, "author_name": name, "redacted": redacted})


@router.get("/{finding_id}/comments", response_model=FindingCommentPage)
def list_comments(
    finding_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=MAX_LIMIT),
    offset: int = Query(default=0, ge=0, le=100_000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ensure_resource(db, current_user, Finding, finding_id, not_found="Finding not found")  # Day 28: project membership
    finding = _get(db, finding_id)
    rows, total = finding_comment_service.list_comments(db, finding.id, limit=limit, offset=offset)
    return FindingCommentPage(items=[_comment_response(c, email, name) for c, email, name in rows],
                              total=total, limit=limit, offset=offset)


@router.post("/{finding_id}/comments", response_model=FindingCommentResponse, status_code=status.HTTP_201_CREATED)
def add_comment(
    finding_id: uuid.UUID,
    payload: FindingCommentCreate,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
):
    """Add a plain-text note. Secrets in the text are redacted before it is
    stored; `redacted: true` in the response says so."""
    ensure_resource(db, current_user, Finding, finding_id, WRITE, not_found="Finding not found")  # Day 28: project membership
    rate_limit.enforce(rate_limit.COMMENT_CREATE, str(current_user.id))
    finding = _get(db, finding_id)
    try:
        added = finding_comment_service.add_comment(db, finding, author=current_user, body=payload.body)
    except ServiceError as exc:
        raise _http(exc) from None
    db.commit()
    return _comment_response(added.comment, current_user.email, current_user.full_name, redacted=added.redacted)
