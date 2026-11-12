"""Findings API.

Authorization model (existing design, documented limitation): roles are
global. Every authenticated role (viewer, analyst, admin) may read findings;
analysts and admins may change status. There is no per-project membership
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

from app.api.deps import get_current_user, require_analyst_or_admin
from app.db.session import get_db
from app.models.asset import Asset
from app.models.enums import FindingStatus, Severity
from app.models.finding import Finding
from app.models.finding_occurrence import FindingOccurrence
from app.models.finding_status_change import FindingStatusChange
from app.models.project import Project
from app.models.user import User
from app.schemas.finding import (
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
from app.services import audit_service, finding_lifecycle
from app.services.exceptions import NotFoundError, ServiceError, ValidationFailed

router = APIRouter(prefix="/findings", tags=["findings"])

MAX_LIMIT = 200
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


def _apply_filters(stmt: Select, *, project_id, asset_id, severity, status_, scanner, search) -> Select:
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
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Aggregate counts for dashboards. Counts only; no titles or evidence."""
    _require_project(db, project_id)
    base = select(Finding)
    if project_id is not None:
        base = base.where(Finding.project_id == project_id)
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
    sort: SortField = Query(default="last_seen_at"),
    order: SortOrder = Query(default="desc"),
    limit: int = Query(default=50, ge=1, le=MAX_LIMIT),
    offset: int = Query(default=0, ge=0, le=100_000),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _require_project(db, project_id)
    filters = dict(project_id=project_id, asset_id=asset_id, severity=severity, status_=status_, scanner=scanner, search=search)
    total = db.execute(_apply_filters(select(func.count()).select_from(Finding), **filters)).scalar_one()
    stmt = _apply_filters(select(Finding).options(joinedload(Finding.asset)), **filters)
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
            .where(Finding.correlation_key == finding.correlation_key, Finding.id != finding.id)
        ).scalar_one()
    data = FindingDetailResponse.model_validate(finding)
    return data.model_copy(update={
        "evidence_excerpt": latest.evidence_excerpt if latest else None,
        "evidence_sha256": latest.evidence_sha256 if latest else None,
        "correlated_count": correlated,
    })


@router.get("/{finding_id}", response_model=FindingDetailResponse)
def get_finding(finding_id: uuid.UUID, _: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _detail(db, _get(db, finding_id))


@router.get("/{finding_id}/occurrences", response_model=OccurrencePage)
def list_occurrences(
    finding_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=MAX_LIMIT),
    offset: int = Query(default=0, ge=0, le=100_000),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    finding = _get(db, finding_id)
    base = select(FindingOccurrence).where(FindingOccurrence.finding_id == finding.id)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.scalars(base.order_by(FindingOccurrence.seen_at.desc(), FindingOccurrence.id).limit(limit).offset(offset)).all()
    return OccurrencePage(items=[FindingOccurrenceResponse.model_validate(r) for r in rows], total=total, limit=limit, offset=offset)


@router.get("/{finding_id}/history", response_model=list[FindingStatusChangeResponse])
def status_history(finding_id: uuid.UUID, _: User = Depends(get_current_user), db: Session = Depends(get_db)):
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
    the second sees the first's result and is validated against it."""
    finding = _get(db, finding_id, for_update=True)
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
