"""Dashboard data, computed from real records (Day 26; redesigned 2026-11-23).

Every endpoint is limited to the projects the caller may see INSIDE their own
organisation (access_service), and optionally to ONE project (`project_id`,
404 if not visible). Filters where meaningful: `date_from` / `date_to`,
`module` (assessment category), `severity`. Since Task 4 (2026-11-25)
viewers also see the operational figures (assets, scans) of their projects.

No finding text beyond titles/CWE of grouped vulnerabilities, no evidence.

Security score (transparent, documented in the UI tooltip):
    100 - min(100, 10*critical + 5*high + 2*medium + 0.5*low)
over ACTIVE findings (open / confirmed / in progress) in scope. It is a
simple triage indicator, not a certification.
"""
import uuid
from datetime import UTC, date, datetime, time, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import and_, case, distinct, func, literal, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.enums import ACTIVE_SCAN_MODULES, active_scan_modules, FindingStatus, ScanModule, ScanStatus, Severity, UserRole
from app.models.finding import Finding
from app.models.finding_status_change import FindingStatusChange
from app.models.project import Project
from app.models.scan_job import ScanJob
from app.models.user import User
from app.services import access_service

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

ACTIVE = [FindingStatus.OPEN.value, FindingStatus.CONFIRMED.value, FindingStatus.IN_PROGRESS.value]
SEVERITIES = [s.value for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFORMATIONAL)]
WEIGHTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "informational": 0.0}
RECENT_JOBS = 8


# ------------------------------------------------------------------ filters
class Filters:
    def __init__(self, db: Session, user: User, project_id: uuid.UUID | None, date_from: date | None,
                 date_to: date | None, module: ScanModule | None, severity: Severity | None):
        if module is not None and module not in ACTIVE_SCAN_MODULES:
            raise HTTPException(422, "module must be web, api, mobile or network")
        visible = access_service.visible_project_ids(db, user)
        if project_id is not None:
            if project_id not in visible:
                raise HTTPException(404, "Project not found")
            visible = {project_id}
        self.ids = visible
        self.start = datetime.combine(date_from, time.min, tzinfo=UTC) if date_from else None
        self.end = datetime.combine(date_to, time.max, tzinfo=UTC) if date_to else None
        self.module, self.severity = module, severity
        # Task 4 (2026-11-25): viewers read assets and scans of their assigned projects too.
        self.operational = user.role in (UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)

    def scanners(self) -> list[str] | None:
        if self.module is None:
            return None
        from app.scanners.registry import registry
        return [c.scanner_id for c in registry.list_capabilities(module=self.module)]

    def findings(self, stmt, *, dated: bool = True):
        stmt = stmt.where(Finding.project_id.in_(self.ids)) if self.ids else stmt.where(literal(False))
        if self.scanners() is not None:
            stmt = stmt.where(Finding.scanner.in_(self.scanners()))
        if self.severity is not None:
            stmt = stmt.where(Finding.severity == self.severity.value)
        if dated and self.start is not None:
            stmt = stmt.where(Finding.last_seen_at >= self.start)
        if dated and self.end is not None:
            stmt = stmt.where(Finding.first_seen_at <= self.end)
        return stmt

    def jobs(self, stmt, *, dated: bool = True):
        stmt = stmt.where(ScanJob.project_id.in_(self.ids)) if self.ids else stmt.where(literal(False))
        if self.module is not None:
            stmt = stmt.where(ScanJob.module == self.module)
        if dated and self.start is not None:
            stmt = stmt.where(ScanJob.created_at >= self.start)
        if dated and self.end is not None:
            stmt = stmt.where(ScanJob.created_at <= self.end)
        return stmt


def filters(project_id: uuid.UUID | None = Query(default=None), date_from: date | None = Query(default=None),
            date_to: date | None = Query(default=None), module: ScanModule | None = Query(default=None),
            severity: Severity | None = Query(default=None),
            current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Filters:
    if date_from and date_to and date_from > date_to:
        raise HTTPException(422, "date_from must be on or before date_to")
    return Filters(db, current_user, project_id, date_from, date_to, module, severity)


def security_score(counts: dict[str, int]) -> float:
    return round(100.0 - min(100.0, sum(WEIGHTS[s] * counts.get(s, 0) for s in WEIGHTS)), 1)


# ------------------------------------------------------------------ summary
class RecentJob(BaseModel):
    id: str
    project_id: str
    project_name: str
    asset_target: str
    module: str
    scanner: str
    status: str
    outcome: str | None = None
    queued_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    duration_seconds: float | None = None
    findings: int = 0


class DashboardSummary(BaseModel):
    projects: int
    assets: int | None
    assets_added_7d: int | None
    scans_total: int | None
    scans_7d: int | None
    scans_running: int | None = None
    scans_by_status: dict[str, int] | None
    findings_total: int
    findings_active: int
    findings_active_critical: int
    findings_active_high: int
    findings_active_by_severity: dict[str, int] = {}
    findings_resolved: int = 0
    findings_resolved_7d: int
    security_score: float = 100.0
    recent_jobs: list[RecentJob] | None
    generated_at: datetime


def _job_rows(db: Session, f: Filters, limit: int):
    from app.models.finding_occurrence import FindingOccurrence
    occ = (select(FindingOccurrence.scan_job_id, func.count(FindingOccurrence.id).label("n"))
           .group_by(FindingOccurrence.scan_job_id).subquery())
    rows = db.execute(f.jobs(
        select(ScanJob, Project.name, Asset.target, func.coalesce(occ.c.n, 0))
        .join(Project, Project.id == ScanJob.project_id).join(Asset, Asset.id == ScanJob.asset_id)
        .outerjoin(occ, occ.c.scan_job_id == ScanJob.id)
    ).order_by(ScanJob.created_at.desc()).limit(limit)).all()
    out = []
    for j, pname, target, n in rows:
        dur = (j.finished_at - j.started_at).total_seconds() if j.finished_at and j.started_at else None
        out.append(RecentJob(id=str(j.id), project_id=str(j.project_id), project_name=pname, asset_target=target,
                             module=j.module.value, scanner=j.scanner, status=j.status.value, outcome=j.outcome,
                             queued_at=j.queued_at, started_at=j.started_at, finished_at=j.finished_at,
                             duration_seconds=dur, findings=int(n)))
    return out


@router.get("/summary", response_model=DashboardSummary)
def dashboard_summary(f: Filters = Depends(filters), db: Session = Depends(get_db)):
    now = datetime.now(UTC)
    week = now - timedelta(days=7)

    def finding_count(*where) -> int:
        return db.scalar(f.findings(select(func.count(Finding.id)).where(*where))) or 0

    active = {s: 0 for s in SEVERITIES}
    for sev, n in db.execute(f.findings(select(Finding.severity, func.count(Finding.id))
                                        .where(Finding.status.in_(ACTIVE)).group_by(Finding.severity))):
        active[sev.value if hasattr(sev, "value") else str(sev)] = n
    summary = DashboardSummary(
        projects=len(f.ids), assets=None, assets_added_7d=None, scans_total=None, scans_7d=None, scans_by_status=None,
        findings_total=finding_count(), findings_active=sum(active.values()),
        findings_active_critical=active["critical"], findings_active_high=active["high"],
        findings_active_by_severity=active,
        findings_resolved=finding_count(Finding.status == FindingStatus.RESOLVED.value),
        findings_resolved_7d=finding_count(Finding.status == FindingStatus.RESOLVED.value, Finding.resolved_at >= week),
        security_score=security_score(active), recent_jobs=None, generated_at=now,
    )
    if not f.operational:
        return summary
    in_scope = (lambda s: s.where(Asset.project_id.in_(f.ids))) if f.ids else (lambda s: s.where(literal(False)))
    summary.assets = db.scalar(in_scope(select(func.count(Asset.id)))) or 0
    summary.assets_added_7d = db.scalar(in_scope(select(func.count(Asset.id)).where(Asset.created_at >= week))) or 0
    by_status = {s.value: 0 for s in ScanStatus}
    for status, count in db.execute(f.jobs(select(ScanJob.status, func.count(ScanJob.id)).group_by(ScanJob.status))):
        by_status[status.value if hasattr(status, "value") else str(status)] = count
    summary.scans_by_status = by_status
    summary.scans_total = sum(by_status.values())
    summary.scans_running = by_status.get(ScanStatus.RUNNING.value, 0)
    summary.scans_7d = db.scalar(f.jobs(select(func.count(ScanJob.id)).where(ScanJob.created_at >= week), dated=False)) or 0
    summary.recent_jobs = _job_rows(db, f, RECENT_JOBS)
    return summary


# ------------------------------------------------------------------ heatmap
class AssetRisk(BaseModel):
    asset_id: str
    asset_name: str
    asset_target: str
    asset_type: str
    project_id: str
    project_name: str
    counts: dict[str, int]
    weighted: float


@router.get("/asset-severity", response_model=list[AssetRisk])
def asset_severity(f: Filters = Depends(filters), db: Session = Depends(get_db),
                   limit: int = Query(default=12, ge=1, le=50)):
    """Active findings per asset and severity (heatmap rows), riskiest first."""
    sev_cols = [func.count(Finding.id).filter(Finding.severity == s).label(s) for s in SEVERITIES]
    rows = db.execute(f.findings(
        select(Asset.id, Asset.name, Asset.target, Asset.asset_type, Project.id, Project.name, *sev_cols)
        .join(Asset, Asset.id == Finding.asset_id).join(Project, Project.id == Finding.project_id)
        .where(Finding.status.in_(ACTIVE))
        .group_by(Asset.id, Asset.name, Asset.target, Asset.asset_type, Project.id, Project.name)
    )).all()
    out = []
    for r in rows:
        counts = {s: int(getattr(r, s)) for s in SEVERITIES}
        out.append(AssetRisk(asset_id=str(r[0]), asset_name=r[1], asset_target=r[2],
                             asset_type=r[3].value if hasattr(r[3], "value") else str(r[3]),
                             project_id=str(r[4]), project_name=r[5], counts=counts,
                             weighted=sum(WEIGHTS[s] * counts[s] for s in SEVERITIES)))
    out.sort(key=lambda a: (-a.weighted, -sum(a.counts.values()), a.asset_name))
    return out[:limit]


# ------------------------------------------------------------------ scan activity
class DayCount(BaseModel):
    day: date
    completed: int = 0
    failed: int = 0
    other: int = 0


class ScannerCount(BaseModel):
    scanner: str
    module: str
    total: int
    completed: int
    failed: int


class ScanActivity(BaseModel):
    days: list[DayCount]
    by_scanner: list[ScannerCount]
    recent: list[RecentJob]


def _days(days: int) -> list[date]:
    today = datetime.now(UTC).date()
    return [today - timedelta(days=i) for i in range(days - 1, -1, -1)]


@router.get("/scan-activity", response_model=ScanActivity)
def scan_activity(f: Filters = Depends(filters), db: Session = Depends(get_db),
                  days: int = Query(default=30, ge=1, le=180)):
    if not f.operational:
        raise HTTPException(403, "Scan activity is not available to viewers")
    since = datetime.combine(_days(days)[0], time.min, tzinfo=UTC)
    day = func.date(func.timezone("UTC", ScanJob.created_at))
    per_day = {d: DayCount(day=d) for d in _days(days)}
    for d, status, n in db.execute(f.jobs(select(day, ScanJob.status, func.count(ScanJob.id))
                                          .where(ScanJob.created_at >= since).group_by(day, ScanJob.status), dated=False)):
        row = per_day.get(d)
        if row is None:
            continue
        s = status.value if hasattr(status, "value") else str(status)
        if s == "completed":
            row.completed += n
        elif s == "failed":
            row.failed += n
        else:
            row.other += n
    by_scanner = [ScannerCount(scanner=sc, module=m.value if hasattr(m, "value") else str(m), total=t,
                               completed=c, failed=fl)
                  for sc, m, t, c, fl in db.execute(f.jobs(
                      select(ScanJob.scanner, ScanJob.module, func.count(ScanJob.id),
                             func.count(ScanJob.id).filter(ScanJob.status == ScanStatus.COMPLETED),
                             func.count(ScanJob.id).filter(ScanJob.status == ScanStatus.FAILED))
                      .group_by(ScanJob.scanner, ScanJob.module).order_by(func.count(ScanJob.id).desc())))]
    return ScanActivity(days=list(per_day.values()), by_scanner=by_scanner, recent=_job_rows(db, f, 15))


# ------------------------------------------------------------------ trends
class TrendDay(BaseModel):
    day: date
    new: int = 0
    resolved: int = 0
    reopened: int = 0
    open: int = 0


@router.get("/finding-trends", response_model=list[TrendDay])
def finding_trends(f: Filters = Depends(filters), db: Session = Depends(get_db),
                   days: int = Query(default=90, ge=7, le=365)):
    """Per UTC day: newly detected, resolved, reopened, and the open backlog at day end."""
    ds = _days(days)
    since = datetime.combine(ds[0], time.min, tzinfo=UTC)
    out = {d: TrendDay(day=d) for d in ds}
    new_day = func.date(func.timezone("UTC", Finding.first_seen_at))
    for d, n in db.execute(f.findings(select(new_day, func.count(Finding.id)).where(Finding.first_seen_at >= since)
                                      .group_by(new_day), dated=False)):
        if d in out:
            out[d].new = n
    res_day = func.date(func.timezone("UTC", Finding.resolved_at))
    for d, n in db.execute(f.findings(select(res_day, func.count(Finding.id)).where(Finding.resolved_at >= since)
                                      .group_by(res_day), dated=False)):
        if d in out:
            out[d].resolved = n
    re_day = func.date(func.timezone("UTC", FindingStatusChange.changed_at))
    for d, n in db.execute(f.findings(
            select(re_day, func.count(FindingStatusChange.id)).join(Finding, Finding.id == FindingStatusChange.finding_id)
            .where(FindingStatusChange.changed_at >= since, FindingStatusChange.from_status == FindingStatus.RESOLVED.value,
                   FindingStatusChange.to_status == FindingStatus.OPEN.value).group_by(re_day), dated=False)):
        if d in out:
            out[d].reopened = n
    # Backlog at the end of each day: detected by then and not resolved by then
    # (approximation: findings currently in false_positive/accepted_risk are
    # excluded throughout; their status-change dates are not replayed).
    rows = db.execute(f.findings(select(Finding.first_seen_at, Finding.resolved_at, Finding.status), dated=False)).all()
    for d in ds:
        end = datetime.combine(d, time.max, tzinfo=UTC)
        out[d].open = sum(1 for first, resolved, status in rows
                          if first <= end and (resolved is None or resolved > end)
                          and (status.value if hasattr(status, "value") else status) in ACTIVE + [FindingStatus.RESOLVED.value])
    return list(out.values())


# ------------------------------------------------------------------ projects / top vulnerabilities
class ProjectRisk(BaseModel):
    project_id: str
    project_name: str
    client_name: str
    assets: int
    scans: int
    open_findings: int
    critical: int
    high: int
    last_scan_at: datetime | None
    security_score: float


@router.get("/projects", response_model=list[ProjectRisk])
def project_overview(f: Filters = Depends(filters), db: Session = Depends(get_db)):
    from app.models.client import Client
    if not f.ids:
        return []
    projects = db.execute(select(Project.id, Project.name, Client.name).join(Client, Client.id == Project.client_id)
                          .where(Project.id.in_(f.ids)).order_by(Project.name)).all()
    assets = dict(db.execute(select(Asset.project_id, func.count(Asset.id)).where(Asset.project_id.in_(f.ids))
                             .group_by(Asset.project_id)).all())
    scans = {p: (n, last) for p, n, last in db.execute(f.jobs(select(ScanJob.project_id, func.count(ScanJob.id),
                                                                      func.max(ScanJob.finished_at)).group_by(ScanJob.project_id)))}
    sev = {}
    for p, s, n in db.execute(f.findings(select(Finding.project_id, Finding.severity, func.count(Finding.id))
                                         .where(Finding.status.in_(ACTIVE)).group_by(Finding.project_id, Finding.severity))):
        sev.setdefault(p, {})[s.value if hasattr(s, "value") else str(s)] = n
    out = []
    for pid, name, cname in projects:
        counts = sev.get(pid, {})
        n, last = scans.get(pid, (0, None))
        out.append(ProjectRisk(project_id=str(pid), project_name=name, client_name=cname, assets=assets.get(pid, 0),
                               scans=n if f.operational else 0, open_findings=sum(counts.values()),
                               critical=counts.get("critical", 0), high=counts.get("high", 0),
                               last_scan_at=last if f.operational else None, security_score=security_score(counts)))
    return out


class TopVulnerability(BaseModel):
    title: str
    cwe_id: str | None
    severity: str
    findings: int
    occurrences: int
    affected_assets: int


@router.get("/top-vulnerabilities", response_model=list[TopVulnerability])
def top_vulnerabilities(f: Filters = Depends(filters), db: Session = Depends(get_db),
                        limit: int = Query(default=10, ge=1, le=50)):
    sev_rank = case(*[(Finding.severity == s, i) for i, s in enumerate(SEVERITIES)], else_=9)
    rows = db.execute(f.findings(
        select(Finding.title, Finding.cwe_id, Finding.severity, func.count(Finding.id),
               func.coalesce(func.sum(Finding.occurrence_count), 0), func.count(distinct(Finding.asset_id)))
        .where(Finding.status.in_(ACTIVE)).group_by(Finding.title, Finding.cwe_id, Finding.severity)
        .order_by(func.min(sev_rank), func.count(Finding.id).desc(), Finding.title).limit(limit)
    )).all()
    return [TopVulnerability(title=t, cwe_id=c, severity=s.value if hasattr(s, "value") else str(s), findings=n,
                             occurrences=int(o), affected_assets=a) for t, c, s, n, o, a in rows]


# ------------------------------------------------------------------ scanner health
class ScannerHealth(BaseModel):
    scanner: str
    display_name: str
    module: str
    execution_mode: str
    available: bool
    last_run_at: datetime | None
    last_success_at: datetime | None
    last_status: str | None
    last_error: str | None
    version: str | None


@router.get("/scanner-health", response_model=list[ScannerHealth])
def scanner_health(f: Filters = Depends(filters), db: Session = Depends(get_db)):
    """Registered scanners of the four categories with their last run in scope."""
    from app.scanners.registry import registry
    out = []
    for caps in registry.list_capabilities():
        if caps.synthetic or caps.module not in active_scan_modules():
            continue
        last = db.scalar(f.jobs(select(ScanJob).where(ScanJob.scanner == caps.scanner_id), dated=False)
                         .order_by(ScanJob.created_at.desc()).limit(1))
        ok = db.scalar(f.jobs(select(ScanJob).where(ScanJob.scanner == caps.scanner_id,
                                                    ScanJob.status == ScanStatus.COMPLETED), dated=False)
                       .order_by(ScanJob.finished_at.desc()).limit(1))
        version = None
        if ok is not None:
            meta = db.scalar(select(AuditEvent.metadata_).where(AuditEvent.scan_job_id == ok.id,
                                                                AuditEvent.event_type == "execution.completed").limit(1))
            version = (meta or {}).get("scanner_version")
        out.append(ScannerHealth(
            scanner=caps.scanner_id, display_name=caps.display_name, module=caps.module.value,
            execution_mode=caps.execution_mode.value, available=caps.implemented,
            last_run_at=last.finished_at or last.created_at if last else None,
            last_success_at=ok.finished_at if ok else None,
            last_status=(last.outcome or last.status.value) if last else None,
            last_error=(last.error_message or "")[:200] or None if last and last.status is ScanStatus.FAILED else None,
            version=version))
    return out


# ------------------------------------------------------------------ recent activity
class Activity(BaseModel):
    occurred_at: datetime
    event_type: str
    actor: str | None
    project_id: str | None
    project_name: str | None
    detail: str
    outcome: str


ACTIVITY_TYPES = ("scan_job.queued", "scan_job.imported", "execution.completed", "execution.failed", "finding.status_changed",
                  "finding.comment_added", "report.generated", "report.downloaded", "authorization.approved",
                  "asset.created", "asset.updated", "invitation.accepted", "project.member_added")


@router.get("/recent-activity", response_model=list[Activity])
def recent_activity(f: Filters = Depends(filters), db: Session = Depends(get_db),
                    limit: int = Query(default=20, ge=1, le=100)):
    if not f.ids:
        return []
    stmt = (select(AuditEvent, User.full_name, Project.name)
            .outerjoin(User, User.id == AuditEvent.actor_id).outerjoin(Project, Project.id == AuditEvent.project_id)
            .where(AuditEvent.project_id.in_(f.ids), AuditEvent.event_type.in_(ACTIVITY_TYPES)))
    if f.start is not None:
        stmt = stmt.where(AuditEvent.occurred_at >= f.start)
    if f.end is not None:
        stmt = stmt.where(AuditEvent.occurred_at <= f.end)
    rows = db.execute(stmt.order_by(AuditEvent.occurred_at.desc()).limit(limit)).all()
    return [Activity(occurred_at=e.occurred_at, event_type=e.event_type,
                     actor=name or (f"worker {e.worker_id}" if e.worker_id else e.actor_type),
                     project_id=str(e.project_id) if e.project_id else None, project_name=pname,
                     detail=e.detail, outcome=e.outcome) for e, name, pname in rows]
