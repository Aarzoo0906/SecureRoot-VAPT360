"""Global search and notifications (final sprint Day 1).

Both only ever return what the caller could already open elsewhere:
* results and events are limited to visible projects (Day 28 membership;
  administrators see all);
* Task 4 (2026-11-25): viewers read the clients, projects, assets and scan
  jobs of their assigned projects elsewhere, so they get the same kinds of
  results and events, still limited to their visible projects;
* the clients list follows the same rule as GET /clients (only clients with a
  visible project for non-admins).

Search uses case-insensitive substring matching with LIKE wildcards escaped,
bounded input and bounded output. Notifications are computed from recorded
facts (finished jobs, newly seen critical/high findings, a cancellation
requested by someone else); nothing is stored, so "read" state is kept by the
client.
"""
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.asset import Asset
from app.models.client import Client
from app.models.enums import ScanStatus, Severity, UserRole
from app.models.finding import Finding
from app.models.project import Project
from app.models.scan_job import ScanJob
from app.models.user import User
from app.services import access_service

router = APIRouter(tags=["search"])

PER_KIND = 5
NOTIFICATION_WINDOW = timedelta(days=7)
MAX_NOTIFICATIONS = 30


class SearchHit(BaseModel):
    kind: Literal["client", "project", "asset", "finding"]
    id: str
    title: str
    subtitle: str | None = None
    project_id: str | None = None


class SearchResponse(BaseModel):
    query: str
    results: list[SearchHit]


def _pattern(q: str) -> str:
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _operational(user: User) -> bool:
    # Task 4 (2026-11-25): viewers included; every query stays limited to visible projects.
    return user.role in (UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)


@router.get("/search", response_model=SearchResponse)
def search(
    q: str = Query(min_length=2, max_length=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = q.strip()
    if len(query) < 2:
        return SearchResponse(query=query, results=[])
    like = _pattern(query)
    hits: list[SearchHit] = []

    def scoped(stmt, column):
        return access_service.filter_projects(stmt, column, db, current_user)

    if _operational(current_user):
        client_stmt = select(Client).where(Client.name.ilike(like, escape="\\")).order_by(Client.name).limit(PER_KIND)
        visible_clients = access_service.visible_client_ids(db, current_user)
        if visible_clients is not None:
            client_stmt = client_stmt.where(Client.id.in_(visible_clients) if visible_clients else Client.id.is_(None))
        hits += [SearchHit(kind="client", id=str(c.id), title=c.name) for c in db.scalars(client_stmt)]

        projects = db.execute(scoped(
            select(Project, Client.name).join(Client, Client.id == Project.client_id)
            .where(Project.name.ilike(like, escape="\\")).order_by(Project.name).limit(PER_KIND), Project.id)).all()
        hits += [SearchHit(kind="project", id=str(p.id), title=p.name, subtitle=cname, project_id=str(p.id)) for p, cname in projects]

        assets = db.scalars(scoped(
            select(Asset).where(or_(Asset.name.ilike(like, escape="\\"), Asset.target.ilike(like, escape="\\")))
            .order_by(Asset.name).limit(PER_KIND), Asset.project_id))
        hits += [SearchHit(kind="asset", id=str(a.id), title=a.name, subtitle=f"{a.asset_type.value} · {a.target}",
                           project_id=str(a.project_id)) for a in assets]

    findings = db.scalars(scoped(
        select(Finding).where(Finding.title.ilike(like, escape="\\"))
        .order_by(Finding.last_seen_at.desc()).limit(PER_KIND), Finding.project_id))
    hits += [SearchHit(kind="finding", id=str(f.id), title=f.title, subtitle=f"{f.severity.value} · {f.status.value}",
                       project_id=str(f.project_id)) for f in findings]
    return SearchResponse(query=query, results=hits)


# --------------------------------------------------------------------------
# Notifications
# --------------------------------------------------------------------------
class Notification(BaseModel):
    id: str
    kind: Literal["job_completed", "job_failed", "job_cancelled", "finding_new", "job_cancel_requested"]
    title: str
    detail: str
    severity: Literal["info", "success", "warning", "critical"]
    occurred_at: datetime
    project_id: str
    link_page: str
    link_id: str


class NotificationsResponse(BaseModel):
    items: list[Notification]
    window_days: int
    generated_at: datetime


@router.get("/notifications", response_model=NotificationsResponse)
def notifications(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    since = now - NOTIFICATION_WINDOW
    items: list[Notification] = []

    def scoped(stmt, column):
        return access_service.filter_projects(stmt, column, db, current_user)

    if _operational(current_user):
        jobs = db.execute(scoped(
            select(ScanJob, Asset.target).join(Asset, Asset.id == ScanJob.asset_id)
            .where(ScanJob.finished_at.is_not(None), ScanJob.finished_at >= since)
            .order_by(ScanJob.finished_at.desc()).limit(MAX_NOTIFICATIONS), ScanJob.project_id)).all()
        for job, target in jobs:
            outcome = job.outcome or job.status.value
            if job.status is ScanStatus.COMPLETED:
                kind, sev = "job_completed", ("warning" if outcome == "partial" else "success")
                title = "Scan completed" + (" (partial)" if outcome == "partial" else "")
            elif job.status is ScanStatus.CANCELLED:
                kind, sev, title = "job_cancelled", "info", "Scan cancelled"
            else:
                kind, sev, title = "job_failed", "critical", "Scan failed"
            items.append(Notification(
                id=f"job:{job.id}:{job.status.value}", kind=kind, title=title,
                detail=f"{job.scanner} on {target} · outcome: {outcome.replace('_', ' ')}", severity=sev,
                occurred_at=job.finished_at, project_id=str(job.project_id), link_page="scan-history", link_id=str(job.id)))
        pending = db.execute(scoped(
            select(ScanJob, Asset.target).join(Asset, Asset.id == ScanJob.asset_id)
            .where(ScanJob.status == ScanStatus.RUNNING, ScanJob.cancel_requested_at.is_not(None),
                   ScanJob.cancel_requested_by_id != current_user.id), ScanJob.project_id)).all()
        for job, target in pending:
            items.append(Notification(
                id=f"cancelreq:{job.id}", kind="job_cancel_requested", title="Cancellation requested",
                detail=f"{job.scanner} on {target} is being stopped", severity="info",
                occurred_at=job.cancel_requested_at, project_id=str(job.project_id), link_page="scan-history", link_id=str(job.id)))

    found = db.execute(scoped(
        select(Finding, Asset.target).join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.first_seen_at >= since, Finding.severity.in_([Severity.CRITICAL.value, Severity.HIGH.value]))
        .order_by(Finding.first_seen_at.desc()).limit(MAX_NOTIFICATIONS), Finding.project_id)).all()
    for f, target in found:
        sev = Severity(f.severity)
        items.append(Notification(
            id=f"finding:{f.id}", kind="finding_new", title=f"New {sev.value} finding",
            detail=f"{f.title} · {target}", severity="critical" if sev is Severity.CRITICAL else "warning",
            occurred_at=f.first_seen_at, project_id=str(f.project_id), link_page="vulnerabilities", link_id=str(f.id)))

    items.sort(key=lambda n: n.occurred_at, reverse=True)
    return NotificationsResponse(items=items[:MAX_NOTIFICATIONS], window_days=NOTIFICATION_WINDOW.days, generated_at=now)


@router.get("/notifications/count")
def notifications_count(
    since: datetime | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    """Cheap badge figure: notifications newer than `since` (client's last read)."""
    body = notifications(current_user=current_user, db=db)
    if since is not None and since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    return {"unread": sum(1 for n in body.items if since is None or n.occurred_at > since)}
