"""Build the sanitized, project-scoped context for a PDF report (Day 25).

Rules
-----
* Read-only. Nothing here writes: authorization is derived with
  `scope_service.evaluate_asset` (not `get_asset_authorization_status`, which
  refreshes a cached flag).
* Project-scoped by construction: every query filters on `project_id`, and
  every row is re-checked against the project before it enters the context.
  A caller-supplied asset id that is not in the project is refused.
* Untrusted text (scanner output, analyst notes) is redacted again with the
  evidence patterns, stripped of control characters and bounded here, even
  though ingestion already did this: the report never relies on it.
* Facts only. Missing data stays `None` and the template says "not provided";
  no score, CVE detail or remediation is invented.
* The context is plain Python data (str, int, dict, list); the template gets
  nothing that can reach the database.
"""
from __future__ import annotations

import re
import secrets
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, date, datetime, time
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.authorization import Authorization
from app.models.client import Client
from app.models.enums import FindingStatus, ScanStatus, Severity
from app.models.finding import Finding
from app.models.finding_comment import FindingComment
from app.models.finding_occurrence import FindingOccurrence
from app.models.finding_status_change import FindingStatusChange
from app.models.project import Project
from app.models.scan_job import ScanJob
from app.models.user import User
from app.schemas.report import ReportRequest, ReportScopePreview
from app.services import scope_service
from app.services.exceptions import NotFoundError, ValidationFailed
from app.workers.redaction import redact_text

# Bounds measured on Day 25 (WeasyPrint 70, ~0.1 s per rendered page): 300
# short findings ~ 26 s / 264 pages; 150 maximal findings ~ 26 s / 289 pages.
# The text budget caps the worst case at roughly half a minute.
MAX_REPORT_FINDINGS = 300
MAX_REPORT_TEXT_CHARS = 800_000
MAX_COMMENTS_PER_FINDING = 20
MAX_HISTORY_PER_FINDING = 30
LIMITS = {"title": 300, "description": 8000, "remediation": 6000, "location": 500, "excerpt": 2000,
          "comment": 4000, "reason": 1000, "short": 200}

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFORMATIONAL]
SEVERITY_LABEL = {Severity.CRITICAL: "Critical", Severity.HIGH: "High", Severity.MEDIUM: "Medium",
                  Severity.LOW: "Low", Severity.INFORMATIONAL: "Informational"}
STATUS_ORDER = [FindingStatus.OPEN, FindingStatus.CONFIRMED, FindingStatus.IN_PROGRESS, FindingStatus.RESOLVED,
                FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED_RISK]
STATUS_LABEL = {FindingStatus.OPEN: "New", FindingStatus.CONFIRMED: "Confirmed", FindingStatus.IN_PROGRESS: "In progress",
                FindingStatus.RESOLVED: "Resolved", FindingStatus.FALSE_POSITIVE: "False positive",
                FindingStatus.ACCEPTED_RISK: "Accepted risk"}
SCANNER_LABEL = {"nmap-discovery": "Nmap", "zap-baseline": "OWASP ZAP (baseline)", "nuclei-api": "Nuclei",
                 "openapi-checks": "OpenAPI checks", "mobsf-static": "MobSF (static)"}
UNCLASSIFIED = "unclassified"

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


class ReportTooLarge(ValidationFailed):
    """More findings match than one report may hold."""


@dataclass(frozen=True)
class _Scope:
    project: Project
    client: Client
    assets: list[Asset]
    selected: list[Asset]


# --------------------------------------------------------------------------
# Sanitising helpers
# --------------------------------------------------------------------------
def clean(value: Any, limit: int) -> str | None:
    """Redact, strip control characters, bound. None stays None (unavailable);
    an empty string stays empty (supplied, but empty)."""
    if value is None:
        return None
    text = _CONTROL.sub("", str(value).replace("\r\n", "\n").replace("\r", "\n"))
    text = redact_text(text) or ""
    if len(text) > limit:
        text = text[: max(0, limit - 14)].rstrip() + " … [truncated]"
    return text


def severity_meta(value: Any) -> dict[str, str]:
    """Known severities map to themselves; anything else is reported as
    'Unclassified' rather than silently folded into another level."""
    try:
        sev = value if isinstance(value, Severity) else Severity(str(value))
    except ValueError:
        return {"key": UNCLASSIFIED, "label": "Unclassified"}
    return {"key": sev.value, "label": SEVERITY_LABEL[sev]}


def status_label(value: Any) -> str:
    try:
        return STATUS_LABEL[value if isinstance(value, FindingStatus) else FindingStatus(str(value))]
    except (ValueError, KeyError):
        return "Unknown status"


def _scanner(name: str) -> str:
    return SCANNER_LABEL.get(name, name)


def _iso(dt: datetime | None) -> str | None:
    return dt.astimezone(UTC).isoformat() if dt else None


# --------------------------------------------------------------------------
# Scope resolution and queries
# --------------------------------------------------------------------------
def _resolve_scope(db: Session, project_id: uuid.UUID, req: ReportRequest) -> _Scope:
    project = db.get(Project, project_id)
    if project is None:
        raise NotFoundError("Project not found")
    client = db.get(Client, project.client_id)
    if client is None:  # FK makes this impossible; refuse rather than guess
        raise NotFoundError("Project not found")
    assets = list(db.scalars(select(Asset).where(Asset.project_id == project.id).order_by(Asset.name, Asset.id)))
    if req.asset_ids is None:
        selected = assets
    else:
        by_id = {a.id: a for a in assets}
        unknown = [a for a in req.asset_ids if a not in by_id]
        if unknown:
            # Never says whether the id exists in another project.
            raise ValidationFailed(f"{len(unknown)} selected asset(s) do not belong to this project")
        selected = [by_id[a] for a in req.asset_ids]
    return _Scope(project=project, client=client, assets=assets, selected=selected)


def _window_bounds(req: ReportRequest) -> tuple[datetime | None, datetime | None]:
    start = datetime.combine(req.detected_from, time.min, tzinfo=UTC) if req.detected_from else None
    end = datetime.combine(req.detected_to, time.max, tzinfo=UTC) if req.detected_to else None
    return start, end


def _module_scanners(req: ReportRequest) -> list[str] | None:
    if not req.modules:
        return None
    from app.scanners.registry import registry
    return [c.scanner_id for m in req.modules for c in registry.list_capabilities(module=m)]


def _finding_filter(stmt, scope: _Scope, req: ReportRequest):
    start, end = _window_bounds(req)
    stmt = stmt.where(Finding.project_id == scope.project.id,
                      Finding.asset_id.in_([a.id for a in scope.selected]),
                      Finding.severity.in_(req.severities),
                      Finding.status.in_(req.statuses))
    scanners = _module_scanners(req)
    if scanners is not None:
        stmt = stmt.where(Finding.scanner.in_(scanners))
    if start is not None:
        stmt = stmt.where(Finding.last_seen_at >= start)
    if end is not None:
        stmt = stmt.where(Finding.first_seen_at <= end)
    return stmt


def _jobs(db: Session, scope: _Scope, req: ReportRequest) -> list[ScanJob]:
    start, end = _window_bounds(req)
    stmt = select(ScanJob).where(ScanJob.project_id == scope.project.id,
                                 ScanJob.asset_id.in_([a.id for a in scope.selected]))
    if req.modules:
        stmt = stmt.where(ScanJob.module.in_(req.modules))
    if start is not None:
        stmt = stmt.where(func.coalesce(ScanJob.finished_at, ScanJob.started_at, ScanJob.queued_at) >= start)
    if end is not None:
        stmt = stmt.where(func.coalesce(ScanJob.started_at, ScanJob.queued_at) <= end)
    return list(db.scalars(stmt))


def _authorized(db: Session, assets: list[Asset], now: datetime) -> dict[uuid.UUID, scope_service.Decision]:
    return {a.id: scope_service.evaluate_asset(db, a, now=now) for a in assets}


def _counts(db: Session, scope: _Scope, req: ReportRequest) -> tuple[int, Counter, Counter]:
    total = db.execute(_finding_filter(select(func.count()).select_from(Finding), scope, req)).scalar_one()
    by_sev: Counter = Counter()
    for value, n in db.execute(_finding_filter(select(Finding.severity, func.count()).group_by(Finding.severity), scope, req)):
        by_sev[value] += n
    by_status: Counter = Counter()
    for value, n in db.execute(_finding_filter(select(Finding.status, func.count()).group_by(Finding.status), scope, req)):
        by_status[value] += n
    return total, by_sev, by_status


def _coverage(db: Session, scope: _Scope, req: ReportRequest, now: datetime) -> dict[str, Any]:
    jobs = _jobs(db, scope, req)
    completed = [j for j in jobs if j.status is ScanStatus.COMPLETED]
    decisions = _authorized(db, scope.selected, now)
    starts = [j.started_at for j in completed if j.started_at]
    ends = [j.finished_at for j in completed if j.finished_at]
    return {
        "jobs": jobs, "completed": completed, "decisions": decisions,
        "assessed_ids": {j.asset_id for j in completed},
        "period_start": min(starts) if starts else None,
        "period_end": max(ends) if ends else None,
    }


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------
def preview(db: Session, project_id: uuid.UUID, req: ReportRequest, *, now: datetime | None = None) -> ReportScopePreview:
    now = now or datetime.now(UTC)
    scope = _resolve_scope(db, project_id, req)
    total, by_sev, by_status = _counts(db, scope, req)
    cov = _coverage(db, scope, req, now)
    return ReportScopePreview(
        project_id=scope.project.id, project_name=scope.project.name, client_name=scope.client.name,
        finding_count=total, max_findings=MAX_REPORT_FINDINGS, too_large=total > MAX_REPORT_FINDINGS,
        by_severity={s: by_sev.get(s, 0) for s in Severity}, by_status={s: by_status.get(s, 0) for s in FindingStatus},
        assets_in_project=len(scope.assets), assets_selected=len(scope.selected),
        assets_in_authorized_scope=sum(1 for d in cov["decisions"].values() if d.approved),
        assets_assessed=len(cov["assessed_ids"]), completed_scan_jobs=len(cov["completed"]),
        scan_period_start=cov["period_start"], scan_period_end=cov["period_end"],
    )


def build_context(db: Session, project_id: uuid.UUID, req: ReportRequest, *, generated_by: User,
                  now: datetime | None = None, report_id: str | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    scope = _resolve_scope(db, project_id, req)
    total, by_sev, by_status = _counts(db, scope, req)
    if total > MAX_REPORT_FINDINGS:
        raise ReportTooLarge(
            f"{total} findings match these options; a report holds at most {MAX_REPORT_FINDINGS}. "
            "Narrow the severities, statuses, assets or detection window.")
    cov = _coverage(db, scope, req, now)
    project, client = scope.project, scope.client
    asset_by_id = {a.id: a for a in scope.assets}

    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    findings = list(db.scalars(_finding_filter(select(Finding), scope, req)))
    findings.sort(key=lambda f: (rank.get(f.severity, 99), STATUS_ORDER.index(f.status) if f.status in STATUS_ORDER else 99,
                                 -(f.last_seen_at.timestamp()), f.title, str(f.id)))
    ids = [f.id for f in findings]

    latest_occ: dict[uuid.UUID, FindingOccurrence] = {}
    if req.include_evidence and ids:
        for occ in db.scalars(select(FindingOccurrence).where(FindingOccurrence.finding_id.in_(ids))
                              .order_by(FindingOccurrence.finding_id, FindingOccurrence.seen_at.desc(), FindingOccurrence.id)):
            latest_occ.setdefault(occ.finding_id, occ)

    comments: dict[uuid.UUID, list[dict]] = {}
    comment_totals: Counter = Counter()
    if req.include_comments and ids:
        rows = db.execute(select(FindingComment, User.full_name).outerjoin(User, User.id == FindingComment.author_id)
                          .where(FindingComment.finding_id.in_(ids))
                          .order_by(FindingComment.finding_id, FindingComment.created_at, FindingComment.id)).all()
        for c, name in rows:
            comment_totals[c.finding_id] += 1
            comments.setdefault(c.finding_id, []).append({
                "author": clean(name, LIMITS["short"]) if name else "Former user",
                "at": _iso(c.created_at), "body": clean(c.body, LIMITS["comment"])})
        for fid in comments:
            comments[fid] = comments[fid][-MAX_COMMENTS_PER_FINDING:]

    history: dict[uuid.UUID, list[dict]] = {}
    if req.include_status_history and ids:
        rows = db.execute(select(FindingStatusChange, User.full_name).outerjoin(User, User.id == FindingStatusChange.changed_by_id)
                          .where(FindingStatusChange.finding_id.in_(ids))
                          .order_by(FindingStatusChange.finding_id, FindingStatusChange.changed_at, FindingStatusChange.id)).all()
        for h, name in rows:
            history.setdefault(h.finding_id, []).append({
                "from": status_label(h.from_status) if h.from_status else None, "to": status_label(h.to_status),
                "by": clean(name, LIMITS["short"]) if name else ("System" if h.changed_by_id is None else "Former user"),
                "at": _iso(h.changed_at), "reason": clean(h.reason, LIMITS["reason"])})
        for fid in history:
            history[fid] = history[fid][-MAX_HISTORY_PER_FINDING:]

    items = []
    for n, f in enumerate(findings, start=1):
        asset = asset_by_id.get(f.asset_id)
        if asset is None or f.project_id != project.id:  # defence in depth: never another project's row
            raise ValidationFailed("report data failed an ownership check")
        occ = latest_occ.get(f.id)
        items.append({
            "ref": f"F-{n:03d}", "title": clean(f.title, LIMITS["title"]), "severity": severity_meta(f.severity),
            "status": status_label(f.status), "description": clean(f.description, LIMITS["description"]),
            "remediation": clean(f.remediation, LIMITS["remediation"]),
            "asset_name": clean(asset.name, LIMITS["short"]), "asset_target": clean(asset.target, LIMITS["location"]),
            "asset_type": asset.asset_type.value.replace("_", " "), "location": clean(f.location, LIMITS["location"]),
            "scanner": _scanner(f.scanner), "rule": clean(f.scanner_reference, LIMITS["short"]),
            "scanner_severity": clean(f.scanner_severity, 32), "confidence": f.confidence.value,
            "cwe": f.cwe_id, "cves": list(f.cve_ids or []),
            "cvss": (f"{f.cvss_score} (CVSS {f.cvss_version})" if f.cvss_version else str(f.cvss_score)) if f.cvss_score is not None else None,
            "first_seen": _iso(f.first_seen_at), "last_seen": _iso(f.last_seen_at),
            "occurrences": f.occurrence_count, "reopened": f.reopened_count,
            "status_changed_at": _iso(f.status_changed_at), "risk_accepted_until": _iso(f.risk_accepted_until),
            "evidence": None if not occ else {
                "excerpt": clean(occ.evidence_excerpt, LIMITS["excerpt"]), "sha256": occ.evidence_sha256,
                "seen_at": _iso(occ.seen_at), "job": str(occ.scan_job_id)[:8], "scanner_version": clean(occ.scanner_version, 50)},
            "comments": comments.get(f.id, []), "comment_total": comment_totals.get(f.id, 0),
            "history": history.get(f.id, []),
        })

    text_size = sum(
        len(i["title"] or "") + len(i["description"] or "") + len(i["remediation"] or "")
        + len((i["evidence"] or {}).get("excerpt") or "")
        + sum(len(c["body"] or "") for c in i["comments"]) + sum(len(h["reason"] or "") for h in i["history"])
        for i in items)
    if text_size > MAX_REPORT_TEXT_CHARS:
        raise ReportTooLarge(
            f"The selected findings contain about {text_size:,} characters of text; a report holds at most "
            f"{MAX_REPORT_TEXT_CHARS:,}. Exclude evidence or comments, or narrow the severities, statuses, assets or dates.")

    sev_rows = [{"key": s.value, "label": SEVERITY_LABEL[s], "count": by_sev.get(s, 0)} for s in SEVERITY_ORDER]
    unknown_sev = sum(n for s, n in by_sev.items() if s not in SEVERITY_LABEL)
    if unknown_sev:
        sev_rows.append({"key": UNCLASSIFIED, "label": "Unclassified", "count": unknown_sev})
    max_count = max([r["count"] for r in sev_rows] + [1])
    for r in sev_rows:
        r["pct"] = round(100 * r["count"] / max_count)

    remediation_groups = []
    for s in SEVERITY_ORDER:
        group = [i for i in items if i["severity"]["key"] == s.value]
        if group:
            remediation_groups.append({"label": SEVERITY_LABEL[s], "key": s.value, "items": group})

    decisions = cov["decisions"]
    asset_rows = []
    for a in scope.selected:
        d = decisions[a.id]
        asset_rows.append({
            "name": clean(a.name, LIMITS["short"]), "type": a.asset_type.value.replace("_", " "),
            "target": clean(a.target, LIMITS["location"]), "authorized": d.approved,
            "authorization_note": "Approved scope" if d.approved else d.reason.replace("_", " "),
            "authorization_ref": clean(d.authorization_reference, LIMITS["short"]),
            "assessed": a.id in cov["assessed_ids"],
            "findings": sum(1 for f in findings if f.asset_id == a.id)})

    auths = list(db.scalars(select(Authorization).where(Authorization.project_id == project.id)
                            .order_by(Authorization.valid_from.desc())))
    modules = sorted({j.module.value.replace("_", " ") for j in cov["completed"]})
    scanners = sorted({_scanner(j.scanner) for j in cov["completed"]})

    return {
        "report": {"id": report_id or new_report_id(now), "generated_at": _iso(now),
                   "generated_by": clean(generated_by.full_name, LIMITS["short"]),
                   "classification": req.classification},
        "client": {"name": clean(client.name, LIMITS["short"]), "industry": clean(client.industry, LIMITS["short"])},
        # Tenant branding (2026-11-23): the organisation that performed the assessment.
        "organization": {"name": clean(_org_name(db, project), LIMITS["short"])},
        "categories": [m.value for m in req.modules] if req.modules else [],
        "project": {"name": clean(project.name, LIMITS["short"]), "description": clean(project.description, LIMITS["description"]),
                    "status": project.status.value.replace("_", " "),
                    "start_date": project.start_date.isoformat() if project.start_date else None,
                    "end_date": project.end_date.isoformat() if project.end_date else None},
        "filters": {
            "severities": [SEVERITY_LABEL[s] for s in SEVERITY_ORDER if s in req.severities],
            "all_severities": set(req.severities) == set(Severity),
            "statuses": [STATUS_LABEL[s] for s in STATUS_ORDER if s in req.statuses],
            "all_statuses": set(req.statuses) == set(FindingStatus),
            "assets": "All project assets" if req.asset_ids is None else f"{len(scope.selected)} selected asset(s)",
            "detected_from": req.detected_from.isoformat() if req.detected_from else None,
            "detected_to": req.detected_to.isoformat() if req.detected_to else None,
            "include_evidence": req.include_evidence, "include_comments": req.include_comments,
            "include_status_history": req.include_status_history},
        "scope": {
            "assets": asset_rows, "assets_in_project": len(scope.assets), "assets_selected": len(scope.selected),
            "authorized_count": sum(1 for r in asset_rows if r["authorized"]),
            "assessed_count": sum(1 for r in asset_rows if r["assessed"]),
            "with_findings_count": sum(1 for r in asset_rows if r["findings"]),
            "authorizations": [{"reference": clean(x.reference, LIMITS["short"]), "party": clean(x.authorized_party, LIMITS["short"]),
                                "status": x.status.value, "valid_from": _iso(x.valid_from), "valid_until": _iso(x.valid_until)}
                               for x in auths],
            "modules": modules, "scanners": scanners,
            "completed_jobs": len(cov["completed"]), "other_jobs": len(cov["jobs"]) - len(cov["completed"]),
            "period_start": _iso(cov["period_start"]), "period_end": _iso(cov["period_end"])},
        "summary": {
            "total": total, "severity_rows": sev_rows,
            "status_rows": [{"label": STATUS_LABEL[s], "key": s.value, "count": by_status.get(s, 0)} for s in STATUS_ORDER],
            "active": sum(by_status.get(s, 0) for s in (FindingStatus.OPEN, FindingStatus.CONFIRMED, FindingStatus.IN_PROGRESS))},
        "findings": items,
        "remediation_groups": remediation_groups,
        "limits": {"comments": MAX_COMMENTS_PER_FINDING, "history": MAX_HISTORY_PER_FINDING},
    }


def _org_name(db: Session, project: Project) -> str:
    from app.models.organization import Organization
    org = db.get(Organization, project.organization_id)
    return org.name if org is not None else ""


def new_report_id(now: datetime) -> str:
    return f"VAPT-{now.astimezone(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}"


_SLUG = re.compile(r"[^A-Za-z0-9]+")


def safe_filename(client_name: str, project_name: str, generated: date) -> str:
    """ASCII-only, no path separators, bounded: safe in Content-Disposition."""
    def slug(text: str) -> str:
        return _SLUG.sub("-", text).strip("-")[:40].strip("-") or "unnamed"
    return f"VAPT360-Report-{slug(client_name)}-{slug(project_name)}-{generated:%Y%m%d}.pdf"
