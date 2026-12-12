"""AI assistant service layer (2026-12-11): builds the data sent to the model from what the caller may read.

Read-only by construction: this module issues SELECTs only. Access checks happen in the routes before any
function here runs; summaries are further restricted with `access_service.filter_projects`.
"""
from __future__ import annotations

import uuid
from collections import Counter
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.models.asset import Asset
from app.models.enums import FindingStatus, ScanStatus, Severity
from app.models.finding import Finding
from app.models.finding_occurrence import FindingOccurrence
from app.models.scan_job import ScanJob
from app.models.user import User
from app.modules.ai_assistant.prompts import clean, clean_list
from app.services import access_service

ACTIVE = (FindingStatus.OPEN.value, FindingStatus.CONFIRMED.value, FindingStatus.IN_PROGRESS.value)
SEVERITY_ORDER = {s.value: i for i, s in enumerate(
    (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFORMATIONAL))}
SUMMARY_FINDINGS = 60       # findings listed individually in the technical summary
EXECUTIVE_FINDINGS = 15     # critical/high findings named in the executive summary
NOT_AVAILABLE = "not available"


def _v(value: Any) -> Any:
    """Enum or plain value; None stays None (rendered by the prompt rules as unknown)."""
    return getattr(value, "value", value)


def finding_context(db: Session, finding: Finding) -> dict[str, Any]:
    latest = db.scalars(select(FindingOccurrence).where(FindingOccurrence.finding_id == finding.id)
                        .order_by(FindingOccurrence.seen_at.desc()).limit(1)).first()
    asset = finding.asset if finding.asset is not None else None
    return {
        "finding": {
            "title": clean(finding.title, 500),
            "severity": _v(finding.severity),
            "severity_source": finding.severity_source,
            "scanner_reported_severity": clean(finding.scanner_severity, 50),
            "confidence": _v(finding.confidence),
            "status": _v(finding.status),
            "scanner": clean(finding.scanner, 100),
            "scanner_rule": clean(finding.scanner_reference, 200),
            "location": clean(finding.location, 500),
            "cwe_id": clean(finding.cwe_id, 30),
            "cve_ids": clean_list(finding.cve_ids or [], 20, 30),
            "cvss_score": str(finding.cvss_score) if finding.cvss_score is not None else None,
            "cvss_version": finding.cvss_version,
            "cvss_vector": clean(finding.cvss_vector, 200),
            "description": clean(finding.description, 4000),
            "scanner_remediation_text": clean(finding.remediation, 4000),
            "references": clean_list(finding.references or [], 10, 300),
            "latest_evidence_excerpt": clean(latest.evidence_excerpt, 2000) if latest else None,
            "first_detected": finding.first_seen_at.isoformat() if finding.first_seen_at else None,
            "last_detected": finding.last_seen_at.isoformat() if finding.last_seen_at else None,
            "detection_count": finding.occurrence_count,
            "times_reopened": finding.reopened_count,
            "asset_type": _v(asset.asset_type) if asset is not None else None,
            "asset_criticality": asset.criticality if asset is not None else None,
            "asset_exposure": asset.exposure if asset is not None else None,
        },
        "notes": "Fields with null values are not recorded on the platform (unknown, not zero). Exploit "
                 "availability, EPSS and CISA KEV data are not included and must not be assumed.",
    }


def _scoped(stmt, column, db: Session, user: User, project_id: uuid.UUID | None):
    if project_id is not None:
        return stmt.where(column == project_id)
    return access_service.filter_projects(stmt, column, db, user)


def _counts(db: Session, user: User, project_id: uuid.UUID | None) -> dict[str, Any]:
    sub = _scoped(select(Finding.status, Finding.severity, Finding.scanner, Finding.asset_id),
                  Finding.project_id, db, user, project_id).subquery()
    by_status = Counter({_v(k): n for k, n in db.execute(select(sub.c.status, func.count()).group_by(sub.c.status))})
    active_by_severity = Counter({_v(k): n for k, n in db.execute(
        select(sub.c.severity, func.count()).where(sub.c.status.in_(ACTIVE)).group_by(sub.c.severity))})
    scanners = {k: n for k, n in db.execute(
        select(sub.c.scanner, func.count()).group_by(sub.c.scanner).order_by(func.count().desc()).limit(20))}
    assets = db.execute(select(func.count(func.distinct(sub.c.asset_id)))).scalar_one()
    return {
        "findings_total": sum(by_status.values()),
        "findings_by_status": {s.value: by_status.get(s.value, 0) for s in FindingStatus},
        "active_findings_by_severity": {s.value: active_by_severity.get(s.value, 0) for s in Severity},
        "active_findings_total": sum(active_by_severity.values()),
        "findings_by_scanner": scanners,
        "assets_with_findings": assets,
    }


def _scan_activity(db: Session, user: User, project_id: uuid.UUID | None) -> dict[str, Any]:
    stmt = _scoped(select(ScanJob.status, func.count(), func.max(ScanJob.finished_at)).group_by(ScanJob.status),
                   ScanJob.project_id, db, user, project_id)
    by_status: dict[str, int] = {}
    last_finished = None
    for status_, count, finished in db.execute(stmt):
        by_status[_v(status_)] = count
        if _v(status_) == ScanStatus.COMPLETED.value and finished is not None:
            last_finished = finished
    return {
        "scan_jobs_by_status": by_status,
        "last_completed_scan": last_finished.isoformat() if last_finished else None,
    }


def _active_findings(db: Session, user: User, project_id: uuid.UUID | None, limit: int,
                     severities: tuple[str, ...] | None = None) -> list[Finding]:
    from sqlalchemy import case
    order = case(SEVERITY_ORDER, value=Finding.severity, else_=9)
    stmt = _scoped(select(Finding).options(joinedload(Finding.asset)).where(Finding.status.in_(ACTIVE)),
                   Finding.project_id, db, user, project_id)
    if severities:
        stmt = stmt.where(Finding.severity.in_(severities))
    return list(db.scalars(stmt.order_by(order, Finding.last_seen_at.desc()).limit(limit)).unique())


RECURRING_ISSUES = 10       # repeated (title, CWE) groups sent to the summaries
TOP_ASSETS = 10             # most affected assets sent to the summaries


def _recurring_issues(db: Session, user: User, project_id: uuid.UUID | None) -> list[dict[str, Any]]:
    """Active issues recorded more than once (same title and CWE), most frequent first. SQL aggregate only."""
    n = func.count().label("n")
    stmt = _scoped(select(Finding.title, Finding.cwe_id, n, func.count(func.distinct(Finding.asset_id)))
                   .where(Finding.status.in_(ACTIVE)).group_by(Finding.title, Finding.cwe_id)
                   .having(func.count() > 1), Finding.project_id, db, user, project_id)
    rows = db.execute(stmt.order_by(n.desc(), Finding.title).limit(RECURRING_ISSUES)).all()
    return [{"title": clean(t, 300), "cwe_id": clean(c, 30), "active_findings": k, "assets_affected": a}
            for t, c, k, a in rows]


def _most_affected_assets(db: Session, user: User, project_id: uuid.UUID | None, *,
                          named: bool = True) -> list[dict[str, Any]]:
    """Assets with the most severe active findings. Sends the asset's label, never its target (host/IP/URL).
    named=False (executive summary) drops the label too: labels are often host names, and executive data carries
    no locations."""
    crit = func.count().filter(Finding.severity == Severity.CRITICAL.value).label("crit")
    high = func.count().filter(Finding.severity == Severity.HIGH.value).label("high")
    total = func.count().label("total")
    stmt = _scoped(select(Asset.name, Asset.asset_type, Asset.criticality, Asset.exposure, crit, high, total)
                   .join(Asset, Finding.asset_id == Asset.id).where(Finding.status.in_(ACTIVE))
                   .group_by(Asset.id, Asset.name, Asset.asset_type, Asset.criticality, Asset.exposure),
                   Finding.project_id, db, user, project_id)
    rows = db.execute(stmt.order_by(crit.desc(), high.desc(), total.desc(), Asset.name).limit(TOP_ASSETS)).all()
    out = [{"asset": clean(name, 200), "asset_type": _v(kind), "criticality": criticality, "exposure": exposure,
            "active_critical": c, "active_high": h, "active_total": t}
           for name, kind, criticality, exposure, c, h, t in rows]
    if not named:
        for rank, item in enumerate(out, 1):
            item["asset"] = f"asset {rank} (name withheld)"
    return out


def _brief(f: Finding, *, technical: bool) -> dict[str, Any]:
    item: dict[str, Any] = {
        "title": clean(f.title, 300),
        "severity": _v(f.severity),
        "status": _v(f.status),
        "cwe_id": clean(f.cwe_id, 30),
        "cve_ids": clean_list(f.cve_ids or [], 5, 30),
        "asset_type": _v(f.asset.asset_type) if f.asset is not None else None,
    }
    if technical:
        item.update({"scanner": clean(f.scanner, 100), "location": clean(f.location, 300),
                     "detection_count": f.occurrence_count})
    return item


def summary_context(db: Session, user: User, project_id: uuid.UUID | None) -> tuple[dict[str, Any], int, int]:
    counts = _counts(db, user, project_id)
    listed = _active_findings(db, user, project_id, SUMMARY_FINDINGS)
    data = {
        "scope": "one project" if project_id else "all projects visible to the requesting user",
        "counts": counts,
        "recurring_issues": _recurring_issues(db, user, project_id),
        "most_affected_assets": _most_affected_assets(db, user, project_id),
        "active_findings_listed": [_brief(f, technical=True) for f in listed],
        "listing_note": f"{len(listed)} of {counts['active_findings_total']} active findings are listed "
                        "(most severe first). Resolved, false-positive and risk-accepted findings are counted "
                        "but not listed.",
    }
    return data, counts["findings_total"], len(listed)


def executive_context(db: Session, user: User, project_id: uuid.UUID | None) -> tuple[dict[str, Any], int, int]:
    counts = _counts(db, user, project_id)
    activity = _scan_activity(db, user, project_id)
    top = _active_findings(db, user, project_id, EXECUTIVE_FINDINGS,
                           (Severity.CRITICAL.value, Severity.HIGH.value))
    data = {
        "scope": "one project" if project_id else "all projects visible to the requesting user",
        "counts": counts,
        "assessment_activity": activity,
        "most_severe_active_findings": [_brief(f, technical=False) for f in top],
        "most_affected_assets": _most_affected_assets(db, user, project_id, named=False),
        "not_included": "Measured business impact, asset ownership, compliance status, exploit intelligence (EPSS, "
                        "CISA KEV) and trends are not included; do not assume them. Asset criticality and exposure "
                        "are the values recorded by analysts (null = not recorded).",
    }
    return data, counts["findings_total"], len(top)


ATTACK_PATH_FINDINGS = 40   # active findings listed for the attack-path analysis


def _vector_part(vector: str | None, *names: str) -> str | None:
    """One metric of a CVSS vector (v2, v3 or v4 names), or None when it is not recorded."""
    if not vector:
        return None
    parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    for name in names:
        if name in parts:
            return parts[name][:10]
    return None


def attack_path_context(db: Session, user: User, project_id: uuid.UUID | None) -> tuple[dict[str, Any], int, int]:
    """Active findings with the fields an attack path rests on: status (confirmed or not), attack vector, required
    privileges, impact, and the asset's label, exposure and criticality. Asset targets are not sent."""
    counts = _counts(db, user, project_id)
    listed = _active_findings(db, user, project_id, ATTACK_PATH_FINDINGS)
    items = []
    for f in listed:
        item = _brief(f, technical=True)
        vector = f.cvss_vector
        item.update({
            "asset": clean(f.asset.name, 200) if f.asset is not None else None,
            "asset_exposure": f.asset.exposure if f.asset is not None else None,
            "asset_criticality": f.asset.criticality if f.asset is not None else None,
            "cvss_vector": clean(vector, 200),
            "attack_vector": _vector_part(vector, "AV"),
            "privileges_required": _vector_part(vector, "PR", "Au"),
            "user_interaction": _vector_part(vector, "UI"),
            "impact_confidentiality": _vector_part(vector, "C", "VC"),
            "impact_integrity": _vector_part(vector, "I", "VI"),
            "impact_availability": _vector_part(vector, "A", "VA"),
        })
        items.append(item)
    data = {
        "scope": "one project" if project_id else "all projects visible to the requesting user",
        "counts": counts,
        "active_findings_listed": items,
        "listing_note": f"{len(listed)} of {counts['active_findings_total']} active findings are listed (most severe "
                        "first). status 'confirmed' means an analyst confirmed the finding; 'open' and 'in_progress' "
                        "are scanner detections that are not confirmed.",
        "not_included": "The platform records no relationship between findings and no network reachability between "
                        "assets. Exploit availability, EPSS and CISA KEV data are not included. CVSS metric values are "
                        "the single-letter codes of the recorded vector; null means not recorded.",
    }
    return data, counts["findings_total"], len(listed)


def nothing_recorded_text(feature: str, scans: dict[str, Any] | None = None) -> str:
    base = ("No findings are recorded for this scope, so there is nothing for the AI assistant to summarise. "
            "This is not evidence that the systems are secure: it only means no assessment in this scope has "
            "reported an issue.")
    if feature == "executive_summary" and scans is not None:
        completed = scans.get("scan_jobs_by_status", {}).get(ScanStatus.COMPLETED.value, 0)
        last = scans.get("last_completed_scan") or NOT_AVAILABLE
        base += f" Completed assessments in this scope: {completed}; last completed: {last}."
    return base
