"""Scan history, safe reruns and assessment comparison (Day 26).

History
    Project-scoped search over `scan_jobs` with filters and a total, plus
    enrichment that only reports what is recorded: findings per job are the
    job's `finding_occurrences` (completed jobs only; None otherwise), the
    requester's name, the profile name.

Rerun
    A rerun is a NEW job created through `scan_job_service.create_scan_job`,
    so the current authorization, current scope approval, profile state and
    asset/profile compatibility are evaluated now, exactly as for any new job;
    nothing is copied from the old job's authorization. The original job and
    its audit trail are never modified. Before that, the rerun refuses to run
    anything that would not be the same assessment:
      * the original job must be finished (completed, failed, cancelled);
      * its asset and profile must still exist; the profile must still use the
        same adapter and module, and the adapter must be implemented;
      * the original effective configuration must re-validate unchanged;
      * the asset target must equal the target recorded in the original job's
        approval snapshot and in the current approval snapshot;
      * openapi-checks: the asset's current specification must be the exact
        document (SHA-256) the original job analysed.

Comparison
    Read-only, computed from `finding_occurrences` (identity = the finding
    row, i.e. asset + normalised fingerprint). Two completed jobs of the same
    project, asset, module and scanner only. "No longer observed" is never
    "resolved": nothing about a finding's status is changed or recorded.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.enums import FindingStatus, ScanModule, ScanStatus, Severity
from app.models.finding import Finding
from app.models.finding_occurrence import FindingOccurrence
from app.models.finding_status_change import FindingStatusChange
from app.models.scan_job import ScanJob
from app.models.scan_profile import ScanProfile
from app.models.scope import ScopeApproval
from app.models.user import User
from app.scanners.registry import registry
from app.schemas.scan_job import ScanJobCreate
from app.services import audit_service, scan_job_service, scan_profile_service, scope_service
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed
from app.services.project_service import get_project
from app.workers.redaction import redact_text

RERUNNABLE = frozenset({ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED})
SEVERITY_RANK = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFORMATIONAL: 0}
CATEGORIES = ("new", "reopened", "persisting", "severity_increased", "severity_decreased", "unchanged", "no_longer_observed")
CLOSED = frozenset({FindingStatus.RESOLVED, FindingStatus.ACCEPTED_RISK, FindingStatus.FALSE_POSITIVE})


class ComparisonNotPossible(ConflictError):
    """The two jobs cannot be compared meaningfully."""


def _short(value: uuid.UUID) -> str:
    return str(value)[:8]


def _clean(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    return (redact_text(value) or "")[:limit]


# --------------------------------------------------------------------------
# History
# --------------------------------------------------------------------------
@dataclass
class HistoryFilters:
    statuses: list[ScanStatus] = field(default_factory=list)
    asset_id: uuid.UUID | None = None
    module: ScanModule | None = None
    scanner: str | None = None
    requested_by_id: uuid.UUID | None = None
    queued_from: date | None = None
    queued_to: date | None = None
    order: str = "desc"


def _queued_expr():
    return func.coalesce(ScanJob.queued_at, ScanJob.created_at)


def _apply(stmt: Select, project_id: uuid.UUID, f: HistoryFilters) -> Select:
    stmt = stmt.where(ScanJob.project_id == project_id)
    if f.statuses:
        stmt = stmt.where(ScanJob.status.in_(f.statuses))
    if f.asset_id is not None:
        stmt = stmt.where(ScanJob.asset_id == f.asset_id)
    if f.module is not None:
        stmt = stmt.where(ScanJob.module == f.module)
    if f.scanner:
        stmt = stmt.where(ScanJob.scanner == f.scanner)
    if f.requested_by_id is not None:
        stmt = stmt.where(ScanJob.requested_by_id == f.requested_by_id)
    if f.queued_from is not None:
        stmt = stmt.where(_queued_expr() >= datetime.combine(f.queued_from, time.min, tzinfo=UTC))
    if f.queued_to is not None:
        stmt = stmt.where(_queued_expr() <= datetime.combine(f.queued_to, time.max, tzinfo=UTC))
    return stmt


def search_jobs(db: Session, project_id: uuid.UUID, f: HistoryFilters, *, limit: int, offset: int) -> tuple[list[ScanJob], int]:
    get_project(db, project_id)  # 404 for an unknown project
    if f.queued_from and f.queued_to and f.queued_from > f.queued_to:
        raise ValidationFailed("queued_from must be on or before queued_to")
    total = db.execute(_apply(select(func.count()).select_from(ScanJob), project_id, f)).scalar_one()
    q = _queued_expr()
    order = (q.asc(), ScanJob.id.asc()) if f.order == "asc" else (q.desc(), ScanJob.id.desc())
    rows = list(db.scalars(_apply(select(ScanJob), project_id, f).order_by(*order).limit(limit).offset(offset)))
    return rows, total


def enrich(db: Session, jobs: list[ScanJob]) -> dict[uuid.UUID, dict[str, Any]]:
    """Facts recorded elsewhere: occurrence counts (completed jobs only),
    requester name, profile key/name. Nothing is estimated."""
    if not jobs:
        return {}
    ids = [j.id for j in jobs]
    counts = dict(db.execute(select(FindingOccurrence.scan_job_id, func.count())
                             .where(FindingOccurrence.scan_job_id.in_(ids)).group_by(FindingOccurrence.scan_job_id)).all())
    users = {u_id: name for u_id, name in db.execute(
        select(User.id, User.full_name).where(User.id.in_({j.requested_by_id for j in jobs if j.requested_by_id})))}
    profiles = {p_id: (key, name) for p_id, key, name in db.execute(
        select(ScanProfile.id, ScanProfile.key, ScanProfile.name).where(ScanProfile.id.in_({j.profile_id for j in jobs if j.profile_id})))}
    out = {}
    for j in jobs:
        key, name = profiles.get(j.profile_id, (None, None))
        out[j.id] = {
            "finding_count": counts.get(j.id, 0) if j.status is ScanStatus.COMPLETED else None,
            "requested_by_name": users.get(j.requested_by_id),
            "profile_key": key, "profile_name": name,
            "error_message": _clean(j.error_message, 500),
        }
    return out


def execution_metadata(db: Session, job_id: uuid.UUID) -> dict[str, Any]:
    """The worker's `execution.completed` audit metadata (scanner version,
    adapter facts such as the analysed specification's hash), or {}."""
    event = db.scalar(select(AuditEvent).where(AuditEvent.scan_job_id == job_id, AuditEvent.event_type == "execution.completed")
                      .order_by(AuditEvent.occurred_at.desc()).limit(1))
    return dict(event.metadata_ or {}) if event is not None else {}


# --------------------------------------------------------------------------
# Rerun
# --------------------------------------------------------------------------
def _snapshot_target(db: Session, approval_id: uuid.UUID | None, asset_id: uuid.UUID) -> str | None:
    if approval_id is None:
        return None
    approval = db.get(ScopeApproval, approval_id)
    if approval is None:
        return None
    for entry in approval.entries_snapshot or []:
        if entry.get("asset_id") == str(asset_id):
            return entry.get("target")
    return None


def rerun_scan_job(db: Session, job_id: uuid.UUID, actor: User) -> ScanJob:
    original = db.get(ScanJob, job_id)
    if original is None:
        raise NotFoundError("Scan job not found")
    if original.status not in RERUNNABLE:
        raise ConflictError(f"Only finished jobs (completed, failed or cancelled) can be rerun; this job is {original.status.value}")
    asset = db.get(Asset, original.asset_id)
    if asset is None or asset.project_id != original.project_id:
        raise ConflictError("The original job's asset no longer exists; nothing can be rerun")
    if original.profile_id is None or (profile := db.get(ScanProfile, original.profile_id)) is None:
        raise ConflictError("The original job's scan profile no longer exists; queue a new job with a current profile")
    if profile.scanner_adapter != original.scanner or profile.module is not original.module:
        raise ConflictError(f"The scan profile now uses '{profile.scanner_adapter}' instead of '{original.scanner}'; "
                            "a rerun would not be the same assessment. Queue a new job instead")
    if not registry.is_registered(original.scanner) or not registry.is_implemented(original.scanner):
        raise ConflictError(f"Scanner '{original.scanner}' is not available for execution; reruns are refused")

    # Same configuration, re-validated against today's adapter schema.
    config = scan_profile_service.effective_config(profile, dict(original.config))  # ValidationFailed -> 422
    if config != original.config:
        changed = sorted(k for k in set(config) | set(original.config) if config.get(k) != original.config.get(k))
        raise ConflictError("The profile configuration changed since the original job (" + ", ".join(changed[:10]) +
                            "); a rerun would not be the same assessment. Queue a new job instead")

    # Same target as the original job, and as the scope approved today.
    original_target = _snapshot_target(db, original.scope_approval_id, asset.id)
    if original_target is not None and original_target != asset.target:
        raise ConflictError("The asset's target changed since the original job; a rerun would assess a different "
                            "target. Queue a new job after reviewing the scope")
    decision = scope_service.evaluate_asset(db, asset, module=profile.module)  # read-only
    if decision.approved:
        approved_target = _snapshot_target(db, decision.approval_id, asset.id)
        if approved_target is not None and approved_target != asset.target:
            raise ConflictError("The asset's target differs from the target in the current scope approval; "
                                "re-approve the scope before running any scan")

    # Exact assessment input for document-based checks.
    if original.scanner == "openapi-checks":
        from app.services.openapi_service import current_specification
        recorded = execution_metadata(db, original.id)
        sha, version = recorded.get("specification_sha256"), recorded.get("specification_version")
        current = current_specification(db, asset.id)
        if not sha:
            raise ConflictError("The original job did not record which API specification it analysed (it did not "
                                "complete); queue a new job to check the current specification")
        if current is None or current.content_sha256 != sha:
            now = f"v{current.version}" if current is not None else "none"
            raise ConflictError(f"The API specification changed since the original job (v{version} -> {now}); a rerun "
                                "would analyse a different document. Queue a new job to check the current specification")

    # Everything else - authorization, approval, profile enabled, asset type,
    # queueing - is decided now by the normal creation path.
    new_job = scan_job_service.create_scan_job(
        db, original.project_id, ScanJobCreate(asset_id=asset.id, profile_id=profile.id, config_overrides=dict(original.config),
                                               artifact_id=original.artifact_id), actor)
    audit_service.record(
        db, "scan_job.rerun", outcome="success", detail=f"rerun of job {_short(original.id)} queued as {_short(new_job.id)}",
        actor=actor, project_id=new_job.project_id, scan_job_id=new_job.id, asset_id=new_job.asset_id,
        metadata={"original_job_id": str(original.id), "original_status": original.status.value,
                  "new_job_id": str(new_job.id), "authorization_id": str(new_job.authorization_id),
                  "scope_approval_id": str(new_job.scope_approval_id)},
    )
    db.commit()
    return new_job


# --------------------------------------------------------------------------
# Comparison
# --------------------------------------------------------------------------
def _job_in_project(db: Session, project_id: uuid.UUID, job_id: uuid.UUID) -> ScanJob:
    job = db.get(ScanJob, job_id)
    if job is None or job.project_id != project_id:
        raise NotFoundError("Scan job not found")  # same answer for "elsewhere" and "nowhere"
    return job


def _job_summary(db: Session, job: ScanJob, meta: dict[str, Any], profile_names: dict) -> dict[str, Any]:
    count = db.execute(select(func.count()).select_from(FindingOccurrence).where(FindingOccurrence.scan_job_id == job.id)).scalar_one()
    return {"id": job.id, "status": job.status, "scanner": job.scanner, "module": job.module, "profile_id": job.profile_id,
            "profile_name": profile_names.get(job.profile_id), "queued_at": job.queued_at, "started_at": job.started_at,
            "finished_at": job.finished_at, "finding_count": count,
            "scanner_version": _clean(str(meta["scanner_version"]), 50) if meta.get("scanner_version") else None}


def compare_jobs(db: Session, project_id: uuid.UUID, job_id: uuid.UUID, baseline_job_id: uuid.UUID, *,
                 category: str | None, limit: int, offset: int) -> dict[str, Any]:
    get_project(db, project_id)
    # Resolve both jobs inside the project FIRST, so anything outside it is a
    # uniform 404 before any other validation can answer (Day 28).
    target = _job_in_project(db, project_id, job_id)
    baseline = _job_in_project(db, project_id, baseline_job_id)
    if job_id == baseline_job_id:
        raise ValidationFailed("Choose two different scan jobs to compare")

    reasons = []
    for label, job in (("compared job", target), ("baseline job", baseline)):
        if job.status is not ScanStatus.COMPLETED:
            reasons.append(f"the {label} {_short(job.id)} is {job.status.value}; only completed jobs have a full result")
    if target.asset_id != baseline.asset_id:
        reasons.append("the jobs assessed different assets")
    if target.module is not baseline.module:
        reasons.append(f"different assessment modules ({baseline.module.value} vs {target.module.value})")
    if target.scanner != baseline.scanner:
        reasons.append(f"different scanners ({baseline.scanner} vs {target.scanner})")
    if reasons:
        raise ComparisonNotPossible("These scans cannot be compared: " + "; ".join(reasons))
    if not (baseline.finished_at and target.finished_at and baseline.finished_at < target.finished_at):
        raise ValidationFailed("The baseline must be the earlier scan: it has to finish before the compared job")

    meta_b, meta_t = execution_metadata(db, baseline.id), execution_metadata(db, target.id)
    warnings = []
    if baseline.profile_id != target.profile_id:
        warnings.append("The scans used different scan profiles; differences may come from configuration, not from the target.")
    elif baseline.config != target.config:
        changed = sorted(k for k in set(baseline.config) | set(target.config) if baseline.config.get(k) != target.config.get(k))
        warnings.append("The scan configuration differed (" + ", ".join(changed[:10]) + ").")
    if meta_b.get("scanner_version") and meta_t.get("scanner_version") and meta_b["scanner_version"] != meta_t["scanner_version"]:
        warnings.append("The scanner version changed between the scans; rule changes can add or remove findings.")
    if meta_b.get("specification_sha256") != meta_t.get("specification_sha256") and target.scanner == "openapi-checks":
        warnings.append("The scans analysed different versions of the API specification.")

    occ_b = {o.finding_id: o for o in db.scalars(select(FindingOccurrence).where(FindingOccurrence.scan_job_id == baseline.id))}
    occ_t = {o.finding_id: o for o in db.scalars(select(FindingOccurrence).where(FindingOccurrence.scan_job_id == target.id))}
    ids = set(occ_b) | set(occ_t)
    findings = {f.id: f for f in db.scalars(select(Finding).where(Finding.id.in_(ids)))} if ids else {}
    for f in findings.values():  # defence in depth: the rows must be this project's and this asset's
        if f.project_id != project_id or f.asset_id != target.asset_id:
            raise ConflictError("comparison data failed an ownership check")
    if len({f.fingerprint_version for f in findings.values()}) > 1:
        warnings.append("Findings use different fingerprint versions; a changed fingerprint shows as one new and one "
                        "no-longer-observed finding.")

    # System reopenings recorded between the two scans (ingestion of `target`).
    reopened_ids = set(db.scalars(select(FindingStatusChange.finding_id).where(
        FindingStatusChange.finding_id.in_(ids), FindingStatusChange.to_status == FindingStatus.OPEN,
        FindingStatusChange.from_status.in_(CLOSED), FindingStatusChange.changed_by_id.is_(None),
        FindingStatusChange.changed_at > baseline.finished_at, FindingStatusChange.changed_at <= target.finished_at))) if ids else set()

    items = []
    for fid in ids:
        f = findings.get(fid)
        if f is None:
            continue
        b, t = occ_b.get(fid), occ_t.get(fid)
        if t is not None and fid in reopened_ids:
            cat = "reopened"
        elif t is not None and b is None:
            cat = "new"
        elif t is None:
            cat = "no_longer_observed"
        else:
            delta = SEVERITY_RANK[t.severity] - SEVERITY_RANK[b.severity]
            cat = "severity_increased" if delta > 0 else "severity_decreased" if delta < 0 else "unchanged"
        items.append({
            "finding_id": f.id, "category": cat, "title": _clean(f.title, 300), "location": _clean(f.location, 500),
            "rule": _clean(f.scanner_reference, 255), "fingerprint": f.fingerprint,
            "baseline_severity": b.severity if b else None, "target_severity": t.severity if t else None,
            "current_status": f.status, "current_severity": f.severity,
            "first_seen_at": f.first_seen_at, "last_seen_at": f.last_seen_at,
            # Seen by some scan before the baseline finished, i.e. not new to the asset.
            "previously_seen": cat == "new" and f.first_seen_at < baseline.finished_at,
            # Only an analyst's own verdict counts as verified; absence never does.
            "analyst_verdict": f.status.value if cat == "no_longer_observed" and f.status in CLOSED and f.status_changed_by_id else None,
        })

    counts = {c: 0 for c in CATEGORIES}
    for i in items:
        counts[i["category"]] += 1
    counts["persisting"] = counts["severity_increased"] + counts["severity_decreased"] + counts["unchanged"]

    order = {c: n for n, c in enumerate(("new", "reopened", "severity_increased", "severity_decreased", "no_longer_observed", "unchanged"))}
    items.sort(key=lambda i: (order[i["category"]], -SEVERITY_RANK[i["target_severity"] or i["baseline_severity"]], i["title"] or "", str(i["finding_id"])))
    if category == "persisting":
        selected = [i for i in items if i["category"] in ("severity_increased", "severity_decreased", "unchanged")]
    elif category:
        selected = [i for i in items if i["category"] == category]
    else:
        selected = items

    profile_names = {p_id: name for p_id, name in db.execute(
        select(ScanProfile.id, ScanProfile.name).where(ScanProfile.id.in_({baseline.profile_id, target.profile_id} - {None})))}
    asset = db.get(Asset, target.asset_id)
    return {
        "project_id": project_id, "asset_id": target.asset_id, "asset_name": asset.name if asset else None,
        "asset_target": asset.target if asset else None,
        "target_job": _job_summary(db, target, meta_t, profile_names),
        "baseline_job": _job_summary(db, baseline, meta_b, profile_names),
        "counts": counts, "warnings": warnings, "category": category,
        "items": selected[offset: offset + limit], "total": len(selected), "limit": limit, "offset": offset,
    }
