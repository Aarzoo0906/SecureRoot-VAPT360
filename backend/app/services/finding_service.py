"""Finding ingestion: AdapterResult -> findings, occurrences, history.

Called by the worker once, after the lease has been re-confirmed and before
the job is marked completed, inside the job's transaction. The caller
commits; on any exception the caller rolls back, so a job is never completed
with half its findings stored.

Identity and safety are decided here, not by adapters:

* fingerprint and correlation key come from `app.scanners.identity.identify`
  with the asset's real type and target from the database row;
* the canonical row is `(asset_id, fingerprint)`, written with
  `INSERT ... ON CONFLICT DO UPDATE`, so two workers finishing at once cannot
  create two rows;
* one occurrence per finding per scan job, enforced by the unique key and
  `ON CONFLICT DO NOTHING`: ingesting the same job twice changes nothing;
* evidence is re-redacted, bounded and hashed as stored; raw request and
  response material never had a column to land in;
* synthetic results store nothing.
"""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import func, literal_column, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.enums import FindingStatus
from app.models.finding import Finding
from app.models.finding_occurrence import FindingOccurrence
from app.models.finding_status_change import FindingStatusChange
from app.models.scan_job import ScanJob
from app.scanners.identity import identify, safe_location
from app.scanners.schemas import AdapterResult, ExecutionStatus, NormalizedFinding
from app.services import finding_lifecycle
from app.services.exceptions import ValidationFailed
from app.workers.redaction import is_secret_key, redact_text

MAX_FINDINGS_PER_JOB = 500
MAX_EXCERPT = 2000
MAX_REFERENCES = 10
MAX_CVES = 10
MAX_METADATA_KEYS = 20
MAX_METADATA_VALUE = 200


@dataclass
class IngestStats:
    """Counts the worker records in the `findings.ingested` audit event.
    Numbers only: never titles, locations or evidence."""

    scanner: str = ""
    findings_reported: int = 0
    created_count: int = 0          # new canonical findings
    updated_count: int = 0          # existing findings seen again (new occurrence)
    occurrence_count: int = 0       # occurrence rows written
    duplicate_count: int = 0        # this job had already been ingested for the finding
    reopened_count: int = 0         # resolved findings reported again
    skipped_count: int = 0          # synthetic / over cap
    failed_count: int = 0           # finding rejected (wrong asset, invalid)
    skipped_reasons: dict[str, int] = field(default_factory=dict)

    def skip(self, reason: str, *, failed: bool = False) -> None:
        if failed:
            self.failed_count += 1
        else:
            self.skipped_count += 1
        self.skipped_reasons[reason] = self.skipped_reasons.get(reason, 0) + 1

    def as_metadata(self) -> dict[str, Any]:
        data = asdict(self)
        reasons = data.pop("skipped_reasons")
        for reason, count in sorted(reasons.items())[:5]:
            data[f"skipped_{reason}"] = count
        return data


# --------------------------------------------------------------------------
# Evidence safety (the only path to the evidence columns)
# --------------------------------------------------------------------------
def safe_evidence_excerpt(finding: NormalizedFinding) -> tuple[str | None, str | None]:
    """Redacted, bounded excerpt and the SHA-256 of exactly what is stored.

    Only `excerpt` evidence is used. Pointers to requests, responses, files or
    raw output are references into storage the platform does not have; their
    content is never read here. Each part is redacted on its own and the
    joined text once more, so a secret split across parts cannot survive."""
    parts: list[str] = []
    for item in finding.evidence:
        if item.kind != "excerpt" or not item.excerpt:
            continue
        cleaned = redact_text(" ".join(item.excerpt.split()))
        if cleaned:
            parts.append(cleaned)
    if not parts:
        return None, None
    excerpt = (redact_text(" | ".join(parts)) or "")[:MAX_EXCERPT].strip()
    if not excerpt:
        return None, None
    return excerpt, hashlib.sha256(excerpt.encode("utf-8")).hexdigest()


def safe_metadata(values: dict[str, Any]) -> dict[str, Any]:
    """Flat object of short, non-secret scalars for `finding_occurrences.metadata`."""
    out: dict[str, Any] = {}
    for key, value in values.items():
        if len(out) >= MAX_METADATA_KEYS:
            break
        key = str(key)[:64]
        if is_secret_key(key) or value is None or isinstance(value, (dict, list, tuple, set)):
            continue
        if isinstance(value, bool | int | float):
            out[key] = value
        else:
            text = redact_text(" ".join(str(value).split())) or ""
            if text:
                out[key] = text[:MAX_METADATA_VALUE]
    return out


# --------------------------------------------------------------------------
# Ingestion
# --------------------------------------------------------------------------
def _check_context(job: ScanJob, result: AdapterResult, asset: Asset | None) -> Asset:
    if result.job_id != job.id:
        raise ValidationFailed("result does not belong to this scan job")
    if result.scanner_id != job.scanner:
        raise ValidationFailed(f"result comes from adapter '{result.scanner_id}', job expected '{job.scanner}'")
    if result.status is not ExecutionStatus.SUCCEEDED:
        raise ValidationFailed(f"only succeeded results are ingested (status {result.status.value})")
    if asset is None or asset.id != job.asset_id or asset.project_id != job.project_id:
        raise ValidationFailed("scan job asset is missing or belongs to another project")
    return asset


def _finding_values(finding: NormalizedFinding, job: ScanJob, asset: Asset, seen_at: datetime) -> dict[str, Any]:
    ident = identify(finding, asset_type=asset.asset_type, asset_target=asset.target)
    location = safe_location(finding.location)
    return {
        "project_id": job.project_id, "asset_id": asset.id,
        "first_scan_job_id": job.id, "last_scan_job_id": job.id,
        "fingerprint": ident.fingerprint, "fingerprint_version": ident.fingerprint_version,
        "correlation_key": ident.correlation_key,
        "scanner": finding.scanner, "scanner_reference": finding.scanner_finding_id,
        "title": finding.title, "description": finding.description,
        "severity": finding.severity, "severity_source": finding.severity_source,
        "scanner_severity": finding.scanner_severity, "confidence": finding.confidence,
        "cvss_score": finding.cvss.base_score if finding.cvss else None,
        "cvss_version": finding.cvss.version if finding.cvss else None,
        "cvss_vector": finding.cvss.vector if finding.cvss else None,
        "cwe_id": finding.cwe_id, "cve_ids": list(finding.cve_ids[:MAX_CVES]),
        # Stored location never carries userinfo, query string or fragment
        # (where tokens live); identity already ignores them.
        "location": location and location[:500],
        "remediation": finding.remediation, "references": list(finding.references[:MAX_REFERENCES]),
        "first_seen_at": seen_at, "last_seen_at": seen_at, "occurrence_count": 1,
        "status": FindingStatus.OPEN, "reopened_count": 0,
    }


# Columns refreshed from the latest observation. Identity, history and the
# analyst-owned lifecycle columns are deliberately absent.
_REFRESHED = ("correlation_key", "scanner_reference", "title", "description", "severity", "severity_source",
              "scanner_severity", "confidence", "cvss_score", "cvss_version", "cvss_vector", "cwe_id", "cve_ids",
              "location", "remediation", "references", "fingerprint_version")


def ingest_result(db: Session, job: ScanJob, result: AdapterResult, *, asset: Asset | None = None) -> IngestStats:
    """Persist a successful AdapterResult for `job`. Idempotent per job.
    Raises ValidationFailed when result and job do not belong together; any
    database error propagates so the caller can roll back the whole job."""
    stats = IngestStats(scanner=result.scanner_id, findings_reported=len(result.findings))
    if result.synthetic:
        # Mock/synthetic output is for exercising the pipeline, never a vulnerability record.
        stats.skipped_count = len(result.findings)
        stats.skipped_reasons["synthetic"] = len(result.findings)
        return stats
    asset = _check_context(job, result, asset or db.get(Asset, job.asset_id))
    seen_at = result.finished_at

    for index, finding in enumerate(result.findings):
        if index >= MAX_FINDINGS_PER_JOB:
            stats.skip("over_cap")
            continue
        if finding.synthetic:
            stats.skip("synthetic")
            continue
        if finding.asset_id != asset.id:
            stats.skip("wrong_asset", failed=True)
            continue
        if finding.scanner != job.scanner:
            stats.skip("wrong_scanner", failed=True)
            continue
        values = _finding_values(finding, job, asset, seen_at)
        excerpt, digest = safe_evidence_excerpt(finding)

        # 1. Canonical finding: insert, or refresh the descriptive columns of
        #    the row that already carries this (asset, fingerprint). xmax = 0
        #    is PostgreSQL's way of saying "this row was inserted, not updated".
        ins = pg_insert(Finding).values(**values)
        stmt = (
            ins.on_conflict_do_update(constraint="uq_findings_asset_id_fingerprint",
                                      set_={c: ins.excluded[c] for c in _REFRESHED})
            .returning(Finding.id, Finding.status, literal_column("(xmax = 0)").label("inserted"))
        )
        finding_id, status, inserted = db.execute(stmt).one()

        # 2. One occurrence per (finding, job). Nothing happens on a repeat.
        occurrence = (
            pg_insert(FindingOccurrence).values(
                finding_id=finding_id, scan_job_id=job.id, asset_id=asset.id, seen_at=seen_at,
                scanner_version=(result.scanner_version or None) and result.scanner_version[:50],
                severity=finding.severity, raw_reference=finding.raw_reference,
                evidence_excerpt=excerpt, evidence_sha256=digest,
                metadata_=safe_metadata({
                    "confidence": finding.confidence.value, "severity_source": finding.severity_source,
                    "scanner_severity": finding.scanner_severity, "cvss_score": values["cvss_score"],
                    "evidence_items": len(finding.evidence), "identity_extra": finding.identity_extra,
                }),
            )
            .on_conflict_do_nothing(constraint="uq_finding_occurrences_finding_id_scan_job_id")
            .returning(FindingOccurrence.id)
        )
        occurrence_id = db.execute(occurrence).scalar_one_or_none()
        if occurrence_id is None:
            stats.duplicate_count += 1
            continue
        stats.occurrence_count += 1

        if inserted:
            stats.created_count += 1
            db.add(FindingStatusChange(finding_id=finding_id, from_status=None, to_status=FindingStatus.OPEN,
                                       changed_at=seen_at, reason=f"reported by {result.scanner_id}"))
            continue

        # 3. Seen again: history columns move only because a new occurrence exists.
        stats.updated_count += 1
        db.execute(
            update(Finding).where(Finding.id == finding_id).values(
                occurrence_count=Finding.occurrence_count + 1,
                last_seen_at=func.greatest(Finding.last_seen_at, seen_at),
                last_scan_job_id=job.id,
            )
        )
        if status == FindingStatus.RESOLVED.value or status is FindingStatus.RESOLVED:
            row = db.get(Finding, finding_id)
            db.refresh(row)
            if finding_lifecycle.reopen_by_system(db, row, reason=f"reported again by {result.scanner_id} (scan job {job.id})", now=seen_at):
                stats.reopened_count += 1
    db.flush()
    return stats


def findings_for_job(db: Session, job_id: uuid.UUID) -> list[Finding]:
    stmt = (select(Finding).join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
            .where(FindingOccurrence.scan_job_id == job_id).order_by(Finding.severity, Finding.title))
    return list(db.scalars(stmt))
