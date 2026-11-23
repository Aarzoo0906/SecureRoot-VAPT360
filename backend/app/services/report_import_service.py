"""Report import: Greenbone XML (network module). VMware posture import was
removed with the cloud categories on 2026-11-23.

An import is assessment evidence, so it gets the same gate as a scan and a
normal ScanJob record (no schema change):

1. the project is locked; the asset must belong to it;
2. the adapter must be an implemented IMPORT adapter supporting the asset;
3. authorization and scope approval are evaluated *now*
   (`scope_service.validate_asset_for_scan`): no import into an unapproved,
   excluded, revoked or expired scope;
4. the report is parsed in-process (nothing is executed, nothing is fetched);
   results for other hosts or for excluded address ranges are dropped;
5. one transaction creates a COMPLETED ScanJob (`profile_id` NULL, so it can
   never be rerun or claimed by a worker), ingests the findings through the
   same `finding_service.ingest_result` as scans, and writes audit events.

The uploaded bytes are not stored; the job records their SHA-256 and size.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.enums import ScanStatus
from app.models.scan_job import ScanJob
from app.models.user import User
from app.scanners.errors import AdapterError
from app.scanners.imports.base import ImportAdapter
from app.scanners.registry import UnknownAdapter, registry
from app.scanners.schemas import AdapterResult, ExecutionMode, ExecutionStatus, ScanTarget
from app.services import audit_service, finding_service, scope_addresses, scope_service
from app.services.exceptions import NotFoundError, ValidationFailed
from app.services.project_service import lock_project

# URL path segment -> adapter id. Nothing else is importable.
IMPORT_KINDS: dict[str, str] = {"greenbone": "greenbone-import"}


def adapter_for_kind(kind: str) -> ImportAdapter:
    scanner_id = IMPORT_KINDS.get(kind)
    if scanner_id is None:
        raise NotFoundError("Unknown import format")
    try:
        adapter = registry.get(scanner_id)
    except UnknownAdapter:
        raise NotFoundError("Unknown import format") from None
    caps = adapter.capabilities
    if not isinstance(adapter, ImportAdapter) or caps.execution_mode is not ExecutionMode.IMPORT or not caps.implemented:
        raise NotFoundError("Unknown import format")
    return adapter


def import_report(db: Session, project_id: uuid.UUID, asset_id: uuid.UUID, kind: str, content: bytes,
                  user: User) -> tuple[ScanJob, dict]:
    adapter = adapter_for_kind(kind)
    caps = adapter.capabilities
    project = lock_project(db, project_id)
    asset = db.get(Asset, asset_id)
    if asset is None or asset.project_id != project.id:
        raise NotFoundError("Asset not found")
    if asset.asset_type not in caps.asset_types or asset.asset_type not in scope_service.MODULE_ASSET_TYPES[caps.module]:
        raise ValidationFailed(f"{caps.display_name} does not accept asset type '{asset.asset_type.value}'")
    if not content:
        raise ValidationFailed("the uploaded report is empty")

    # Raises ScanNotAuthorized (reason code) -> nothing is recorded.
    decision = scope_service.validate_asset_for_scan(db, asset.id, caps.module)

    target = ScanTarget(asset_id=asset.id, project_id=project.id, asset_type=asset.asset_type,
                        target=asset.target, attributes=dict(asset.attributes or {}))
    excluded = [e.network for e in scope_addresses.excluded_networks(db, project.id, skip_asset_id=asset.id)]
    try:
        outcome = adapter.parse_import(content, target, excluded=excluded)
    except AdapterError as exc:
        db.rollback()   # release the project lock; nothing was written
        raise ValidationFailed(f"report rejected: {exc.detail}") from None
    except (ValueError, RecursionError, UnicodeError):
        # Defence in depth (2026-11-19 audit, D2): a parser bug or hostile input
        # must give a 422, never a 500 with a stack trace.
        db.rollback()
        raise ValidationFailed("report rejected: the file could not be parsed safely") from None

    digest = hashlib.sha256(content).hexdigest()
    now = datetime.now(UTC)
    job = ScanJob(
        project_id=project.id, asset_id=asset.id, profile_id=None, module=caps.module, scanner=caps.scanner_id,
        config={"import_format": kind, "sha256": digest, "size_bytes": len(content)},
        status=ScanStatus.COMPLETED, requested_by_id=user.id,
        authorization_id=decision.authorization_id, scope_approval_id=decision.approval_id,
        queued_at=now, started_at=now, finished_at=now,
    )
    db.add(job)
    db.flush()
    result = AdapterResult(job_id=job.id, scanner_id=caps.scanner_id, status=ExecutionStatus.SUCCEEDED,
                           started_at=now, finished_at=now, findings=outcome.findings,
                           metadata={k: v for k, v in outcome.metadata.items() if v is not None})
    stats = finding_service.ingest_result(db, job, result, asset=asset)
    dropped = sum(v for k, v in outcome.metadata.items() if k.startswith("dropped_") and isinstance(v, int))
    job.outcome = "partial" if dropped or stats.skipped_count or stats.failed_count else "succeeded"
    ids = {"actor": user, "project_id": project.id, "scan_job_id": job.id, "asset_id": asset.id}
    audit_service.record(db, "scan_job.imported", outcome="success",
                         detail=f"{caps.scanner_id} report imported ({len(outcome.findings)} finding(s))",
                         metadata={"scanner": caps.scanner_id, "size_bytes": len(content), "sha256": digest,
                                   "authorization_id": str(decision.authorization_id)}, **ids)
    audit_service.record(db, "findings.ingested", outcome="success",
                         detail=f"{stats.created_count} new, {stats.updated_count} updated, {stats.occurrence_count} occurrence(s)",
                         metadata=stats.as_metadata(), **ids)
    db.commit()
    db.refresh(job)
    summary = {**outcome.metadata, "findings_created": stats.created_count, "findings_updated": stats.updated_count,
               "outcome": job.outcome}
    return job, summary
