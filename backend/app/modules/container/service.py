"""Container scanning: registries, image views, SBOM import, export (Phase 3, API side).

Reuse, not duplication:
* scanning = an ordinary scan job (authorization, scope approval, profile, queue, leases, cancellation, audit);
* the image SBOM is imported with the Phase 1 SBOM import (`parse_and_store`, same parser, limits, audit) and
  linked to the image asset;
* vulnerabilities = the Phase 2 project-level analysis (`request_analysis`), prioritisation, risk, VEX and finding
  promotion, narrowed to the image's SBOM document where a view is image-specific.

Import is idempotent (an imported result returns its document) and runs in steps that each commit, like the SBOM
upload itself: (1) SBOM document stored, (2) result linked + image digest recorded + previous image SBOMs of the
same asset archived, (3) optional analysis request. A retry after a failure between steps finishes the work.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import case, func, or_, select, text, update
from sqlalchemy.orm import Session, aliased

from app.core.config import get_settings
from app.models.asset import Asset
from app.models.container import ContainerImage, ContainerImageScanResult, ContainerRegistry
from app.models.finding import Finding
from app.models.enums import AssetType, FindingStatus, ScanModule
from app.models.project import Project
from app.models.sbom import SbomDocument
from app.models.scan_job import ScanJob
from app.models.user import User
from app.modules.container import schemas as s
from app.modules.container.reference import InvalidReference, parse_reference
from app.services import audit_service
from app.services.access_service import visible_project_ids
from app.services.container_registry_lookup import operator_allowlist
from app.services.project_service import lock_project

MAX_RESULTS = 50
MAX_EXPORT_ROWS = 5000


class ContainerError(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


# ---------------------------------------------------------------- registries (organisation level)

def _registry_out(row: ContainerRegistry, allowed: frozenset[str]) -> s.RegistryOut:
    return s.RegistryOut.model_validate(row).model_copy(update={"operator_allowed": row.host in allowed})


def list_registries(db: Session, organization_id: uuid.UUID) -> list[s.RegistryOut]:
    allowed = operator_allowlist()
    rows = db.execute(select(ContainerRegistry).where(ContainerRegistry.organization_id == organization_id)
                      .order_by(ContainerRegistry.host)).scalars().all()
    return [_registry_out(r, allowed) for r in rows]


def _get_registry(db: Session, organization_id: uuid.UUID, registry_id: uuid.UUID) -> ContainerRegistry:
    row = db.get(ContainerRegistry, registry_id)
    if row is None or row.organization_id != organization_id:
        raise ContainerError(404, "registry_not_found")
    return row


def registry_effective_status(row: ContainerRegistry, allowed: frozenset[str]) -> str:
    """Disabled wins over the operator allowlist: a disabled registry is never pulled from."""
    if not row.is_enabled:
        return "disabled"
    return "ok" if row.host in allowed else "not_allowed_by_operator"


def _activity_job(job: ScanJob, reference: str) -> s.RegistryActivityJob:
    return s.RegistryActivityJob(id=job.id, project_id=job.project_id, image_reference=reference,
                                 status=job.status.value if hasattr(job.status, "value") else str(job.status),
                                 outcome=job.outcome, error_message=job.error_message, created_at=job.created_at,
                                 finished_at=job.finished_at)


# Recent container jobs inspected for a registry's latest job and failure (bounded; newest first).
REGISTRY_ACTIVITY_WINDOW = 500


def registry_images(rows: Any, host: str, visible: set[uuid.UUID] | frozenset[uuid.UUID]) -> dict[uuid.UUID, str]:
    """P1-3 (2026-12-11): the container image assets (id -> reference) attributed to ``host`` that the caller may see.

    ``rows`` carry ``id``, ``target`` and ``project_id``; an image of a project outside ``visible`` is dropped even
    when the query already filtered it (defence in depth). Pure: no database access."""
    return {r.id: r.target for r in rows if r.project_id in visible and _host_of(r.target) == host}


def registry_activity(jobs: Any, image_ids: dict[uuid.UUID, str], visible: set[uuid.UUID] | frozenset[uuid.UUID]
                      ) -> tuple[s.RegistryActivityJob | None, s.RegistryActivityJob | None]:
    """P1-3: (latest job, latest failure) from ``jobs`` (newest first), considering only jobs of visible projects on
    the caller's visible images. Pure: no database access."""
    latest_job = latest_failure = None
    for job in jobs:
        if job.project_id not in visible or job.asset_id not in image_ids:
            continue
        if latest_job is None:
            latest_job = _activity_job(job, image_ids[job.asset_id])
        if _is_failure(job):
            latest_failure = _activity_job(job, image_ids[job.asset_id])
            break
    return latest_job, latest_failure


def registry_detail(db: Session, user: User, registry_id: uuid.UUID) -> s.RegistryDetail:
    """Ownership, effective status and activity derived from stored results and jobs; never credential material.

    The registry of an image is parsed from the asset reference (the same parser the worker uses), so Docker Hub
    short names count towards ``docker.io``.

    P1-3 (2026-12-11): the registry record itself is organisation level (any tenant member of its organisation may
    read it; another organisation's id is 404), but every derived figure - image count, successful scan count, last
    access, latest job, latest failure and its error message, project ids - is limited to the projects the caller
    may see (``access_service.visible_project_ids``: an Organisation Admin sees every project of the organisation;
    analysts and viewers only projects where they hold a membership).
    """
    organization_id = user.organization_id
    if organization_id is None:
        raise ContainerError(404, "registry_not_found")
    row = _get_registry(db, organization_id, registry_id)
    allowed = operator_allowlist()
    base = _registry_out(row, allowed)
    visible = frozenset(visible_project_ids(db, user))
    image_ids: dict[uuid.UUID, str] = {}
    scan_count, last_access = 0, None
    latest_job = latest_failure = None
    if visible:
        images = db.execute(select(Asset.id, Asset.target, Asset.project_id)
                            .join(Project, Project.id == Asset.project_id)
                            .where(Project.organization_id == organization_id, Asset.project_id.in_(visible),
                                   Asset.asset_type == AssetType.CONTAINER_IMAGE)).all()
        image_ids = registry_images(images, row.host, visible)
        agg = db.execute(select(func.count(ContainerImageScanResult.id), func.max(ContainerImageScanResult.created_at))
                         .where(ContainerImageScanResult.organization_id == organization_id,
                                ContainerImageScanResult.project_id.in_(visible),
                                ContainerImageScanResult.registry_host == row.host)).one()
        scan_count, last_access = int(agg[0] or 0), agg[1]
        if image_ids:
            jobs = db.execute(select(ScanJob).join(Project, Project.id == ScanJob.project_id)
                              .where(Project.organization_id == organization_id, ScanJob.project_id.in_(visible),
                                     ScanJob.module == ScanModule.CONTAINER, ScanJob.asset_id.in_(list(image_ids)))
                              .order_by(ScanJob.created_at.desc(), ScanJob.id.desc())
                              .limit(REGISTRY_ACTIVITY_WINDOW)).scalars().all()
            latest_job, latest_failure = registry_activity(jobs, image_ids, visible)
    return s.RegistryDetail(**base.model_dump(), organization_id=row.organization_id,
                            status=registry_effective_status(row, allowed), image_count=len(image_ids),
                            successful_scan_count=scan_count, last_successful_access_at=last_access,
                            latest_job=latest_job, latest_failure=latest_failure)


def _host_of(target: str) -> str | None:
    try:
        return parse_reference(target).registry
    except InvalidReference:
        return None


def _is_failure(job: ScanJob) -> bool:
    return (job.status.value if hasattr(job.status, "value") else str(job.status)) == "failed"


def _audit_registry(db: Session, user: User, event: str, row: ContainerRegistry, **extra: Any) -> None:
    audit_service.record(db, event, outcome="success", actor=user, organization_id=row.organization_id,
                         detail=f"container registry {row.host}",
                         metadata={"registry_id": str(row.id), "host": row.host, "auth_mode": row.auth_mode,
                                   "credential_ref": row.credential_ref, "is_enabled": row.is_enabled, **extra})


def create_registry(db: Session, user: User, data: s.RegistryCreate) -> s.RegistryOut:
    allowed = operator_allowlist()
    if data.host not in allowed:
        raise ContainerError(422, "registry_not_allowed_by_operator")
    exists = db.execute(select(ContainerRegistry.id).where(ContainerRegistry.organization_id == user.organization_id,
                                                           ContainerRegistry.host == data.host)).first()
    if exists:
        raise ContainerError(409, "registry_already_registered")
    row = ContainerRegistry(organization_id=user.organization_id, name=data.name, host=data.host,
                            auth_mode=data.auth_mode, credential_ref=data.credential_ref, is_enabled=data.is_enabled,
                            created_by_id=user.id)
    db.add(row)
    db.flush()
    _audit_registry(db, user, "container.registry_created", row)
    db.commit()
    db.refresh(row)
    return _registry_out(row, allowed)


def update_registry(db: Session, user: User, registry_id: uuid.UUID, data: s.RegistryUpdate) -> s.RegistryOut:
    row = _get_registry(db, user.organization_id, registry_id)
    before = {"auth_mode": row.auth_mode, "credential_ref": row.credential_ref, "is_enabled": row.is_enabled, "name": row.name}
    changes = data.model_dump(exclude_unset=True)
    if "name" in changes and changes["name"] is not None:
        row.name = " ".join(changes["name"].split()) or row.name
    if changes.get("is_enabled") is not None:
        row.is_enabled = changes["is_enabled"]
    mode = changes.get("auth_mode") or row.auth_mode
    ref = changes["credential_ref"] if "credential_ref" in changes else row.credential_ref
    if mode == "anonymous":
        ref = None
    elif ref is None:
        raise ContainerError(422, "credential_ref_required")
    row.auth_mode, row.credential_ref = mode, ref
    db.flush()
    _audit_registry(db, user, "container.registry_updated", row, before=json.dumps(before, sort_keys=True))
    db.commit()
    db.refresh(row)
    return _registry_out(row, operator_allowlist())


def delete_registry(db: Session, user: User, registry_id: uuid.UUID) -> None:
    row = _get_registry(db, user.organization_id, registry_id)
    _audit_registry(db, user, "container.registry_deleted", row)
    db.delete(row)
    db.commit()


# ---------------------------------------------------------------- images (project level)

def _registry_status(db: Session, organization_id: uuid.UUID, registry: str | None, allowed: frozenset[str]) -> str:
    if registry is None:
        return "invalid_reference"
    row = db.execute(select(ContainerRegistry.is_enabled).where(ContainerRegistry.organization_id == organization_id,
                                                                ContainerRegistry.host == registry)).first()
    if row is None:
        return "not_registered"
    if not row.is_enabled:
        return "disabled"
    return "ok" if registry in allowed else "not_allowed_by_operator"


def _job_out(job: ScanJob | None) -> s.JobOut | None:
    if job is None:
        return None
    return s.JobOut(id=job.id, status=job.status.value if hasattr(job.status, "value") else str(job.status),
                    outcome=job.outcome, error_message=job.error_message, created_at=job.created_at,
                    started_at=job.started_at, finished_at=job.finished_at)


def _results_out(rows: list[ContainerImageScanResult]) -> list[s.ScanResultOut]:
    """Newest first; `digest_changed` when a tag resolved to another digest than the next-older result."""
    out = []
    for i, row in enumerate(rows):
        older = rows[i + 1] if i + 1 < len(rows) else None
        changed = bool(older and row.requested_digest is None and older.platform == row.platform
                       and older.resolved_digest != row.resolved_digest)
        out.append(s.ScanResultOut.model_validate(row).model_copy(update={"digest_changed": changed}))
    return out


def _build_summary(project: Project, asset: Asset, results: list[ContainerImageScanResult], job: ScanJob | None,
                   current: ContainerImage | None, registry_status: str,
                   findings: s.ImageFindings | None = None) -> s.ImageSummary:
    try:
        ref = parse_reference(asset.target)
    except InvalidReference:
        ref = None
    latest = _results_out(results)[0] if results else None
    return s.ImageSummary(
        asset_id=asset.id, name=asset.name, reference=asset.target, registry=ref.registry if ref else None,
        repository=ref.repository if ref else None, tag=ref.tag if ref else None, pinned_digest=ref.digest if ref else None,
        registry_status=registry_status, criticality=asset.criticality, exposure=asset.exposure,
        current_digest=current.digest if current else None,
        sbom_document_id=current.sbom_document_id if current else None,
        component_count=current.component_count if current else None, latest_result=latest, latest_job=_job_out(job),
        findings=findings)


def _registry_of(asset: Asset) -> str | None:
    try:
        return parse_reference(asset.target).registry
    except InvalidReference:
        return None


def _summary(db: Session, project: Project, asset: Asset, allowed: frozenset[str], *, results_limit: int = 2) -> tuple[
        s.ImageSummary, list[ContainerImageScanResult]]:
    """One image (the detail page): its own queries, bounded by results_limit."""
    results = list(db.execute(select(ContainerImageScanResult).where(
        ContainerImageScanResult.project_id == project.id, ContainerImageScanResult.asset_id == asset.id)
        .order_by(ContainerImageScanResult.created_at.desc()).limit(results_limit)).scalars())
    job = db.execute(select(ScanJob).where(ScanJob.project_id == project.id, ScanJob.asset_id == asset.id,
                                           ScanJob.module == ScanModule.CONTAINER)
                     .order_by(ScanJob.created_at.desc()).limit(1)).scalar_one_or_none()
    current = db.execute(select(ContainerImage).where(ContainerImage.project_id == project.id,
                                                      ContainerImage.asset_id == asset.id)
                         .order_by(ContainerImage.last_seen_at.desc()).limit(1)).scalar_one_or_none()
    status = _registry_status(db, project.organization_id, _registry_of(asset), allowed)
    findings = _findings_by_asset(db, project, [asset.id]).get(asset.id, s.ImageFindings())
    return _build_summary(project, asset, results, job, current, status, findings), results


# ---------------------------------------------------------------- image list (D-08: bounded, batched)
#
# One page query (filters, sort, total in the same statement) and a fixed number of batch queries for the page's
# images, whatever the page size: latest results, latest container job, current digest, the organisation's
# registries and open-finding counts. Never one query per image.

IMAGE_PAGE_DEFAULT, IMAGE_PAGE_MAX = 50, 100
IMAGE_SORTS = ("name", "last_scanned", "open_findings", "criticality")
IMAGE_SCAN_STATES = ("scanned", "never_scanned")
ACTIVE_FINDING_STATUSES = (FindingStatus.OPEN, FindingStatus.CONFIRMED, FindingStatus.IN_PROGRESS)
_CRITICALITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _findings_by_asset(db: Session, project: Project, asset_ids: list[uuid.UUID]) -> dict[uuid.UUID, s.ImageFindings]:
    """Active (open, confirmed, in progress) findings per image, by severity: Finding Management's own records."""
    if not asset_ids:
        return {}
    rows = db.execute(select(Finding.asset_id, Finding.severity, func.count())
                      .where(Finding.project_id == project.id, Finding.asset_id.in_(asset_ids),
                             Finding.status.in_(ACTIVE_FINDING_STATUSES))
                      .group_by(Finding.asset_id, Finding.severity)).all()
    out: dict[uuid.UUID, dict[str, int]] = {}
    for asset_id, severity, n in rows:
        key = severity.value if hasattr(severity, "value") else str(severity)
        out.setdefault(asset_id, {})[key] = int(n)
    return {a: s.ImageFindings(open=sum(c.values()), **{k: v for k, v in c.items() if k in s.ImageFindings.model_fields})
            for a, c in out.items()}


def list_images(db: Session, project: Project, *, q: str | None = None, scan_state: str | None = None,
                criticality: str | None = None, sort: str = "name", order: str = "asc",
                limit: int = IMAGE_PAGE_DEFAULT, offset: int = 0) -> s.ImageList:
    allowed = operator_allowlist()
    last_seen = (select(func.max(ContainerImage.last_seen_at))
                 .where(ContainerImage.project_id == project.id, ContainerImage.asset_id == Asset.id)
                 .correlate(Asset).scalar_subquery())
    open_count = (select(func.count()).select_from(Finding)
                  .where(Finding.project_id == project.id, Finding.asset_id == Asset.id,
                         Finding.status.in_(ACTIVE_FINDING_STATUSES))
                  .correlate(Asset).scalar_subquery())
    conditions = [Asset.project_id == project.id, Asset.asset_type == AssetType.CONTAINER_IMAGE]
    if q:
        pattern = f"%{_escape_like(q)}%"
        conditions.append(or_(Asset.name.ilike(pattern, escape="\\"), Asset.target.ilike(pattern, escape="\\")))
    if criticality:
        conditions.append(Asset.criticality == criticality)
    if scan_state == "scanned":
        conditions.append(last_seen.is_not(None))
    elif scan_state == "never_scanned":
        conditions.append(last_seen.is_(None))
    rank = case(*[(Asset.criticality == k, v) for k, v in _CRITICALITY_RANK.items()], else_=0)
    key = {"name": func.lower(Asset.name), "last_scanned": last_seen, "open_findings": open_count, "criticality": rank}[sort]
    primary = key.asc().nulls_last() if order == "asc" else key.desc().nulls_last()
    page = db.execute(select(Asset, func.count().over().label("total"))
                      .where(*conditions).order_by(primary, func.lower(Asset.name), Asset.id)
                      .limit(limit).offset(offset)).all()
    assets = [row[0] for row in page]
    total = int(page[0].total) if page else (
        int(db.execute(select(func.count()).select_from(Asset).where(*conditions)).scalar_one()) if offset else 0)
    feature = {"enabled": True, "operator_registries": bool(allowed)}
    if not assets:
        return s.ImageList(items=[], total=total, limit=limit, offset=offset, feature=feature)
    ids = [a.id for a in assets]
    ranked = (select(ContainerImageScanResult, func.row_number().over(
        partition_by=ContainerImageScanResult.asset_id, order_by=ContainerImageScanResult.created_at.desc()).label("rn"))
        .where(ContainerImageScanResult.project_id == project.id, ContainerImageScanResult.asset_id.in_(ids))
        .subquery())
    result_alias = aliased(ContainerImageScanResult, ranked)
    results: dict[uuid.UUID, list[ContainerImageScanResult]] = {}
    for row in db.execute(select(result_alias).where(ranked.c.rn <= 2).order_by(ranked.c.asset_id, ranked.c.rn)).scalars():
        results.setdefault(row.asset_id, []).append(row)
    jobs = {j.asset_id: j for j in db.execute(
        select(ScanJob).where(ScanJob.project_id == project.id, ScanJob.asset_id.in_(ids), ScanJob.module == ScanModule.CONTAINER)
        .order_by(ScanJob.asset_id, ScanJob.created_at.desc()).distinct(ScanJob.asset_id)).scalars()}
    currents = {c.asset_id: c for c in db.execute(
        select(ContainerImage).where(ContainerImage.project_id == project.id, ContainerImage.asset_id.in_(ids))
        .order_by(ContainerImage.asset_id, ContainerImage.last_seen_at.desc()).distinct(ContainerImage.asset_id)).scalars()}
    registries = {r.host: r.is_enabled for r in db.execute(
        select(ContainerRegistry.host, ContainerRegistry.is_enabled)
        .where(ContainerRegistry.organization_id == project.organization_id)).all()}
    findings = _findings_by_asset(db, project, ids)

    def status(asset: Asset) -> str:
        registry = _registry_of(asset)
        if registry is None:
            return "invalid_reference"
        if registry not in registries:
            return "not_registered"
        if not registries[registry]:
            return "disabled"
        return "ok" if registry in allowed else "not_allowed_by_operator"

    items = [_build_summary(project, a, results.get(a.id, []), jobs.get(a.id), currents.get(a.id), status(a),
                            findings.get(a.id, s.ImageFindings())) for a in assets]
    return s.ImageList(items=items, total=total, limit=limit, offset=offset, feature=feature)


def image_asset(db: Session, project: Project, asset_id: uuid.UUID) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None or asset.project_id != project.id or asset.asset_type != AssetType.CONTAINER_IMAGE:
        raise ContainerError(404, "image_not_found")
    return asset


def image_detail(db: Session, project: Project, asset_id: uuid.UUID) -> s.ImageDetail:
    asset = image_asset(db, project, asset_id)
    summary, results = _summary(db, project, asset, operator_allowlist(), results_limit=MAX_RESULTS)
    digests = list(db.execute(select(ContainerImage).where(ContainerImage.project_id == project.id,
                                                           ContainerImage.asset_id == asset.id)
                              .order_by(ContainerImage.last_seen_at.desc()).limit(MAX_RESULTS)).scalars())
    jobs = list(db.execute(select(ScanJob).where(ScanJob.project_id == project.id, ScanJob.asset_id == asset.id,
                                                 ScanJob.module == ScanModule.CONTAINER)
                           .order_by(ScanJob.created_at.desc()).limit(MAX_RESULTS)).scalars())
    digest_out = [s.ImageDigestOut.model_validate(d).model_copy(update={"current": i == 0}) for i, d in enumerate(digests)]
    return s.ImageDetail(**summary.model_dump(), results=_results_out(results), digests=digest_out,
                         jobs=[_job_out(j) for j in jobs])


def result_in_project(db: Session, project: Project, result_id: uuid.UUID) -> ContainerImageScanResult:
    row = db.get(ContainerImageScanResult, result_id)
    if row is None or row.project_id != project.id:
        raise ContainerError(404, "scan_result_not_found")
    return row


# ---------------------------------------------------------------- import

def upload_for(row: ContainerImageScanResult, content: bytes):
    from app.modules.sbom import service as sbom_service
    label = f"{row.repository.rsplit('/', 1)[-1]}-{row.resolved_digest[7:19]}.cdx.json"
    return sbom_service.UploadedFile(file_name=sbom_service.clean_file_name(label),
                                     media_type="application/vnd.cyclonedx+json", content=content,
                                     sha256=hashlib.sha256(content).hexdigest())


def finish_import(db: Session, user: User, project: Project, row: ContainerImageScanResult,
                  document_id: uuid.UUID | None, *, failed_code: str | None) -> list[uuid.UUID]:
    """Step 2 (one transaction): link the result, record the image digest, archive the asset's OLDER image SBOMs.
    Returns the archived document ids.

    CONT-1 (2026-12-09): results are ordered by their server-set ``created_at`` (ties broken by id), never by import
    time. Importing an older result never archives a newer result's SBOM and never moves an image's ``last_seen_at``
    backwards; the older result's own SBOM is kept as archived history instead of becoming a second active one.
    Imports are serialised per project with the same lock promotions and scans take."""
    now = datetime.now(UTC)
    lock_project(db, project.id)
    locked = db.execute(select(ContainerImageScanResult).where(ContainerImageScanResult.id == row.id)
                        .with_for_update()).scalar_one()
    if locked.import_status == "imported":
        db.rollback()
        return []
    if failed_code is not None:
        locked.import_status, locked.import_error_code, locked.sbom_content = "failed", failed_code[:60], None
        audit_service.record(db, "container.sbom_import_failed", outcome="failure", actor=user, project_id=project.id,
                             asset_id=locked.asset_id, detail="image SBOM could not be imported",
                             metadata={"scan_result_id": str(locked.id), "error_code": failed_code[:60],
                                       "sbom_document_id": str(document_id) if document_id else None})
        db.commit()
        return []
    document = db.get(SbomDocument, document_id)
    assert document is not None and document.project_id == project.id
    locked.import_status, locked.import_error_code = "imported", None
    locked.sbom_document_id, locked.sbom_content, locked.imported_at = document_id, None, now
    if document.asset_id is None:
        document.asset_id = locked.asset_id
    others = db.execute(
        select(ContainerImageScanResult.id, ContainerImageScanResult.created_at, ContainerImageScanResult.sbom_document_id)
        .where(ContainerImageScanResult.asset_id == locked.asset_id, ContainerImageScanResult.project_id == project.id,
               ContainerImageScanResult.import_status == "imported", ContainerImageScanResult.id != locked.id,
               ContainerImageScanResult.sbom_document_id.is_not(None))).all()
    archive_ids, superseded = documents_to_archive(
        (locked.id, locked.created_at), document_id, [(o.id, o.created_at, o.sbom_document_id) for o in others])
    archived: list[uuid.UUID] = []
    if archive_ids:
        archived = list(db.execute(update(SbomDocument).where(
            SbomDocument.id.in_(archive_ids), SbomDocument.project_id == project.id, SbomDocument.archived_at.is_(None))
            .values(archived_at=now, archived_by_id=user.id).returning(SbomDocument.id)).scalars())
    image = db.execute(select(ContainerImage).where(
        ContainerImage.asset_id == locked.asset_id, ContainerImage.digest == locked.resolved_digest,
        ContainerImage.platform == locked.platform)).scalar_one_or_none()
    if image is None:
        image = ContainerImage(organization_id=project.organization_id, project_id=project.id, asset_id=locked.asset_id,
                               registry_host=locked.registry_host, repository=locked.repository, tag=locked.tag,
                               digest=locked.resolved_digest, platform=locked.platform, first_seen_at=locked.created_at)
        db.add(image)
    elif image.first_seen_at is None or result_order(locked.created_at, locked.id) < result_order(image.first_seen_at, None):
        image.first_seen_at = locked.created_at                      # an older result may only move first_seen earlier
    if image.last_scan_result_id is None or result_order(locked.created_at, locked.id) >= result_order(
            image.last_seen_at, image.last_scan_result_id):
        image.last_seen_at, image.last_scan_result_id = locked.created_at, locked.id     # never backwards
        image.tag, image.sbom_document_id, image.component_count = locked.tag, document_id, document.component_count
    audit_service.record(db, "container.sbom_imported", outcome="success", actor=user, project_id=project.id,
                         asset_id=locked.asset_id, detail=f"image SBOM imported ({document.component_count} components)",
                         metadata={"scan_result_id": str(locked.id), "sbom_document_id": str(document_id),
                                   "resolved_digest": locked.resolved_digest, "component_count": document.component_count,
                                   "archived_previous": len(archived), "superseded_by_newer_result": superseded})
    db.commit()
    return archived


_NO_TIME = datetime.min.replace(tzinfo=UTC)


def result_order(created_at: datetime | None, result_id: uuid.UUID | None) -> tuple[int, datetime, str]:
    """Total order of scan results: server-set created_at (timezone-aware UTC; a naive value is read as UTC), then id.
    A missing timestamp sorts before every real one, so a result of unknown age never supersedes a dated one."""
    if created_at is None:
        return (0, _NO_TIME, str(result_id or ""))
    aware = created_at if created_at.tzinfo is not None else created_at.replace(tzinfo=UTC)
    return (1, aware.astimezone(UTC), str(result_id or ""))


def documents_to_archive(current: tuple[uuid.UUID, datetime | None], document_id: uuid.UUID,
                         others: list[tuple[uuid.UUID, datetime | None, uuid.UUID]]) -> tuple[list[uuid.UUID], bool]:
    """CONT-1: which SBOM documents an import archives, and whether the imported result is superseded.

    ``current`` is (result id, created_at) of the result being imported with ``document_id``; ``others`` are the
    asset's other imported results (id, created_at, document id). The newest result's document stays active:
    * the imported result is the newest -> archive every other result's document (never ``document_id`` itself);
    * a newer imported result exists -> archive ONLY the imported result's own document, and only when no other
      imported result still uses it (an identical SBOM is shared through duplicate detection).
    """
    mine = result_order(current[1], current[0])
    newer = [o for o in others if result_order(o[1], o[0]) > mine]
    if not newer:
        return sorted({o[2] for o in others if o[2] != document_id}, key=str), False
    shared = any(o[2] == document_id for o in others)
    return ([] if shared else [document_id]), True


def start_analysis(db: Session, user: User, project: Project) -> s.AnalysisStart:
    from app.modules.sbom_vulnerabilities.executor import AnalysisCapacityExceeded
    from app.modules.sbom_vulnerabilities.service import AnalysisRefused, request_analysis
    try:
        analysis = request_analysis(db, user, project)
    except AnalysisRefused as exc:
        return s.AnalysisStart(started=False, code=exc.code)
    except AnalysisCapacityExceeded:
        return s.AnalysisStart(started=False, code="analysis_capacity_busy")
    return s.AnalysisStart(started=True, analysis_id=analysis.id)


# ---------------------------------------------------------------- export

def export_rows(db: Session, project: Project, document_id: uuid.UUID) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """One row per (vulnerability, image component) of the latest completed analysis, limited to the image's SBOM
    document, with the Phase 2 severity, contextual risk, exploitation and VEX facts of the vulnerability."""
    from app.modules.sbom_vulnerabilities import finding_link as fl
    from app.modules.sbom_vulnerabilities import prioritisation as prio
    from app.modules.sbom_vulnerabilities import repository as vrepo
    from app.modules.sbom_vulnerabilities.routes import _list_item
    analysis = vrepo.latest_analysis(db, project.id, completed=True)
    meta: dict[str, Any] = {"analysis_id": str(analysis.id) if analysis else None,
                            "analysis_completed_at": analysis.completed_at.isoformat() if analysis and analysis.completed_at else None,
                            "document_id": str(document_id)}
    if analysis is None:
        return [], meta
    vex = fl.vex_enabled()
    vulns, total = prio.list_vulnerabilities(db, analysis, vex=vex, sort="risk", limit=MAX_EXPORT_ROWS, offset=0,
                                             document_id=document_id)
    meta["vulnerability_count"] = total
    by_id = {}
    for raw in vulns:
        item = _list_item(raw, vex)
        by_id[item.canonical_id] = item
    pairs = db.execute(text("""
        SELECT mm.canonical_id, mm.match_class, mm.source, mm.source_id, cr.ecosystem, cr.package_name,
               cr.evaluated_version, cr.purl, mm.fixed_versions
        FROM sbom_component_vulnerability_matches mm
        JOIN sbom_vulnerability_component_results cr ON cr.analysis_id = mm.analysis_id AND cr.identity_key = mm.identity_key
        WHERE mm.project_id = :p AND mm.analysis_id = CAST(:aid AS uuid)
          AND mm.identity_key IN (SELECT c.identity_key FROM sbom_components c
                                  WHERE c.project_id = :p AND c.sbom_document_id = CAST(:doc AS uuid))
        ORDER BY mm.canonical_id, cr.package_name, mm.source_id LIMIT :lim"""),
        {"p": project.id, "aid": str(analysis.id), "doc": str(document_id), "lim": MAX_EXPORT_ROWS}).mappings().all()
    rows = []
    for pair in pairs:
        item = by_id.get(pair["canonical_id"])
        rows.append({
            "vulnerability": pair["canonical_id"], "source": pair["source"], "source_id": pair["source_id"],
            "match_class": pair["match_class"], "ecosystem": pair["ecosystem"], "package": pair["package_name"],
            "version": pair["evaluated_version"], "purl": pair["purl"],
            "fixed_versions": ";".join(pair["fixed_versions"] or []),
            "severity": item.severity if item else None, "severity_score": item.severity_score if item else None,
            "risk_level": item.risk.level if item and item.risk else None,
            "risk_score": item.risk.score if item and item.risk else None,
            "kev": bool(item.exploit.kev) if item and item.exploit else None,
            "epss": item.exploit.epss if item and item.exploit else None,
            "vex_status": item.vex.effective if item and item.vex else None,
            "linked_findings": item.findings.linked if item and item.findings else 0,
            "summary": (item.summary or "")[:500] if item else None,
        })
    meta["row_count"] = len(rows)
    meta["truncated"] = len(rows) >= MAX_EXPORT_ROWS or total > MAX_EXPORT_ROWS
    return rows, meta


EXPORT_COLUMNS = ("vulnerability", "severity", "severity_score", "risk_level", "risk_score", "kev", "epss", "vex_status",
                  "match_class", "source", "source_id", "ecosystem", "package", "version", "fixed_versions", "purl",
                  "linked_findings", "summary")


_FORMULA_TRIGGERS = frozenset("=+-@＝＋－＠")     # ASCII and full-width = + - @
_LEADING_BLANK = re.compile(r"^[\s\x00-\x1f\x7f]*")                 # whitespace (incl. NBSP) and control characters


def _csv_cell(value: Any) -> str:
    """Spreadsheet formula injection (RW-12, 2026-12-09): a cell is prefixed with ' when it starts with a control
    character, or when its first visible character - after leading spaces, tabs, newlines or other blanks that a
    spreadsheet may trim - is a formula trigger. Ordinary text, Unicode, commas and quotes are left as they are
    (the csv module quotes them)."""
    text_value = "" if value is None else str(value)
    if not text_value:
        return text_value
    visible = text_value[_LEADING_BLANK.match(text_value).end():]
    if ord(text_value[0]) < 0x20 or text_value[0] == "\x7f" or visible[:1] in _FORMULA_TRIGGERS:
        return "'" + text_value
    return text_value


def to_csv(rows: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(EXPORT_COLUMNS)
    for row in rows:
        writer.writerow([_csv_cell(row.get(c)) for c in EXPORT_COLUMNS])
    return buf.getvalue()


def image_counts(db: Session, project: Project) -> dict[str, int]:
    return {"images": int(db.execute(select(func.count()).select_from(Asset).where(
        Asset.project_id == project.id, Asset.asset_type == AssetType.CONTAINER_IMAGE)).scalar_one())}


def settings_summary() -> dict[str, Any]:
    st = get_settings()
    return {"max_layers": st.container_scan_max_layers, "max_compressed_bytes": st.container_scan_max_compressed_bytes,
            "max_uncompressed_bytes": st.container_scan_max_uncompressed_bytes}


# ---------------------------------------------------------------- image security report (PDF)

MAX_REPORT_ROWS = 500


def report_context(db: Session, user: User, project: Project, asset_id: uuid.UUID) -> dict[str, Any]:
    """Everything the image report shows, from stored records only (no network, no SBOM bytes)."""
    from app.models.client import Client
    from app.modules.sbom_vulnerabilities import finding_link as fl
    from app.modules.sbom_vulnerabilities import prioritisation as prio
    from app.modules.sbom_vulnerabilities import repository as vrepo
    from app.reports.context import _org_name, new_report_id
    detail = image_detail(db, project, asset_id)
    now = datetime.now(UTC)
    latest = next((r for r in detail.results if r.import_status == "imported"), detail.latest_result)
    rows: list[dict[str, Any]] = []
    meta: dict[str, Any] = {}
    summary: dict[str, Any] = {"total": 0, "by_level": [], "kev": 0, "epss_elevated": 0, "linked": 0, "truncated": False}
    analysis = vrepo.latest_analysis(db, project.id, completed=True) if detail.sbom_document_id else None
    if analysis is not None and detail.sbom_document_id:
        rows, meta = export_rows(db, project, detail.sbom_document_id)
        risk = prio.risk_summary(db, analysis, vex=fl.vex_enabled(), document_id=detail.sbom_document_id)
        order = ["critical", "high", "medium", "low", "info", "unscored"]
        by_level = sorted(risk["by_level"].items(), key=lambda kv: order.index(kv[0]) if kv[0] in order else 99)
        rank = {lvl: i for i, lvl in enumerate(order)}
        rows.sort(key=lambda r: (rank.get(r["risk_level"] or "unscored", 99), -(r["risk_score"] or 0), r["vulnerability"]))
        summary = {"total": meta.get("vulnerability_count", 0), "by_level": by_level, "kev": risk["kev"],
                   "epss_elevated": risk["epss_elevated"], "linked": risk["linked_to_findings"],
                   "truncated": len(rows) > MAX_REPORT_ROWS}
        rows = rows[:MAX_REPORT_ROWS]
    client = db.get(Client, project.client_id)
    return {
        "report": {"id": new_report_id(now), "generated_at": now.isoformat(), "generated_by": user.full_name or user.email,
                   "classification": "Confidential"},
        "organization": {"name": _org_name(db, project)}, "client": {"name": client.name if client else ""},
        "project": {"name": project.name},
        "image": {"name": detail.name, "reference": detail.reference, "registry": detail.registry, "repository": detail.repository,
                  "tag": detail.tag, "pinned_digest": detail.pinned_digest, "digest": detail.current_digest,
                  "component_count": detail.component_count, "criticality": detail.criticality, "exposure": detail.exposure},
        "scan": None if latest is None else {
            "manifest_digest": latest.manifest_digest, "platform": latest.platform, "layer_count": latest.layer_count,
            "compressed": _bytes(latest.compressed_bytes), "uncompressed": _bytes(latest.uncompressed_bytes),
            "created_at": latest.created_at.isoformat(), "scanner": latest.scanner, "scanner_version": latest.scanner_version,
            "sbom_size": latest.sbom_size, "sbom_sha256": latest.sbom_sha256},
        "analysis": None if analysis is None else {"completed_at": analysis.completed_at.isoformat() if analysis.completed_at else None},
        "summary": summary, "rows": rows,
        "history": [{"created_at": r.created_at.isoformat(), "digest": r.resolved_digest, "digest_changed": r.digest_changed,
                     "import_status": r.import_status} for r in detail.results[:20]],
    }


def _bytes(value: int) -> str:
    units, size = ["B", "KiB", "MiB", "GiB", "TiB"], float(value)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{value} B"
