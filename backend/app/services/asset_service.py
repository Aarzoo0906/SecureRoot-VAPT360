"""Asset inventory use-cases.

Uniqueness policy: an asset is identified by its normalised `target` within a
project (DB constraint uq_assets_project_id_target). The same target may be
registered under different projects. Lookups are case-insensitive.

Registration is inventory only: it never sets is_in_scope, creates scan jobs
or contacts the target.
"""
import uuid

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.finding import Finding
from app.models.scan_job import ScanJob
from app.models.enums import AssetType
from app.schemas.asset import AssetCreate, AssetUpdate, validate_target_and_attributes
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed
from app.services.project_service import get_project

_DUPLICATE = "An asset with this target already exists in this project"


def container_scanning_enabled() -> bool:
    """Phase 3: FEATURE_CONTAINER_SCANNING_ENABLED, effective only with SBOM and SBOM vulnerabilities enabled."""
    from app.core.config import get_settings
    s = get_settings()
    return bool(s.feature_sbom_enabled and s.feature_sbom_vulnerabilities_enabled and s.feature_container_scanning_enabled)


def _target_taken(
    db: Session, project_id: uuid.UUID, target: str, exclude_id: uuid.UUID | None = None
) -> bool:
    stmt = select(Asset.id).where(
        Asset.project_id == project_id, func.lower(Asset.target) == target.lower()
    )
    if exclude_id is not None:
        stmt = stmt.where(Asset.id != exclude_id)
    return db.scalar(stmt) is not None


def get_asset(db: Session, asset_id: uuid.UUID) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise NotFoundError("Asset not found")
    return asset


def list_assets_for_project(
    db: Session, project_id: uuid.UUID, *, limit: int, offset: int
) -> list[Asset]:
    get_project(db, project_id)  # 404 if the parent does not exist
    stmt = (
        select(Asset)
        .where(Asset.project_id == project_id)
        .order_by(Asset.asset_type, Asset.name)
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(stmt))


def create_asset(db: Session, project_id: uuid.UUID, data: AssetCreate, actor=None) -> Asset:
    from app.services import audit_service  # local: avoids an import cycle

    if data.asset_type is AssetType.CONTAINER_IMAGE and not container_scanning_enabled():
        raise ValidationFailed("container_image assets require container scanning to be enabled")
    project = get_project(db, project_id)
    if _target_taken(db, project.id, data.target):
        raise ConflictError(_DUPLICATE)

    asset = Asset(
        project_id=project.id,
        name=data.name,
        asset_type=data.asset_type,
        target=data.target,
        description=data.description,
        attributes=data.attributes,
        is_in_scope=False,
        criticality=data.criticality,
        exposure=data.exposure,
    )
    db.add(asset)
    try:
        db.flush()  # assigns the id; a duplicate surfaces here
        # K9 (2026-11-20): committed together with the asset itself.
        audit_service.record(
            db, "asset.created", outcome="success", detail=f"asset registered ({asset.asset_type.value})",
            actor=actor, project_id=asset.project_id, asset_id=asset.id,
            metadata={"name": asset.name, "asset_type": asset.asset_type.value, "target": asset.target,
                      "criticality": asset.criticality, "exposure": asset.exposure},
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError(_DUPLICATE) from exc
    db.refresh(asset)
    return asset


# Fields whose before/after values are written to the audit trail on update.
_AUDITED_FIELDS = ("name", "target", "description", "attributes", "criticality", "exposure")


def update_asset(db: Session, asset_id: uuid.UUID, data: AssetUpdate, actor=None) -> Asset:
    from app.services import audit_service  # local: avoids an import cycle

    asset = get_asset(db, asset_id)
    changes = data.model_dump(exclude_unset=True)

    # Re-validate target/attributes against the stored type whenever either
    # changes, so an update can never leave them inconsistent.
    if "target" in changes or "attributes" in changes:
        target = changes.get("target", asset.target)
        attributes = changes.get("attributes", asset.attributes)
        try:
            target, attributes = validate_target_and_attributes(
                asset.asset_type, target, attributes
            )
        except ValueError as exc:
            raise ValidationFailed(str(exc)) from None
        changes["target"] = target
        changes["attributes"] = attributes
        if _target_taken(db, asset.project_id, target, exclude_id=asset.id):
            raise ConflictError(_DUPLICATE)

    changed = [f for f in changes if getattr(asset, f) != changes[f]]
    before = {f: getattr(asset, f) for f in changed if f in _AUDITED_FIELDS}
    for field, value in changes.items():
        setattr(asset, field, value)
    if "target" in changed:
        # K10 (2026-11-23): a changed target - included OR excluded - changes
        # what an approval covered, so every current approval that references
        # this asset is invalidated and the scope must be re-approved.
        # (Exclusions were read live, so narrowing one used to widen an
        # approved scope without a new approval.)
        from app.models.authorization import Authorization
        from app.models.scope import ScopeEntry
        from app.services import scope_service
        for authorization in db.scalars(
            select(Authorization).join(ScopeEntry, ScopeEntry.authorization_id == Authorization.id)
            .where(ScopeEntry.asset_id == asset.id).distinct()
        ):
            approval = scope_service.current_approval(db, authorization.id)
            if approval is not None:
                scope_service.invalidate_current_approval(db, authorization, "asset target changed")
                from app.services import scan_job_service
                scan_job_service.stop_jobs_for_withdrawn_authorization(
                    db, authorization.id, reason="asset target changed after approval", actor=actor,
                    asset_id=asset.id)
                audit_service.record(
                    db, "authorization.approval_invalidated", outcome="success",
                    detail=f"approval v{approval.version} invalidated: target of a scoped asset changed",
                    actor=actor, project_id=asset.project_id, asset_id=asset.id,
                    metadata={"authorization_id": str(authorization.id), "approval_version": approval.version,
                              "reason": "asset target changed"},
                )
    try:
        if changed:
            # K9 (2026-11-20): an edited target or exclusion range is an
            # authorization-relevant change; record it with before/after values,
            # committed together with the change.
            meta = {"changed_fields": ",".join(sorted(changed))}
            for f in sorted(before):  # flat keys: the audit store keeps scalars only
                meta[f"{f}_before"] = before[f]
                meta[f"{f}_after"] = getattr(asset, f)
            audit_service.record(
                db, "asset.updated", outcome="success",
                detail=f"asset updated: {', '.join(sorted(changed))}",
                actor=actor, project_id=asset.project_id, asset_id=asset.id,
                metadata=meta,
            )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError(_DUPLICATE) from exc
    db.refresh(asset)
    return asset


def delete_asset(db: Session, asset_id: uuid.UUID, actor=None) -> None:
    """Refuse to delete an asset that has assessment or authorization history.
    The database would cascade through scan jobs, findings and scope entries;
    that stays as an integrity rule, not as API behaviour. Remove the asset
    from every authorization's scope first (which invalidates the approval,
    as any scope change does), then delete."""
    from app.models.scope import ScopeEntry  # local: avoids a model import cycle

    asset = get_asset(db, asset_id)
    scan_count = db.scalar(
        select(func.count()).select_from(ScanJob).where(ScanJob.asset_id == asset.id)
    )
    finding_count = db.scalar(
        select(func.count()).select_from(Finding).where(Finding.asset_id == asset.id)
    )
    scope_count = db.scalar(
        select(func.count()).select_from(ScopeEntry).where(ScopeEntry.asset_id == asset.id)
    )
    if scan_count or finding_count or scope_count:
        raise ConflictError(
            f"Asset has {scan_count} scan job(s), {finding_count} finding(s) and "
            f"{scope_count} scope entr{'y' if scope_count == 1 else 'ies'}; "
            "it cannot be deleted while assessment history or authorization history exists"
        )
    _audit_cascaded_artifacts(db, asset, actor)
    db.delete(asset)
    db.commit()


def _audit_cascaded_artifacts(db: Session, asset: Asset, actor) -> None:
    """Day 2: uploaded APKs are removed with their asset (FK ON DELETE CASCADE).
    Deletion behaviour is unchanged; each removed APK is now recorded like an
    explicit deletion, in the same transaction, so the audit trail never loses
    an artifact silently. Only ids, hashes and sizes are recorded; the asset id
    is also kept in metadata because the event's asset_id is cleared (SET NULL)
    when the asset row goes."""
    from app.models.mobile_artifact import MobileArtifact  # local: avoids an import cycle
    from app.services import audit_service

    rows = db.execute(
        select(MobileArtifact.id, MobileArtifact.sha256, MobileArtifact.size_bytes)
        .where(MobileArtifact.asset_id == asset.id).order_by(MobileArtifact.created_at)
    ).all()
    for artifact_id, sha256, size_bytes in rows:
        audit_service.record(
            db, "mobile_artifact.deleted", outcome="success", detail="APK deleted together with its asset",
            actor=actor, project_id=asset.project_id, asset_id=asset.id,
            metadata={"artifact_id": str(artifact_id), "sha256": sha256, "size_bytes": size_bytes,
                      "asset_id": str(asset.id), "reason": "asset_deleted"},
        )
