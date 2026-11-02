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
from app.schemas.asset import AssetCreate, AssetUpdate, validate_target_and_attributes
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed
from app.services.project_service import get_project

_DUPLICATE = "An asset with this target already exists in this project"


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


def create_asset(db: Session, project_id: uuid.UUID, data: AssetCreate) -> Asset:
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
    )
    db.add(asset)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError(_DUPLICATE) from exc
    db.refresh(asset)
    return asset


def update_asset(db: Session, asset_id: uuid.UUID, data: AssetUpdate) -> Asset:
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

    for field, value in changes.items():
        setattr(asset, field, value)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError(_DUPLICATE) from exc
    db.refresh(asset)
    return asset


def delete_asset(db: Session, asset_id: uuid.UUID) -> None:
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
    db.delete(asset)
    db.commit()
