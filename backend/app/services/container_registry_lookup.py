"""Phase 3: the organisation's registry record for an image asset (worker revalidation and API checks).

Returns the ENABLED `container_registries` row of the asset's organisation whose host equals the image
reference's registry, or None. Never reads or returns a credential (only the reference name stored on the row).
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.container import ContainerRegistry
from app.models.enums import AssetType
from app.models.project import Project
from app.modules.container.reference import InvalidReference, parse_reference


def registry_for_asset(db: Session, asset: Asset) -> ContainerRegistry | None:
    if asset.asset_type is not AssetType.CONTAINER_IMAGE:
        return None
    try:
        ref = parse_reference(asset.target)
    except InvalidReference:
        return None
    organization_id = db.execute(select(Project.organization_id).where(Project.id == asset.project_id)).scalar_one_or_none()
    if organization_id is None:
        return None
    return db.execute(select(ContainerRegistry).where(
        ContainerRegistry.organization_id == organization_id, ContainerRegistry.host == ref.registry,
        ContainerRegistry.is_enabled.is_(True))).scalar_one_or_none()


def operator_allowlist() -> frozenset[str]:
    from app.core.config import get_settings
    from app.modules.container.reference import parse_host_list
    try:
        return parse_host_list(get_settings().container_registry_allowlist)
    except InvalidReference:
        return frozenset()


def feature_enabled() -> bool:
    from app.core.config import get_settings
    s = get_settings()
    return bool(s.feature_sbom_enabled and s.feature_sbom_vulnerabilities_enabled and s.feature_container_scanning_enabled)


def assert_scannable(db: Session, asset: Asset) -> ContainerRegistry:
    """Job creation (early, user-facing): the feature is on, the image's registry is registered and enabled for the
    organisation and on the operator allowlist. The worker re-checks the registry record before every run."""
    from app.services.exceptions import ValidationFailed
    if not feature_enabled():
        raise ValidationFailed("container image scanning is disabled")
    registry = registry_for_asset(db, asset)
    if registry is None:
        raise ValidationFailed("the image's registry is not registered and enabled for this organisation")
    if registry.host not in operator_allowlist():
        raise ValidationFailed("the image's registry is not on the operator allowlist")
    return registry
