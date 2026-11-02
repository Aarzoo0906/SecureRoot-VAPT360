"""Scan profiles, backed by the scanner adapter registry.

`ScanProfile.scanner_adapter` must name an adapter in
`app.scanners.registry`. The registry is the only place a tool can be
named; nothing user-supplied is ever treated as a command, a path or an
adapter id. "Registered" and "implemented" are different things: every
seeded profile points at a planned adapter and reports
`adapter_implemented: false`.
"""
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.enums import AssetType, ScanModule
from app.models.scan_profile import ScanProfile
from app.scanners.base import AdapterCapabilities
from app.scanners.errors import AdapterError
from app.scanners.registry import UnknownAdapter, registry
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed
from app.services.scope_service import MODULE_ASSET_TYPES


def adapter_for(profile: ScanProfile) -> AdapterCapabilities:
    """Capabilities of the profile's adapter. A profile naming an unknown or
    wrong-module adapter can only come from a bad seed or manual SQL; refuse
    to use it rather than guess."""
    try:
        caps = registry.capabilities(profile.scanner_adapter)
    except UnknownAdapter:
        raise ConflictError("Scan profile references an unknown scanner adapter") from None
    if caps.module is not profile.module:
        raise ConflictError("Scan profile references an adapter for a different module")
    return caps


def supported_asset_types(profile: ScanProfile) -> list[AssetType]:
    caps = adapter_for(profile)
    return sorted(caps.asset_types & MODULE_ASSET_TYPES[profile.module], key=lambda t: t.value)


def get_profile(db: Session, profile_id: uuid.UUID) -> ScanProfile:
    profile = db.get(ScanProfile, profile_id)
    if profile is None:
        raise NotFoundError("Scan profile not found")
    return profile


def list_profiles(
    db: Session, *, module: ScanModule | None = None, include_disabled: bool = False
) -> list[ScanProfile]:
    stmt = select(ScanProfile).order_by(ScanProfile.module, ScanProfile.key)
    if module is not None:
        stmt = stmt.where(ScanProfile.module == module)
    if not include_disabled:
        stmt = stmt.where(ScanProfile.is_enabled.is_(True))
    return list(db.scalars(stmt))


def assert_profile_usable(profile: ScanProfile, asset_type: AssetType) -> None:
    if not profile.is_enabled:
        raise ConflictError("Scan profile is disabled")
    if asset_type not in supported_asset_types(profile):
        raise ValidationFailed(
            f"Scan profile '{profile.key}' ({profile.module.value}) does not support "
            f"asset type '{asset_type.value}'"
        )


def effective_config(profile: ScanProfile, overrides: dict | None) -> dict:
    """Merge overrides onto the profile config and validate the whole thing.
    The adapter is the authority for its configuration; its default is the
    module's closed schema, and it may only tighten or extend it with
    equally closed fields."""
    adapter_for(profile)  # unknown / wrong-module adapters are refused first
    merged = {**profile.config, **(overrides or {})}
    try:
        return registry.get(profile.scanner_adapter).validate_config(merged)
    except AdapterError as exc:
        raise ValidationFailed(exc.detail) from None


def create_profile(
    db: Session,
    *,
    key: str,
    name: str,
    module: ScanModule,
    scanner_adapter: str,
    config: dict | None = None,
    description: str | None = None,
    is_enabled: bool = True,
    allow_synthetic: bool = False,
) -> ScanProfile:
    """Service-level constructor (seeds and tests). Not exposed over HTTP.
    Synthetic adapters are refused unless explicitly allowed, so mock
    results can never be requested through a normal profile."""
    try:
        caps = registry.capabilities(scanner_adapter)
    except UnknownAdapter:
        raise ValidationFailed(f"unknown scanner adapter '{scanner_adapter}'") from None
    if caps.module is not module:
        raise ValidationFailed(
            f"scanner adapter '{scanner_adapter}' belongs to module {caps.module.value}, not {module.value}"
        )
    if caps.synthetic and not allow_synthetic:
        raise ValidationFailed(f"scanner adapter '{scanner_adapter}' is synthetic and cannot back a profile")
    try:
        normalised = registry.get(scanner_adapter).validate_config(config or {})
    except AdapterError as exc:
        raise ValidationFailed(exc.detail) from None
    profile = ScanProfile(
        key=key, name=name, description=description, module=module,
        scanner_adapter=scanner_adapter, config=normalised, is_enabled=is_enabled,
    )
    db.add(profile)
    db.commit()
    db.refresh(profile)
    return profile
