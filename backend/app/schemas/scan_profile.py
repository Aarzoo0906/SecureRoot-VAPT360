"""Scan profile configuration schemas.

Every module has a closed configuration schema (`extra="forbid"`): only the
listed keys exist, values are enumerations, bounded integers, booleans or
short identifier lists. There is deliberately no way to express a command,
an executable path, a script, a credential or a free-form argument string.
"""
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.models.enums import AssetType, ScanModule
from app.schemas.asset import SECRET_KEY_MARKERS

MAX_CONFIG_KEYS = 20


class _BaseConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Upper bound a worker must enforce; keeps runaway scans impossible to request.
    max_duration_minutes: int = Field(default=60, ge=5, le=480)


class WebScanConfig(_BaseConfig):
    mode: Literal["passive", "baseline"] = "passive"
    max_depth: int = Field(default=3, ge=1, le=10)
    follow_redirects: bool = True


class ApiScanConfig(_BaseConfig):
    mode: Literal["passive", "active"] = "passive"
    spec_source: Literal["asset_attribute", "none"] = "asset_attribute"
    max_requests_per_second: int = Field(default=5, ge=1, le=20)


class MobileScanConfig(_BaseConfig):
    analysis: Literal["static"] = "static"
    include_third_party_libraries: bool = False


class NetworkScanConfig(_BaseConfig):
    port_set: Literal["top-100", "top-1000", "all"] = "top-100"
    timing: Literal["polite", "normal"] = "polite"
    host_discovery: bool = True
    service_detection: bool = False


class ContainerScanConfig(_BaseConfig):
    """Phase 3. The registry, credentials, limits and scanner are operator settings; a profile can only choose
    the platform and shorten the run. There is no field for a scanner flag, a path or a credential."""

    max_duration_minutes: int = Field(default=30, ge=5, le=60)
    platform: Literal["linux/amd64", "linux/arm64"] = "linux/amd64"


CONFIG_SCHEMAS: dict[ScanModule, type[_BaseConfig]] = {
    ScanModule.WEB: WebScanConfig,
    ScanModule.API: ApiScanConfig,
    ScanModule.MOBILE: MobileScanConfig,
    ScanModule.NETWORK: NetworkScanConfig,
    ScanModule.CONTAINER: ContainerScanConfig,
}

_IDENTIFIER_FIELDS: set[str] = set()  # cloud regions/namespaces retired 2026-11-23


def _check_shape(config: Any) -> None:
    if not isinstance(config, dict):
        raise ValueError("config must be an object")
    if len(config) > MAX_CONFIG_KEYS:
        raise ValueError(f"config may contain at most {MAX_CONFIG_KEYS} keys")
    for key, value in config.items():
        if not isinstance(key, str):
            raise ValueError("config keys must be strings")
        lowered = key.lower()
        if any(marker in lowered for marker in SECRET_KEY_MARKERS):
            raise ValueError(f"config must not contain credentials (key '{key}')")
        if isinstance(value, dict):
            raise ValueError(f"config value for '{key}' must not be nested")
        if isinstance(value, list):
            if key not in _IDENTIFIER_FIELDS:
                raise ValueError(f"config value for '{key}' must be a scalar")
            for item in value:
                if not isinstance(item, str) or not item.islower() or not all(
                    c.isalnum() or c == "-" for c in item
                ) or not 1 <= len(item) <= 63:
                    raise ValueError(
                        f"config '{key}' entries must be lowercase identifiers (a-z, 0-9, -)"
                    )
        elif value is not None and not isinstance(value, (str, int, float, bool)):
            raise ValueError(f"config value for '{key}' has an unsupported type")


def validate_profile_config(module: ScanModule, config: Any) -> dict[str, Any]:
    """Return the normalised configuration for `module` or raise ValueError
    with a client-safe message."""
    _check_shape(config)
    schema = CONFIG_SCHEMAS.get(module)
    if schema is None:  # retired module (public/private cloud)
        raise ValueError(f"invalid config: module '{module.value}' is no longer supported")
    try:
        return schema.model_validate(config).model_dump()
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(p) for p in first["loc"]) or "config"
        raise ValueError(f"invalid config: {location}: {first['msg']}") from None


class ScanProfileResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    key: str
    name: str
    description: str | None
    module: ScanModule
    scanner_adapter: str
    # Whether an adapter exists in this build; a profile alone proves nothing.
    adapter_implemented: bool
    supported_asset_types: list[AssetType]
    config: dict[str, Any]
    is_enabled: bool
    created_at: datetime
    updated_at: datetime
