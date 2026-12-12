"""Optional feature modules (Phase 1, checkpoint 1, 2026-11-27).

A feature module is a self-contained product capability (first: SBOM
Management) that is switched on by configuration and reuses the core
platform: authentication, RBAC, tenant isolation, project access, audit
logging and the database. It is NOT a plugin system:

* Registration is explicit. `build_default_registry()` lists every module by
  import, exactly like the scanner registry (app/scanners/registry.py).
  There is no filesystem discovery, no entry-point loading and no import by
  name, so nothing outside this list can ever register routes.
* Enablement is a settings flag per module (e.g. FEATURE_SBOM_ENABLED,
  default false), read once at start-up.
* Mounting is additive. `mount_enabled_modules()` is called once by
  app/api/__init__.py after every core router. With no module enabled it adds
  NOTHING: no discovery endpoint, no routes, so the API and its OpenAPI
  document are exactly what they were before modules existed.
* With at least one module enabled it adds the authenticated discovery
  endpoint `GET /api/v1/modules` (enabled modules only; key, name,
  description, version) and each enabled module's own routers.

Core code never imports a module; a module may import core code.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from fastapi import APIRouter

if TYPE_CHECKING:
    from app.core.config import Settings

_KEY = re.compile(r"^[a-z][a-z0-9-]{1,39}$")
_VERSION = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")


@dataclass(frozen=True)
class FeatureModule:
    """What the platform needs to know about a module, and nothing more."""

    key: str
    name: str
    description: str
    version: str
    # Decides enablement from the application settings (never from a request).
    is_enabled: Callable[["Settings"], bool]
    # Mounted under /api/v1 only while the module is enabled.
    routers: tuple[APIRouter, ...] = ()
    # Optional explicit loader for the module's routers, called only when the
    # module is enabled: a disabled module's route code is never imported.
    load_routers: Callable[[], tuple[APIRouter, ...]] | None = None

    def all_routers(self) -> tuple[APIRouter, ...]:
        loaded = self.load_routers() if self.load_routers is not None else ()
        if not all(isinstance(r, APIRouter) for r in loaded):
            raise TypeError(f"module {self.key!r}: load_routers must return APIRouter instances")
        return self.routers + tuple(loaded)

    def __post_init__(self) -> None:
        if not _KEY.match(self.key):
            raise ValueError(f"invalid module key {self.key!r} (lowercase letters, digits and '-')")
        if not _VERSION.match(self.version):
            raise ValueError(f"invalid version {self.version!r} for module {self.key!r} (expected MAJOR.MINOR.PATCH)")
        if not self.name.strip() or not self.description.strip():
            raise ValueError(f"module {self.key!r} needs a name and a description")
        if not all(isinstance(r, APIRouter) for r in self.routers):
            raise TypeError(f"module {self.key!r}: routers must be APIRouter instances")

    def public_info(self) -> dict[str, str]:
        """The only fields ever shown to clients (no routers, no settings)."""
        return {"key": self.key, "name": self.name, "description": self.description, "version": self.version}


class UnknownModule(LookupError):
    def __init__(self, key: str) -> None:
        super().__init__(f"unknown feature module '{key}'")
        self.key = key


class DuplicateModule(ValueError):
    def __init__(self, key: str) -> None:
        super().__init__(f"feature module '{key}' is already registered")
        self.key = key


class ModuleRegistry:
    def __init__(self) -> None:
        self._modules: dict[str, FeatureModule] = {}

    def register(self, module: FeatureModule) -> FeatureModule:
        if not isinstance(module, FeatureModule):
            raise TypeError("only FeatureModule instances can be registered")
        if module.key in self._modules:
            raise DuplicateModule(module.key)
        self._modules[module.key] = module
        return module

    def get(self, key: str) -> FeatureModule:
        try:
            return self._modules[key]
        except KeyError:
            raise UnknownModule(key) from None

    def enabled(self, settings: "Settings") -> list[FeatureModule]:
        """Enabled modules, sorted by key."""
        return [m for m in self if m.is_enabled(settings)]

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and key in self._modules

    def __iter__(self) -> Iterator[FeatureModule]:
        return iter(sorted(self._modules.values(), key=lambda m: m.key))

    def __len__(self) -> int:
        return len(self._modules)


def build_default_registry() -> ModuleRegistry:
    """Every module of the product, registered explicitly."""
    from app.modules.sbom.module import MODULE as SBOM
    from app.modules.sbom_vulnerabilities.module import MODULE as SBOM_VULNERABILITIES
    from app.modules.sbom_vex.module import MODULE as SBOM_VEX
    from app.modules.container.module import MODULE as CONTAINER
    from app.modules.ai_assistant.module import MODULE as AI_ASSISTANT
    from app.modules.notifications.module import MODULE as NOTIFICATIONS

    reg = ModuleRegistry()
    reg.register(AI_ASSISTANT)           # 2026-12-11; FEATURE_AI_ASSISTANT_ENABLED, independent of other modules
    reg.register(NOTIFICATIONS)          # 2026-12-12; FEATURE_NOTIFICATIONS_ENABLED, independent of other modules
    reg.register(SBOM)
    reg.register(SBOM_VULNERABILITIES)   # Phase 2A (2026-12-01); enabled only together with SBOM
    reg.register(SBOM_VEX)               # Phase 2B (2026-12-02); enabled only together with SBOM and vulnerabilities
    reg.register(CONTAINER)              # Phase 3 (2026-12-04); enabled only together with SBOM and vulnerabilities
    return reg


registry: ModuleRegistry = build_default_registry()


def mount_enabled_modules(router: APIRouter, settings: "Settings | None" = None,
                          modules: ModuleRegistry | None = None) -> list[FeatureModule]:
    """Include the discovery endpoint and the routers of every enabled module
    in `router`. Returns the enabled modules; with none enabled, `router` is
    left untouched."""
    if settings is None:
        from app.core.config import get_settings
        settings = get_settings()
    enabled = (registry if modules is None else modules).enabled(settings)
    if not enabled:
        return []
    from app.modules.discovery import build_discovery_router

    router.include_router(build_discovery_router(enabled))
    for module in enabled:
        for module_router in module.all_routers():
            router.include_router(module_router)
    return enabled
