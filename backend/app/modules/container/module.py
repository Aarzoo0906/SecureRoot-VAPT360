"""Container image scanning module definition (Phase 3).

Enabled only when FEATURE_CONTAINER_SCANNING_ENABLED, FEATURE_SBOM_ENABLED and FEATURE_SBOM_VULNERABILITIES_ENABLED
are all true (each defaults to false): image SBOMs are imported by SBOM Management and analysed by SBOM vulnerability
analysis. A disabled module mounts no routes. Requires migration e5a7c9b1d3f4. VEX (Phase 2B) is used when its own
module is enabled.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from app.modules import FeatureModule

if TYPE_CHECKING:
    from fastapi import APIRouter

    from app.core.config import Settings


def _enabled(settings: "Settings") -> bool:
    return (bool(settings.feature_sbom_enabled) and bool(settings.feature_sbom_vulnerabilities_enabled)
            and bool(settings.feature_container_scanning_enabled))


def _load_routers() -> "tuple[APIRouter, ...]":
    from app.modules.container.routes import router
    return (router,)


MODULE = FeatureModule(
    key="container-scanning",
    name="Container Image Scanning",
    description="Container image inventory, registry integration, image SBOMs and image vulnerability analysis",
    version="0.1.0",
    is_enabled=_enabled,
    load_routers=_load_routers,
)
