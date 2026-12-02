"""SBOM VEX module definition (Phase 2B).

Enabled only when FEATURE_SBOM_ENABLED, FEATURE_SBOM_VULNERABILITIES_ENABLED and FEATURE_SBOM_VEX_ENABLED are
all true (each defaults to false). A disabled module imports no route code and adds nothing to the API or its
OpenAPI document. Requires migration a4c6e8f0b2d1 (and the Phase 2A migrations before it).
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from app.modules import FeatureModule

if TYPE_CHECKING:
    from fastapi import APIRouter

    from app.core.config import Settings


def _enabled(settings: "Settings") -> bool:
    return (bool(settings.feature_sbom_enabled) and bool(settings.feature_sbom_vulnerabilities_enabled)
            and bool(settings.feature_sbom_vex_enabled))


def _load_routers() -> "tuple[APIRouter, ...]":
    from app.modules.sbom_vex.routes import router
    return (router,)


MODULE = FeatureModule(
    key="sbom-vex",
    name="SBOM VEX and Vulnerability Decisions",
    description="VEX documents (CycloneDX VEX, OpenVEX), reconciliation with SBOM vulnerability analysis and analyst decisions",
    version="0.1.0",
    is_enabled=_enabled,
    load_routers=_load_routers,
)
