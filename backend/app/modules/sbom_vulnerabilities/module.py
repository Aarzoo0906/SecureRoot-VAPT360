"""SBOM Vulnerability Analysis module definition (Phase 2A, checkpoint 2A.4).

Enabled only when BOTH FEATURE_SBOM_ENABLED and
FEATURE_SBOM_VULNERABILITIES_ENABLED are true (both default false). A
disabled module imports no route code and adds nothing to the API or its
OpenAPI document; Phase 1 SBOM behaviour is unchanged either way.
Requires migrations c8e1a3f5b7d9 and e3b5d7f9a1c4 and an imported catalogue.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from app.modules import FeatureModule

if TYPE_CHECKING:
    from fastapi import APIRouter

    from app.core.config import Settings


def _enabled(settings: "Settings") -> bool:
    return bool(settings.feature_sbom_enabled) and bool(settings.feature_sbom_vulnerabilities_enabled)


def _load_routers() -> "tuple[APIRouter, ...]":
    from app.modules.sbom_vulnerabilities.routes import router
    return (router,)


MODULE = FeatureModule(
    key="sbom-vulnerabilities",
    name="SBOM Vulnerability Analysis",
    description="Project-level matching of SBOM components against the offline OSV / NVD catalogue",
    version="0.1.0",
    is_enabled=_enabled,
    load_routers=_load_routers,
)
