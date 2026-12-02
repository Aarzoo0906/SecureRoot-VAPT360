"""SBOM Management module definition.

* Checkpoint 2: data model (app/models/sbom.py, migration a7c9e2f4b6d8).
* Checkpoint 3A: parser engine (parsers/, normalization/, validation/).
* Checkpoint 3B: upload, ingestion and read API (routes.py, service.py).

The routes are loaded only while FEATURE_SBOM_ENABLED=true (default false);
a disabled module imports no route code and adds nothing to the API. The
migration must be applied to a database before the module is enabled
against it.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from app.modules import FeatureModule

if TYPE_CHECKING:
    from fastapi import APIRouter

    from app.core.config import Settings


def _enabled(settings: "Settings") -> bool:
    return bool(settings.feature_sbom_enabled)


def _load_routers() -> "tuple[APIRouter, ...]":
    from app.modules.sbom.routes import router
    return (router,)


MODULE = FeatureModule(
    key="sbom",
    name="SBOM Management",
    description="Software Bill of Materials management and ingestion",
    # Pre-release until the UI is delivered.
    version="0.1.0",
    is_enabled=_enabled,
    load_routers=_load_routers,
)
