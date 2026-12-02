"""SPDX JSON (2.2, 2.3).

Loaded by the hardened JSON loader and identified by the detector; JSON is
SPDX's reference shape for the mapper, so this step only checks the top
level and hands it over.
"""
from __future__ import annotations

from typing import Any

from app.modules.sbom.normalization.models import CanonicalSbom
from app.modules.sbom.parsers.base import MappingContext
from app.modules.sbom.parsers.spdx.mapper import map_spdx
from app.modules.sbom.validation.errors import SbomParseError


def parse(payload: Any, ctx: MappingContext) -> CanonicalSbom:
    if not isinstance(payload, dict):
        raise SbomParseError("malformed_document", "an SPDX JSON document must be an object")
    return map_spdx(payload, ctx)
