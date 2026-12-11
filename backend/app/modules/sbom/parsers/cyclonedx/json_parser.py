"""CycloneDX JSON (1.4, 1.5, 1.6).

The document has already been loaded by the hardened JSON loader and
identified by the detector; JSON is CycloneDX's native shape, so this step
only checks the top level and hands it to the shared CycloneDX mapper.
"""
from __future__ import annotations

from typing import Any

from app.modules.sbom.normalization.models import CanonicalSbom
from app.modules.sbom.parsers.base import MappingContext
from app.modules.sbom.parsers.cyclonedx.mapper import map_cyclonedx
from app.modules.sbom.validation.errors import SbomParseError


def parse(payload: Any, ctx: MappingContext) -> CanonicalSbom:
    if not isinstance(payload, dict):
        raise SbomParseError("malformed_document", "a CycloneDX JSON document must be an object")
    return map_cyclonedx(payload, ctx)
