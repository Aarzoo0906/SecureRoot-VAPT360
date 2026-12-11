"""SBOM parser engine (Phase 1, checkpoint 3A).

Supported (implemented and tested): CycloneDX 1.4 / 1.5 / 1.6 in JSON and
XML; SPDX 2.2 / 2.3 in JSON and tag-value. Everything else is refused with
an `unsupported` result naming what was found.
"""
from app.modules.sbom.parsers.engine import parse_sbom
from app.modules.sbom.parsers.registry import registry

__all__ = ["parse_sbom", "registry"]
