"""Explicit parser registry: (format, serialization) -> parser and versions.

Nothing is discovered: every supported combination is listed here, with
exactly the specification versions that are implemented and tested. Adding
a format or version means adding a line here together with its tests.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from app.modules.sbom.normalization.models import CanonicalSbom, SbomFormat, Serialization
from app.modules.sbom.parsers.base import MappingContext
from app.modules.sbom.parsers.cyclonedx import json_parser as cyclonedx_json
from app.modules.sbom.parsers.cyclonedx import xml_parser as cyclonedx_xml
from app.modules.sbom.parsers.cyclonedx.mapper import SUPPORTED_VERSIONS as CYCLONEDX_VERSIONS
from app.modules.sbom.parsers.spdx import json_parser as spdx_json
from app.modules.sbom.parsers.spdx import tag_value_parser as spdx_tag_value
from app.modules.sbom.parsers.spdx.mapper import SUPPORTED_VERSIONS as SPDX_VERSIONS
from app.modules.sbom.validation.errors import UnsupportedDocument

_LABELS = {"cyclonedx": "CycloneDX", "spdx": "SPDX", "json": "JSON", "xml": "XML", "tag_value": "tag-value"}


@dataclass(frozen=True)
class ParserEntry:
    format: SbomFormat
    serialization: Serialization
    versions: tuple[str, ...]
    parse: Callable[[Any, MappingContext], CanonicalSbom]

    @property
    def label(self) -> str:
        return f"{_LABELS[self.format]} {_LABELS[self.serialization]}"


class ParserRegistry:
    def __init__(self) -> None:
        self._entries: dict[tuple[str, str], ParserEntry] = {}

    def register(self, entry: ParserEntry) -> None:
        key = (entry.format, entry.serialization)
        if key in self._entries:
            raise ValueError(f"parser for {entry.label} is already registered")
        self._entries[key] = entry

    def resolve(self, format_: str, serialization: str, version: str) -> ParserEntry:
        entry = self._entries.get((format_, serialization))
        name = f"{_LABELS.get(format_, format_)} {_LABELS.get(serialization, serialization)}"
        if entry is None:
            raise UnsupportedDocument("unsupported_serialization", f"{name} documents are not supported in this release")
        if version not in entry.versions:
            raise UnsupportedDocument(
                "unsupported_version",
                f"{_LABELS[format_]} {version[:20]} is not supported in this release (supported: {', '.join(entry.versions)})",
            )
        return entry

    def entries(self) -> list[ParserEntry]:
        return list(self._entries.values())


def build_default_registry() -> ParserRegistry:
    registry = ParserRegistry()
    registry.register(ParserEntry("cyclonedx", "json", CYCLONEDX_VERSIONS, cyclonedx_json.parse))
    registry.register(ParserEntry("cyclonedx", "xml", CYCLONEDX_VERSIONS, cyclonedx_xml.parse))
    registry.register(ParserEntry("spdx", "json", SPDX_VERSIONS, spdx_json.parse))
    registry.register(ParserEntry("spdx", "tag_value", SPDX_VERSIONS, spdx_tag_value.parse))
    return registry


registry = build_default_registry()
