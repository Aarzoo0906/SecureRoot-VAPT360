"""Common base for import adapters."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, ClassVar

from app.scanners.base import AdapterCapabilities, ScannerAdapter
from app.scanners.errors import AdapterUnavailable
from app.scanners.schemas import ExecutionRequest, NormalizedFinding, RawOutput, ScanTarget


@dataclass
class ImportOutcome:
    findings: list[NormalizedFinding]
    metadata: dict[str, Any] = field(default_factory=dict)


class ImportAdapter(ScannerAdapter):
    """`execute` is refused: an import adapter never runs anything and is
    never queued to a worker. The import service calls `parse_import`."""

    capabilities: ClassVar[AdapterCapabilities]
    # Accepted upload content types for this format.
    content_types: ClassVar[frozenset[str]]

    def execute(self, request: ExecutionRequest) -> RawOutput:
        raise AdapterUnavailable(f"{self.capabilities.scanner_id} imports reports; it cannot be queued as a scan")

    def parse(self, raw: RawOutput, request: ExecutionRequest) -> list[NormalizedFinding]:
        raise AdapterUnavailable(f"{self.capabilities.scanner_id} imports reports; use the import endpoint")

    def parse_import(self, content: bytes, target: ScanTarget, *,
                     excluded: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> ImportOutcome:
        raise NotImplementedError
