"""Central adapter registry.

`ScanProfile.scanner_adapter` must be a key of the default registry. The
registry never maps an unknown id to anything, and a registered adapter is
not an implemented one: `capabilities.implemented` says which.
"""
from collections.abc import Iterator

from app.models.enums import AssetType, ScanModule
from app.scanners.base import AdapterCapabilities, PlannedAdapter, ScannerAdapter
from app.scanners.schemas import ExecutionMode


class UnknownAdapter(LookupError):
    def __init__(self, scanner_id: str) -> None:
        super().__init__(f"unknown scanner adapter '{scanner_id}'")
        self.scanner_id = scanner_id


class DuplicateAdapter(ValueError):
    def __init__(self, scanner_id: str) -> None:
        super().__init__(f"scanner adapter '{scanner_id}' is already registered")
        self.scanner_id = scanner_id


class AdapterRegistry:
    def __init__(self) -> None:
        self._adapters: dict[str, ScannerAdapter] = {}

    def register(self, adapter: ScannerAdapter) -> ScannerAdapter:
        scanner_id = adapter.capabilities.scanner_id
        if scanner_id in self._adapters:
            raise DuplicateAdapter(scanner_id)
        self._adapters[scanner_id] = adapter
        return adapter

    def get(self, scanner_id: str) -> ScannerAdapter:
        try:
            return self._adapters[scanner_id]
        except KeyError:
            raise UnknownAdapter(scanner_id) from None

    def capabilities(self, scanner_id: str) -> AdapterCapabilities:
        return self.get(scanner_id).capabilities

    def is_registered(self, scanner_id: str) -> bool:
        return scanner_id in self._adapters

    def is_implemented(self, scanner_id: str) -> bool:
        return self.capabilities(scanner_id).implemented

    def __contains__(self, scanner_id: object) -> bool:
        return isinstance(scanner_id, str) and scanner_id in self._adapters

    def __iter__(self) -> Iterator[str]:
        return iter(sorted(self._adapters))

    def __len__(self) -> int:
        return len(self._adapters)

    def list_capabilities(
        self, *, module: ScanModule | None = None, implemented: bool | None = None
    ) -> list[AdapterCapabilities]:
        items = [a.capabilities for a in self._adapters.values()]
        if module is not None:
            items = [c for c in items if c.module is module]
        if implemented is not None:
            items = [c for c in items if c.implemented is implemented]
        return sorted(items, key=lambda c: c.scanner_id)

    def supported_modules(self) -> set[ScanModule]:
        return {a.capabilities.module for a in self._adapters.values()}


def _planned(scanner_id: str, name: str, module: ScanModule, types: set[AssetType],
             mode: ExecutionMode, description: str, version: str | None = None) -> PlannedAdapter:
    return PlannedAdapter(AdapterCapabilities(
        scanner_id=scanner_id, display_name=name, module=module, asset_types=frozenset(types),
        execution_mode=mode, implemented=False, description=description, version_constraint=version,
    ))


def build_default_registry() -> AdapterRegistry:
    """Every tool on the roadmap, registered as *planned*. The mock adapter is
    the only implemented one and is synthetic."""
    from app.scanners.mobile.mobsf import MobsfStaticAdapter
    from app.scanners.imports.greenbone import GreenboneImportAdapter
    from app.scanners.mock import MockAdapter
    from app.scanners.network.nmap import NmapAdapter
    from app.scanners.api.nuclei import NucleiAdapter
    from app.scanners.api.openapi_checks import OpenApiChecksAdapter
    from app.scanners.web.zap_baseline import ZapBaselineAdapter
    from app.scanners.container.syft_image import SyftImageAdapter

    reg = AdapterRegistry()
    reg.register(ZapBaselineAdapter())  # Day 12: passive baseline via the internal ZAP daemon
    reg.register(NucleiAdapter())  # Day 13: allowlisted baseline templates via the egress proxy
    reg.register(OpenApiChecksAdapter())  # Day 23: offline checks over the imported specification; no network
    reg.register(MobsfStaticAdapter())  # Day 2 (final sprint): APK static analysis via the isolated MobSF service
    reg.register(NmapAdapter())  # Day 11: the first real adapter
    reg.register(SyftImageAdapter())  # Phase 3: container image SBOM (pull by verified digest, Syft offline)
    # Report import (nothing executed; import endpoint only, never queued).
    # Public/private cloud (Prowler, Kubescape, VMware) were removed from the
    # product on 2026-11-23: exactly four categories remain (web, api, mobile, network).
    reg.register(GreenboneImportAdapter())
    reg.register(MockAdapter())
    return reg


registry: AdapterRegistry = build_default_registry()
