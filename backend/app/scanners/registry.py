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
    from app.scanners.mock import MockAdapter

    reg = AdapterRegistry()
    reg.register(_planned(
        "zap-baseline", "OWASP ZAP baseline", ScanModule.WEB,
        {AssetType.DOMAIN, AssetType.WEB_APPLICATION}, ExecutionMode.HTTP_API,
        "Spider and passive scan through the ZAP API.", ">=2.14",
    ))
    reg.register(_planned(
        "nuclei-api", "Nuclei (API templates)", ScanModule.API, {AssetType.API},
        ExecutionMode.SUBPROCESS, "Rate-limited template checks against an API base URL.", ">=3.0",
    ))
    reg.register(_planned(
        "openapi-checks", "OpenAPI specification checks", ScanModule.API, {AssetType.API},
        ExecutionMode.IMPORT, "Static conformance checks of a provided OpenAPI document.",
    ))
    reg.register(_planned(
        "mobsf-static", "MobSF static analysis", ScanModule.MOBILE,
        {AssetType.MOBILE_APPLICATION}, ExecutionMode.HTTP_API,
        "Static analysis of a provided package through the MobSF API.", ">=3.9",
    ))
    reg.register(_planned(
        "nmap-discovery", "Nmap discovery", ScanModule.NETWORK,
        {AssetType.IP_ADDRESS, AssetType.NETWORK_RANGE, AssetType.DOMAIN, AssetType.HOST},
        ExecutionMode.SUBPROCESS, "Host discovery and port enumeration with fixed, polite options.", ">=7.90",
    ))
    reg.register(_planned(
        "greenbone-import", "Greenbone/OpenVAS report import", ScanModule.NETWORK,
        {AssetType.IP_ADDRESS, AssetType.NETWORK_RANGE, AssetType.DOMAIN, AssetType.HOST},
        ExecutionMode.IMPORT, "Imports an exported Greenbone XML report; nothing is executed.",
    ))
    reg.register(_planned(
        "prowler", "Prowler", ScanModule.PUBLIC_CLOUD, {AssetType.CLOUD_ACCOUNT},
        ExecutionMode.SUBPROCESS, "Read-only cloud posture checks.", ">=4.0",
    ))
    reg.register(_planned(
        "kubescape", "Kubescape", ScanModule.PRIVATE_CLOUD, {AssetType.KUBERNETES_CLUSTER},
        ExecutionMode.SUBPROCESS, "Read-only Kubernetes configuration review.", ">=3.0",
    ))
    reg.register(_planned(
        "private-cloud-import", "Private cloud results import", ScanModule.PRIVATE_CLOUD,
        {AssetType.KUBERNETES_CLUSTER, AssetType.CLOUD_ACCOUNT}, ExecutionMode.IMPORT,
        "Imports VMware or other private-cloud assessment exports; nothing is executed.",
    ))
    reg.register(MockAdapter())
    return reg


registry: AdapterRegistry = build_default_registry()
