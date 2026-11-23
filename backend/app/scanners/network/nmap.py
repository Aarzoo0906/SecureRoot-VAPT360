"""Nmap network-discovery adapter.

How it talks to Nmap: it never links to it. It asks `ProcessRunner` to
start the allowlisted `nmap` executable with an argv list built here from
a closed configuration, reads the bounded XML the process writes to stdout
(`-oX -`), and parses that with `nmap_xml`. Nothing from the API reaches
the command line except the already-validated target string.

Scan policy (deliberately narrow):
* TCP connect scan only (`-sT`): no raw sockets, so the worker keeps
  `cap_drop: ALL`. No SYN/FIN/Xmas/idle scans, no decoys, no spoofing,
  no fragmentation, no scripts (`--script` is never emitted).
* Ports: a top-100 / top-1000 list, or an explicit comma/range list of at
  most 1024 ports. Never `-p-`.
* Timing: `-T2` (polite) or `-T3` (normal), plus a rate cap.
* Service detection only when the profile enables it, at light intensity.
* Network ranges are capped (IPv4 /24, IPv6 /120).
"""
import ipaddress
import re
import socket
import threading
from collections.abc import Callable
from typing import Any, ClassVar, Literal

from pydantic import Field, ValidationError, model_validator

from app.core.config import get_settings
from app.core.netpolicy import address_allowed, network_allowed, parse_lab_networks
from app.models.enums import AssetType, ScanModule
from app.scanners.base import AdapterCapabilities, ScannerAdapter
from app.scanners.errors import (
    AdapterUnavailable,
    ExecutionTimeout,
    InvalidConfiguration,
    ScannerExecutionFailure,
    TargetUnreachable,
    UnsupportedTarget,
)
from app.scanners.inventory import NetworkInventory
from app.scanners.network.nmap_xml import MAX_XML_BYTES, parse_nmap_xml
from app.scanners.schemas import (
    Confidence,
    ExecutionMode,
    ExecutionRequest,
    NormalizedFinding,
    RawOutput,
    ScanTarget,
)
from app.schemas.asset import _domain, _ip_address, _network_range
from app.schemas.scan_profile import _BaseConfig, _check_shape
from app.workers.execution import ExecutableAllowlist, ExecutionLimits, ExecutionPolicyError, ProcessRunner

EXECUTABLE_NAME = "nmap"
MAX_EXPLICIT_PORTS = 1024
MAX_IPV4_PREFIX = 24     # at most 256 addresses
MAX_IPV6_PREFIX = 120
_PORT_SPEC = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
_VERSION = re.compile(r'<nmaprun[^>]*\bversion="([^"]{1,30})"')

# Fixed per-timing rate caps; never user-controlled.
RATE_LIMITS = {"polite": "50", "normal": "200"}

# A hostname is resolved once by the platform and Nmap scans the checked
# addresses (with -n it never resolves anything itself), so a name cannot be
# re-resolved to an internal address between the policy check and the scan.
MAX_RESOLVED_ADDRESSES = 8
Resolver = Callable[[str], list[str]]


def system_resolver(host: str) -> list[str]:
    return [info[4][0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]


def lab_networks():
    return parse_lab_networks(get_settings().scanner_lab_networks)


class NmapScanConfig(_BaseConfig):
    """Closed schema. `port_set="all"` from the generic network schema is
    intentionally absent: unrestricted port scanning is not offered."""

    port_set: Literal["top-100", "top-1000", "custom"] = "top-100"
    # Only read when port_set == "custom": "22,80,443,8000-8010".
    ports: str | None = Field(default=None, max_length=512)
    timing: Literal["polite", "normal"] = "polite"
    host_discovery: bool = True
    service_detection: bool = False

    @model_validator(mode="after")
    def _ports_consistent(self) -> "NmapScanConfig":
        if self.port_set == "custom":
            if not self.ports:
                raise ValueError("ports is required when port_set is custom")
            self.ports = normalise_port_spec(self.ports)
        elif self.ports is not None:
            raise ValueError("ports may only be set when port_set is custom")
        return self


def normalise_port_spec(spec: str) -> str:
    """Validate '22,80,443,8000-8010' and return it de-duplicated, sorted,
    with at most MAX_EXPLICIT_PORTS ports."""
    spec = spec.replace(" ", "")
    if not _PORT_SPEC.match(spec):
        raise ValueError("ports must be comma-separated numbers or ranges, e.g. 22,80,8000-8010")
    ports: set[int] = set()
    for part in spec.split(","):
        low, _, high = part.partition("-")
        lo, hi = int(low), int(high) if high else int(low)
        if not (1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi):
            raise ValueError(f"invalid port or range '{part}'")
        ports.update(range(lo, hi + 1))
        if len(ports) > MAX_EXPLICIT_PORTS:
            raise ValueError(f"at most {MAX_EXPLICIT_PORTS} ports may be requested")
    out, start, prev = [], None, None
    for p in sorted(ports):
        if start is None:
            start = prev = p
        elif p == prev + 1:
            prev = p
        else:
            out.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = p
    out.append(f"{start}-{prev}" if start != prev else str(start))
    return ",".join(out)


# Observation-derived findings. Tentative by design: an open legacy
# plaintext service is worth a reviewer's attention, not a verdict.
RISK_RULES: dict[tuple[str, int], tuple[str, str, str]] = {
    ("tcp", 21): ("Plaintext FTP service exposed", "low", "CWE-319"),
    ("tcp", 23): ("Telnet service exposed", "medium", "CWE-319"),
    ("tcp", 512): ("Legacy rexec service exposed", "medium", "CWE-319"),
    ("tcp", 513): ("Legacy rlogin service exposed", "medium", "CWE-319"),
    ("tcp", 514): ("Legacy rsh service exposed", "medium", "CWE-319"),
}


class NmapAdapter(ScannerAdapter):
    capabilities: ClassVar[AdapterCapabilities] = AdapterCapabilities(
        scanner_id="nmap-discovery",
        display_name="Nmap discovery (TCP connect)",
        module=ScanModule.NETWORK,
        asset_types=frozenset({AssetType.IP_ADDRESS, AssetType.NETWORK_RANGE, AssetType.DOMAIN, AssetType.HOST}),
        execution_mode=ExecutionMode.SUBPROCESS,
        implemented=True,
        version_constraint=">=7.80",
        description="Host discovery, open TCP ports and optional light service detection via nmap -sT -oX.",
    )

    def __init__(self, runner: ProcessRunner | None = None, resolver: Resolver | None = None) -> None:
        self._runner = runner
        self._resolver = resolver   # None: module-level system_resolver, looked up at call time
        # Inventory of the run in progress, per thread: the registry shares
        # one adapter instance, so per-run state must not live on `self`.
        self._local = threading.local()

    # ---- configuration -----------------------------------------------------
    def validate_config(self, config: dict[str, Any]) -> dict[str, Any]:
        try:
            _check_shape(config)  # shared shape/secret-key rules first
            return NmapScanConfig.model_validate(config).model_dump()
        except ValueError as exc:
            if not isinstance(exc, ValidationError):
                raise InvalidConfiguration(f"invalid nmap config: {exc}") from None
            first = exc.errors()[0]
            loc = ".".join(str(p) for p in first["loc"]) or "config"
            raise InvalidConfiguration(f"invalid nmap config: {loc}: {first['msg']}") from None

    # ---- target ------------------------------------------------------------
    def check_target(self, target: ScanTarget) -> None:
        super().check_target(target)
        try:
            if target.asset_type is AssetType.NETWORK_RANGE:
                net = ipaddress.ip_network(_network_range(target.target), strict=True)
                limit = MAX_IPV4_PREFIX if net.version == 4 else MAX_IPV6_PREFIX
                if net.prefixlen < limit:
                    raise UnsupportedTarget(f"network range larger than /{limit} is not permitted")
            elif target.asset_type is AssetType.IP_ADDRESS:
                _ip_address(target.target)
            else:  # DOMAIN / HOST: one bare hostname
                _domain(target.target)
        except ValueError as exc:
            raise UnsupportedTarget(f"target is not a valid {target.asset_type.value}: {exc}") from None
        # Destination policy (app/core/netpolicy.py): never loopback, link-local
        # or multicast; private/reserved space only inside SCANNER_LAB_NETWORKS.
        if target.asset_type is AssetType.NETWORK_RANGE and not network_allowed(target.target, lab_networks()):
            raise UnsupportedTarget("network range includes private, loopback or reserved addresses outside the configured lab networks")
        if target.asset_type is AssetType.IP_ADDRESS and not address_allowed(target.target, lab_networks()):
            raise UnsupportedTarget("private, loopback or reserved address outside the configured lab networks")

    def resolve(self, host: str) -> list[str]:
        """Resolve a hostname once and check every address against the policy."""
        try:
            addresses = list(dict.fromkeys((self._resolver or system_resolver)(host)))[:MAX_RESOLVED_ADDRESSES]
        except (OSError, UnicodeError):
            addresses = []
        if not addresses:
            raise TargetUnreachable(f"{host} could not be resolved from the worker; nothing was scanned")
        lab = lab_networks()
        if any(not address_allowed(a, lab) for a in addresses):
            raise UnsupportedTarget(f"{host} resolves to a private, loopback or reserved address outside the configured lab networks; nothing was scanned")
        return addresses

    def pinned(self, host: str, value: str) -> list[str]:
        """Addresses the worker resolved and validated against the scope
        exclusions. Re-checked here as IP literals and against the destination
        policy; never resolved again."""
        addresses: list[str] = []
        for raw in value.split(","):
            raw = raw.strip()
            if not raw:
                continue
            try:
                addresses.append(str(ipaddress.ip_address(raw)))
            except ValueError:
                raise UnsupportedTarget(f"worker-pinned address for {host} is not an IP address; nothing was scanned") from None
        addresses = list(dict.fromkeys(addresses))[:MAX_RESOLVED_ADDRESSES]
        if not addresses:
            raise TargetUnreachable(f"{host} has no validated address; nothing was scanned")
        lab = lab_networks()
        if any(not address_allowed(a, lab) for a in addresses):
            raise UnsupportedTarget(f"{host} resolves to a private, loopback or reserved address outside the configured lab networks; nothing was scanned")
        return addresses

    # ---- argv --------------------------------------------------------------
    def build_arguments(self, target: ScanTarget, config: dict[str, Any]) -> list[str]:
        args = ["-sT", "-n", f"-T{2 if config['timing'] == 'polite' else 3}", "--max-rate", RATE_LIMITS[config["timing"]]]
        if not config["host_discovery"]:
            args.append("-Pn")
        if config["port_set"] == "custom":
            args += ["-p", config["ports"]]
        else:
            args += ["--top-ports", config["port_set"].split("-")[1]]
        if config["service_detection"]:
            args += ["-sV", "--version-intensity", "2"]
        timeout = int(config["max_duration_minutes"]) * 60
        args += ["--host-timeout", f"{timeout}s", "--max-retries", "2", "-oX", "-"]
        if target.asset_type in (AssetType.DOMAIN, AssetType.HOST):
            pinned = target.attributes.get("pinned_addresses")
            # Day 2: when the worker already resolved the name and checked every
            # answer against the scope exclusions, scan exactly those addresses
            # (no second lookup that could return something else).
            args += self.pinned(target.target, str(pinned)) if pinned else self.resolve(target.target)
        else:
            args.append(target.target)
        return args

    # ---- execution ---------------------------------------------------------
    def _get_runner(self) -> ProcessRunner:
        if self._runner is None:
            settings = get_settings()
            try:
                allowlist = ExecutableAllowlist.from_setting(settings.scanner_executables)
            except ExecutionPolicyError as exc:
                raise AdapterUnavailable(f"scanner executable allowlist is invalid: {exc}") from None
            self._runner = ProcessRunner(
                allowlist,
                ExecutionLimits(
                    timeout_seconds=settings.execution_max_duration_seconds,
                    stdout_limit_bytes=min(settings.execution_stdout_limit_bytes, MAX_XML_BYTES),
                    stderr_limit_bytes=settings.execution_stderr_limit_bytes,
                    grace_seconds=settings.execution_grace_seconds,
                ),
            )
        return self._runner

    def execute(self, request: ExecutionRequest) -> RawOutput:
        runner = self._get_runner()
        limits = ExecutionLimits(
            timeout_seconds=min(request.timeout_seconds, runner.limits.timeout_seconds),
            stdout_limit_bytes=runner.limits.stdout_limit_bytes,
            stderr_limit_bytes=runner.limits.stderr_limit_bytes,
            grace_seconds=runner.limits.grace_seconds,
        )
        try:
            result = runner.run(EXECUTABLE_NAME, list(request.arguments), limits=limits)
        except ExecutionPolicyError as exc:
            # Not allowlisted / not installed / bad argv: nothing was started.
            raise AdapterUnavailable(f"nmap cannot be executed: {exc}") from None

        if result.timed_out:
            raise ExecutionTimeout(f"nmap exceeded {limits.timeout_seconds}s and was terminated")
        if result.exit_code != 0:
            first_err = (result.stderr.strip().splitlines() or ["no error output"])[0]
            raise ScannerExecutionFailure(f"nmap exited with status {result.exit_code}: {first_err}")

        match = _VERSION.search(result.stdout)
        return RawOutput(
            format="xml",
            content=result.stdout,
            scanner_version=match.group(1) if match else None,
            truncated=result.stdout_truncated,
        )

    # ---- parsing -----------------------------------------------------------
    def parse(self, raw: RawOutput, request: ExecutionRequest) -> list[NormalizedFinding]:
        inventory = parse_nmap_xml(raw.content, truncated=raw.truncated)
        if inventory.hosts_up == 0:
            # Unresolvable, unreachable or switched-off targets make Nmap exit 0
            # with no host up. That is not a clean result and must not look like one.
            raise TargetUnreachable(
                f"no target host responded ({inventory.hosts_total} scanned, 0 up); the target may be down or "
                "unreachable from the worker. Not recorded as a clean result")
        self._local.inventory = inventory
        return self.findings_from_inventory(inventory, request)

    def run(self, job_id, target: ScanTarget, config: dict[str, Any]):
        self._local.inventory = None
        try:
            result = super().run(job_id, target, config)
            inventory = self._local.inventory
            if inventory is not None and result.status.value == "succeeded":
                result.inventory = inventory
            return result
        finally:
            self._local.inventory = None

    def run_metadata(self, raw: RawOutput, findings: list[NormalizedFinding]) -> dict[str, Any]:
        meta = super().run_metadata(raw, findings)
        inventory = getattr(self._local, "inventory", None)
        if inventory is not None:
            meta.update(inventory.summary())
        return meta

    @staticmethod
    def findings_from_inventory(inventory: NetworkInventory, request: ExecutionRequest) -> list[NormalizedFinding]:
        from app.models.enums import Severity

        findings: list[NormalizedFinding] = []
        for host in inventory.hosts:
            for port in host.open_ports:
                rule = RISK_RULES.get((port.protocol, port.port))
                if rule is None:
                    continue
                title, severity, cwe = rule
                service = " ".join(filter(None, [port.service_name, port.product, port.version]))
                findings.append(NormalizedFinding(
                    title=title,
                    description=(
                        f"{port.protocol}/{port.port} is open on {host.address}"
                        f"{' (' + service + ')' if service else ''}. The protocol transmits "
                        "credentials and data without encryption. Observation derived from "
                        "network inventory; confirm the service is intentional and exposed."
                    ),
                    severity=Severity(severity),
                    severity_source="default",
                    confidence=Confidence.TENTATIVE,
                    asset_id=request.target.asset_id,
                    location=f"{host.address}:{port.port}/{port.protocol}",
                    scanner="nmap-discovery",
                    scanner_finding_id=f"exposed-{port.protocol}-{port.port}",
                    cwe_id=cwe,
                    remediation="Disable the service or replace it with an encrypted equivalent (SSH, SFTP, TLS).",
                    raw_reference=f"host[{host.address}]/port[{port.protocol}/{port.port}]",
                ))
        return findings
