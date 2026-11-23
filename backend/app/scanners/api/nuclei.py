"""Nuclei adapter (`nuclei-api`): restricted, allowlisted template checks.

Safety model
------------
Nuclei runs whatever templates it is given, so the only question that
matters is *who chooses the templates*. Here nobody at the API does:
`NucleiScanConfig.template_set` is a closed enum, `TEMPLATE_ALLOWLIST` maps
each value to concrete, reviewed files vendored in
`backend/scanner-templates/nuclei` (nuclei-templates v10.5.1, byte-exact,
SHA-256 manifest, upstream signatures intact), and `build_arguments` emits
`-t <templates_dir>/<file>` only for those files. There is no field for a
tag, a template id, a path, a header, a credential or an extra flag, and the
target comes from the backend's `ScanTarget`, never from the config.

The argv is fixed in shape; a user can influence two numbers (rate and
per-request timeout) inside hard bounds. One template set is selectable.
Every flag was verified against `nuclei -h` of the pinned v3.11.1 binary.

Egress is fail-closed: the adapter refuses to run without a configured
scanner egress proxy and always passes it with `-proxy`. The worker has no
other route out, so there is nothing to fall back to.
"""
from __future__ import annotations

import ipaddress
import posixpath
import re
import threading
from pathlib import PurePosixPath
from typing import Any, ClassVar, Literal
from urllib.parse import urlsplit

from pydantic import Field, ValidationError

from app.core.config import get_settings
from app.models.enums import AssetType, ScanModule
from app.scanners.api.nuclei_results import MAX_JSONL_BYTES, ParseStats, parse_nuclei_jsonl
from app.scanners.base import AdapterCapabilities, ScannerAdapter
from app.scanners.errors import (
    AdapterUnavailable,
    ExecutionTimeout,
    InvalidConfiguration,
    ScannerExecutionFailure,
    UnsupportedTarget,
)
from app.scanners.schemas import ExecutionMode, ExecutionRequest, NormalizedFinding, RawOutput, ScanTarget
from app.scanners.web.zap_results import origin_of
from app.schemas.asset import _http_url
from app.schemas.scan_profile import _BaseConfig, _check_shape
from app.workers.execution import (
    ExecutableAllowlist,
    ExecutionLimits,
    ExecutionPolicyError,
    ProcessRunner,
    validate_arguments,
)

EXECUTABLE_NAME = "nuclei"
NUCLEI_VERSION = "3.11.1"            # pinned in Dockerfile.worker, checksum-verified
TEMPLATES_RELEASE = "v10.5.1"        # nuclei-templates tag the vendored files come from
# Hard ceiling on one run regardless of the profile's max_duration_minutes
# (the seeded profile says 60; a baseline of seven templates needs seconds).
NUCLEI_MAX_RUNTIME_SECONDS = 15 * 60

TemplateSet = Literal["baseline-headers"]

# Concrete template files, relative to the read-only templates directory in
# the worker image. Each file was read in full at the pinned tag before being
# vendored; see backend/scanner-templates/nuclei/README.md for the review.
TEMPLATE_ALLOWLIST: dict[str, tuple[str, ...]] = {
    "baseline-headers": (
        # 1 GET, same-host redirects only: which security headers are absent.
        "http/misconfiguration/http-missing-security-headers.yaml",
        # 1 GET: fingerprints server/framework from headers and body.
        "http/technologies/tech-detect.yaml",
        # 1 OPTIONS: reports the Allow header.
        "http/miscellaneous/options-method.yaml",
    ),
}

# Vetted and vendored, but not selectable. Verified with the pinned binary:
# Nuclei's `ssl` protocol dials the target directly and ignores `-proxy`. The
# worker has no direct route, so these would always return nothing, and an
# empty result that looks "clean" is worse than no check. They stay here until
# there is an egress path for raw TLS that enforces the same destination policy.
DISABLED_TEMPLATE_SETS: dict[str, tuple[str, ...]] = {
    "tls-baseline": (
        "ssl/tls-version.yaml",          # 4 handshakes: negotiated versions
        "ssl/expired-ssl.yaml",          # 1 handshake: certificate validity
        "ssl/self-signed-ssl.yaml",      # 1 handshake: self-signed chain
        "ssl/weak-cipher-suites.yaml",   # 4 handshakes: weak cipher offers
    ),
}

# Never emitted, and asserted absent by tests: anything that attacks, fuzzes,
# calls back, runs a browser, updates templates or widens template selection.
FORBIDDEN_FLAGS = frozenset({
    "-tags", "-etags", "-id", "-eid", "-w", "-workflows", "-as", "-automatic-scan",
    "-fuzz", "-dast", "-headless", "-interactsh-server", "-iserver", "-itoken",
    "-update", "-ut", "-update-templates", "-tl", "-code", "-H", "-header",
    "-ztls", "-sa", "-system-resolvers", "-passive", "-ai", "-list", "-l",
    "-resume", "-irr", "-include-rr", "-V", "-var", "-secret-file", "-sf",
})

_PRIVATE_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home", ".arpa", ".corp", ".intranet")
_PRIVATE_NAMES = frozenset({"localhost", "localhost.localdomain"})
_PROXY_URL = re.compile(r"^http://[a-z0-9][a-z0-9.-]{0,62}:\d{2,5}$")


class NucleiScanConfig(_BaseConfig):
    """Closed schema for the `nuclei-api` adapter.

    Compatible with the seeded `api-passive` profile (`mode`, `spec_source`,
    `max_requests_per_second`, `max_duration_minutes` keep their names), but
    `mode` admits only "passive": the generic `ApiScanConfig` also allows
    "active", which Nuclei refuses. `max_duration_minutes` keeps the project's
    60-minute ceiling so the seed stays valid without a migration; the adapter
    additionally caps a run at NUCLEI_MAX_RUNTIME_SECONDS."""

    max_duration_minutes: int = Field(default=10, ge=5, le=60)
    mode: Literal["passive"] = "passive"
    # Informational; never a path or URL supplied here.
    spec_source: Literal["asset_attribute", "none"] = "asset_attribute"
    template_set: TemplateSet = "baseline-headers"
    max_requests_per_second: int = Field(default=2, ge=1, le=5)
    request_timeout_seconds: int = Field(default=5, ge=1, le=10)
    max_findings: int = Field(default=100, ge=1, le=500)


def validate_nuclei_config(config: dict[str, Any]) -> dict[str, Any]:
    """Shape and secret-key rules first (shared with every adapter), then the
    closed schema. Returns the normalised dict or raises InvalidConfiguration."""
    try:
        _check_shape(config)
        return NucleiScanConfig.model_validate(config).model_dump()
    except ValueError as exc:
        if not isinstance(exc, ValidationError):
            raise InvalidConfiguration(f"invalid nuclei config: {exc}") from None
        first = exc.errors()[0]
        loc = ".".join(str(p) for p in first["loc"]) or "config"
        raise InvalidConfiguration(f"invalid nuclei config: {loc}: {first['msg']}") from None


def reject_private_host(host: str, *, switch_name: str = "SCANNER_ALLOW_PRIVATE_TARGETS") -> None:
    """Same policy as the ZAP adapter: no loopback, private, link-local,
    reserved or internal-looking destinations unless the operator opts in."""
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        # is_global is the allowlist form: it also excludes 100.64.0.0/10 (CGNAT)
        # and other special-purpose ranges that is_private does not cover.
        if getattr(ip, "ipv4_mapped", None) is not None:
            ip = ip.ipv4_mapped
        if (not ip.is_global or ip.is_multicast) and not _in_lab_network(ip):
            raise UnsupportedTarget(f"private, loopback or reserved IP targets are not permitted ({switch_name})")
        return
    if host in _PRIVATE_NAMES or host.endswith(_PRIVATE_SUFFIXES) or "." not in host:
        raise UnsupportedTarget(f"internal or single-label hostnames are not permitted ({switch_name})")


def approved_target_url(target: ScanTarget, *, allow_private: bool = False) -> str:
    """The only source of `-u`: a ScanTarget built by the backend from an
    approved `api` asset. Re-validated here, never trusted blindly. No network
    request is made."""
    if target.asset_type is not AssetType.API:
        raise UnsupportedTarget(f"nuclei-api does not support asset type '{target.asset_type.value}'")
    try:
        url = _http_url(target.target, what="api target")
    except ValueError as exc:
        raise UnsupportedTarget(f"target is not a valid API URL: {exc}") from None
    parts = urlsplit(url)
    if parts.port is not None and not 1 <= parts.port <= 65535:
        raise UnsupportedTarget("target port is out of range")
    if not allow_private:
        reject_private_host((parts.hostname or "").lower())
    return url


def template_paths(template_set: str, templates_dir: str) -> list[str]:
    """Absolute, normalised paths for one allowlisted set. The directory must
    be absolute and every result must stay inside it."""
    if template_set not in TEMPLATE_ALLOWLIST:
        raise InvalidConfiguration(f"unknown template_set '{template_set}'")
    base = PurePosixPath(templates_dir)
    if not base.is_absolute() or ".." in base.parts:
        raise InvalidConfiguration("templates_dir must be an absolute path without '..'")
    paths: list[str] = []
    for name in TEMPLATE_ALLOWLIST[template_set]:
        full = posixpath.normpath(str(base / name))
        if not full.startswith(str(base) + "/") or not full.endswith(".yaml"):
            raise InvalidConfiguration(f"template path escapes the templates directory: {name}")
        paths.append(full)
    return paths


def build_arguments(config: dict[str, Any], target: ScanTarget, templates_dir: str, *,
                    proxy_url: str | None = None, allow_private: bool = False) -> list[str]:
    """Fixed-shape argv for the nuclei CLI. Only two numbers and the template
    set vary, all bounded by the schema; everything else is literal.

    `proxy_url` comes from server settings (never from the API). When given it
    is always emitted; the adapter refuses to run without one."""
    cfg = validate_nuclei_config(config)
    url = approved_target_url(target, allow_private=allow_private)
    args: list[str] = [
        "-silent",
        "-jsonl",
        "-omit-raw",                    # no request/response pairs in the output
        "-duc",                         # disable update check: templates never change at runtime
        "-nc",                          # no colour codes
        "-no-stdin",
        "-no-interactsh",               # no out-of-band callbacks
        "-disable-unsigned-templates",  # a modified template file refuses to run
    ]
    # Not emitted: -restrict-local-network-access. Verified with the pinned
    # binary: with it, Nuclei sends nothing through a proxy that lives on a
    # private (Docker) address and still exits 0 with no output. Private
    # destinations are refused by `approved_target_url` above and, for every
    # request and redirect, by the egress proxy's destination policy.
    args += [
        "-retries", "0",
        "-c", "1",                      # one template at a time
        "-bulk-size", "1",              # one host at a time
        "-rate-limit", str(cfg["max_requests_per_second"]),
        "-timeout", str(cfg["request_timeout_seconds"]),
    ]
    if proxy_url is not None:
        if not _PROXY_URL.match(proxy_url):
            raise InvalidConfiguration("scanner egress proxy must look like http://host:port")
        args += ["-proxy", proxy_url]
    for path in template_paths(cfg["template_set"], templates_dir):
        args += ["-t", path]
    args += ["-u", url]
    forbidden = FORBIDDEN_FLAGS & set(args)
    if forbidden:  # defence in depth; the builder never adds these
        raise InvalidConfiguration(f"forbidden flag in argv: {sorted(forbidden)}")
    return validate_arguments(args)


class NucleiAdapter(ScannerAdapter):
    capabilities: ClassVar[AdapterCapabilities] = AdapterCapabilities(
        scanner_id="nuclei-api",
        display_name="Nuclei (allowlisted baseline templates)",
        module=ScanModule.API,
        asset_types=frozenset({AssetType.API}),
        execution_mode=ExecutionMode.SUBPROCESS,
        implemented=True,
        version_constraint=">=3.0",
        description="Runs a fixed, reviewed set of low-impact Nuclei templates against an approved API base URL through the scanner egress proxy.",
    )

    def __init__(self, runner: ProcessRunner | None = None, *, templates_dir: str | None = None,
                 proxy_url: str | None = None) -> None:
        self._runner = runner
        self._templates_dir = templates_dir
        self._proxy_url = proxy_url
        self._local = threading.local()

    # ---- configuration / target ---------------------------------------------
    def validate_config(self, config: dict[str, Any]) -> dict[str, Any]:
        return validate_nuclei_config(config)

    def check_target(self, target: ScanTarget) -> None:
        approved_target_url(target, allow_private=get_settings().scanner_allow_private_targets)

    # ---- request preparation --------------------------------------------------
    def prepare(self, job_id, target: ScanTarget, config: dict[str, Any]) -> ExecutionRequest:
        from datetime import UTC, datetime

        settings = get_settings()
        cfg = self.validate_config(config)
        self.check_target(target)
        proxy_url = self._proxy_url or settings.scanner_egress_proxy_url
        if not proxy_url:
            # Fail closed: nuclei is never started without the egress proxy.
            raise AdapterUnavailable("scanner egress proxy is not configured (SCANNER_EGRESS_PROXY_URL); nuclei will not run without it")
        arguments = build_arguments(
            cfg, target, self._templates_dir or settings.nuclei_templates_dir,
            proxy_url=proxy_url, allow_private=settings.scanner_allow_private_targets,
        )
        return ExecutionRequest(
            job_id=job_id,
            scanner_id=self.capabilities.scanner_id,
            module=self.capabilities.module,
            target=target,
            config=cfg,
            execution_mode=self.capabilities.execution_mode,
            arguments=arguments,
            timeout_seconds=min(int(cfg["max_duration_minutes"]) * 60, NUCLEI_MAX_RUNTIME_SECONDS),
            prepared_at=datetime.now(UTC),
        )

    # ---- execution --------------------------------------------------------------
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
                    timeout_seconds=min(settings.execution_max_duration_seconds, NUCLEI_MAX_RUNTIME_SECONDS),
                    stdout_limit_bytes=min(settings.execution_stdout_limit_bytes, MAX_JSONL_BYTES),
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
            raise AdapterUnavailable(f"nuclei cannot be executed: {exc}") from None
        if result.timed_out:
            raise ExecutionTimeout(f"nuclei exceeded {limits.timeout_seconds}s and was terminated")
        if result.exit_code != 0:
            first_err = (result.stderr.strip().splitlines() or ["no error output"])[0]
            raise ScannerExecutionFailure(f"nuclei exited with status {result.exit_code}: {first_err}")
        return RawOutput(format="jsonl", content=result.stdout, scanner_version=NUCLEI_VERSION,
                         truncated=result.stdout_truncated)

    # ---- parsing ----------------------------------------------------------------
    def parse(self, raw: RawOutput, request: ExecutionRequest) -> list[NormalizedFinding]:
        origin = origin_of(request.target.target)
        if origin is None:
            raise UnsupportedTarget("target has no http(s) origin")
        findings, stats = parse_nuclei_jsonl(
            raw.content, asset_id=request.target.asset_id, job_id=request.job_id, target_origin=origin,
            max_findings=int(request.config.get("max_findings", 100)), truncated=raw.truncated,
        )
        self._local.stats = stats
        self._local.template_set = request.config.get("template_set")
        return findings

    def run(self, job_id, target: ScanTarget, config: dict[str, Any]):
        self._local.stats = None
        self._local.template_set = None
        try:
            return super().run(job_id, target, config)
        finally:
            self._local.stats = None
            self._local.template_set = None

    def run_metadata(self, raw: RawOutput, findings: list[NormalizedFinding]) -> dict[str, Any]:
        meta = super().run_metadata(raw, findings)
        meta.update({"nuclei_version": NUCLEI_VERSION, "templates_release": TEMPLATES_RELEASE,
                     "template_set": getattr(self._local, "template_set", None), "via_egress_proxy": True})
        stats: ParseStats | None = getattr(self._local, "stats", None)
        if stats is not None:
            meta.update(stats.as_metadata())
            # Nuclei exits 0 with no output both when nothing matched and when
            # the target never answered (or the proxy refused it). Zero records
            # is therefore "nothing observed", not proof the target is clean.
            meta["target_response_observed"] = stats.records_valid > 0
        return meta


def _in_lab_network(ip) -> bool:
    """Day 2 lab: a private IP literal is acceptable only inside one of the
    operator's SCANNER_LAB_NETWORKS (never loopback/link-local/multicast; see
    app/core/netpolicy.py). Empty setting -> always False."""
    from app.core.netpolicy import address_allowed, parse_lab_networks

    lab = parse_lab_networks(get_settings().scanner_lab_networks)
    return bool(lab) and address_allowed(ip, lab)
