"""OWASP ZAP baseline adapter: bounded spider plus passive scan, via the API.

What "baseline" means here (same engine as the official zap-baseline script):
1. a traditional spider, limited in depth, breadth and time, confined to the
   approved origin (`subtreeOnly`), and
2. the passive scanner, which only inspects the responses the spider already
   received. Nothing is attacked: the `ascan` component is unreachable from
   the client by construction, so an active scan cannot happen "by fallback".

Nothing runs on the worker: the ZAP daemon on its own network does the
crawling. The adapter talks JSON over HTTP, assembles one result document,
and parses it with `zap_results`.
"""
from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from typing import Any, ClassVar, Literal
from urllib.parse import urlsplit

from pydantic import Field, ValidationError

from app.core.config import get_settings
from app.models.enums import AssetType, ScanModule
from app.scanners.base import AdapterCapabilities, ScannerAdapter
from app.scanners.errors import (
    AdapterUnavailable,
    ExecutionTimeout,
    InvalidConfiguration,
    InvalidScannerOutput,
    ScannerExecutionFailure,
    UnsupportedScannerVersion,
    UnsupportedTarget,
)
from app.scanners.schemas import ExecutionMode, ExecutionRequest, NormalizedFinding, RawOutput, ScanTarget
from app.scanners.web.zap_client import ZapClient
from app.scanners.web.zap_results import ParseStats, origin_of, parse_zap_results
from app.schemas.asset import _http_url
from app.schemas.scan_profile import _BaseConfig, _check_shape

MIN_ZAP_VERSION = (2, 14)
_PRIVATE_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home", ".arpa", ".corp", ".intranet")
_PRIVATE_NAMES = frozenset({"localhost", "localhost.localdomain"})


class ZapBaselineConfig(_BaseConfig):
    """Closed schema. Only passive mode exists; the seeded `web-passive`
    profile config (mode/max_depth/follow_redirects) validates unchanged."""

    max_duration_minutes: int = Field(default=20, ge=5, le=60)
    mode: Literal["passive"] = "passive"
    max_depth: int = Field(default=3, ge=1, le=5)
    # Informational: the ZAP spider follows redirects only inside the context.
    follow_redirects: bool = True
    spider_max_minutes: int = Field(default=2, ge=1, le=10)
    spider_max_children: int = Field(default=10, ge=1, le=50)
    max_alerts: int = Field(default=500, ge=1, le=2000)


class ZapBaselineAdapter(ScannerAdapter):
    capabilities: ClassVar[AdapterCapabilities] = AdapterCapabilities(
        scanner_id="zap-baseline",
        display_name="OWASP ZAP baseline (passive)",
        module=ScanModule.WEB,
        asset_types=frozenset({AssetType.WEB_APPLICATION}),
        execution_mode=ExecutionMode.HTTP_API,
        implemented=True,
        version_constraint=">=2.14",
        description="Bounded spider and passive-only scan of an approved web application through an internal ZAP daemon.",
    )

    def __init__(self, client: ZapClient | None = None, *, poll_interval_seconds: float = 2.0) -> None:
        self._client = client
        self.poll_interval = poll_interval_seconds
        self._local = threading.local()

    # ---- configuration -----------------------------------------------------
    def validate_config(self, config: dict[str, Any]) -> dict[str, Any]:
        try:
            _check_shape(config)
            return ZapBaselineConfig.model_validate(config).model_dump()
        except ValueError as exc:
            if not isinstance(exc, ValidationError):
                raise InvalidConfiguration(f"invalid zap config: {exc}") from None
            first = exc.errors()[0]
            loc = ".".join(str(p) for p in first["loc"]) or "config"
            raise InvalidConfiguration(f"invalid zap config: {loc}: {first['msg']}") from None

    # ---- target -------------------------------------------------------------
    def check_target(self, target: ScanTarget) -> None:
        super().check_target(target)
        try:
            url = _http_url(target.target, what="web_application target")
        except ValueError as exc:
            raise UnsupportedTarget(f"target is not a valid web application URL: {exc}") from None
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.port is not None and not 1 <= parts.port <= 65535:
            raise UnsupportedTarget("target port is out of range")
        if not get_settings().zap_allow_private_targets:
            self._reject_private(host)

    @staticmethod
    def _reject_private(host: str) -> None:
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            ip = None
        if ip is not None:
            # is_global is the allowlist form: it also excludes 100.64.0.0/10 (CGNAT)
            # and other special-purpose ranges that is_private does not cover.
            if getattr(ip, "ipv4_mapped", None) is not None:
                ip = ip.ipv4_mapped
            if not ip.is_global or ip.is_multicast:
                raise UnsupportedTarget("private, loopback or reserved IP targets are not permitted (ZAP_ALLOW_PRIVATE_TARGETS)")
            return
        if host in _PRIVATE_NAMES or host.endswith(_PRIVATE_SUFFIXES) or "." not in host:
            raise UnsupportedTarget("internal or single-label hostnames are not permitted (ZAP_ALLOW_PRIVATE_TARGETS)")

    # ---- execution ----------------------------------------------------------
    def _get_client(self) -> ZapClient:
        if self._client is None:
            settings = get_settings()
            if not settings.zap_api_url or not settings.zap_api_key:
                raise AdapterUnavailable("ZAP API is not configured (ZAP_API_URL / ZAP_API_KEY)")
            self._client = ZapClient(settings.zap_api_url, settings.zap_api_key, timeout_seconds=settings.zap_api_timeout_seconds)
        return self._client

    @staticmethod
    def _scope_regex(origin: str) -> str:
        return "^" + re.escape(origin) + "(/.*)?$"

    def execute(self, request: ExecutionRequest) -> RawOutput:
        client = self._get_client()
        config = request.config
        target_url = request.target.target
        origin = origin_of(target_url)
        if origin is None:
            raise UnsupportedTarget("target has no http(s) origin")
        deadline = time.monotonic() + request.timeout_seconds
        context_name = f"vapt360-{request.job_id}"

        version = str(client.call("core", "view", "version").get("version", ""))
        if not self._version_ok(version):
            raise UnsupportedScannerVersion(f"ZAP {version or 'unknown'} is older than the supported 2.14")

        stats: dict[str, Any] = {"zap_version": version, "spider_percent": 0, "urls_found": 0}
        try:
            client.call("context", "action", "newContext", contextName=context_name)
            client.call("context", "action", "includeInContext", contextName=context_name, regex=self._scope_regex(origin))
            # Passive scanner on; spider limits from the closed config only.
            client.call("pscan", "action", "setEnabled", enabled="true")
            client.call("spider", "action", "setOptionMaxDepth", Integer=int(config["max_depth"]))
            client.call("spider", "action", "setOptionMaxChildren", Integer=int(config["spider_max_children"]))
            client.call("spider", "action", "setOptionMaxDuration", Integer=int(config["spider_max_minutes"]))

            scan_id = str(client.call("spider", "action", "scan", url=target_url, contextName=context_name, subtreeOnly="true").get("scan", ""))
            if not scan_id:
                raise InvalidScannerOutput("ZAP did not return a spider scan id")
            self._wait(lambda: int(client.call("spider", "view", "status", scanId=scan_id).get("status", 0)) >= 100,
                       deadline, on_timeout=lambda: client.call("spider", "action", "stop", scanId=scan_id), what="spider")
            stats["spider_percent"] = 100
            stats["urls_found"] = len(client.call("spider", "view", "results", scanId=scan_id).get("results", []))

            self._wait(lambda: int(client.call("pscan", "view", "recordsToScan").get("recordsToScan", 0)) == 0,
                       deadline, on_timeout=None, what="passive scan")

            count = int(config["max_alerts"])
            alerts = client.call("alert", "view", "alerts", baseurl=origin, start=0, count=count + 1).get("alerts", [])
            if not isinstance(alerts, list):
                raise InvalidScannerOutput("ZAP alerts view did not return a list")
            document = {"zap_version": version, "target_origin": origin, "alerts": alerts}
            stats["alerts_returned"] = len(alerts)
            self._local.stats = stats
            return RawOutput(format="json", content=json.dumps(document), scanner_version=version)
        finally:
            # Best effort cleanup; never masks the real outcome.
            for component, action, params in (
                ("alert", "action", {"name": "deleteAlerts", "baseurl": origin}),
                ("context", "action", {"name": "removeContext", "contextName": context_name}),
            ):
                try:
                    name = params.pop("name")
                    client.call(component, action, name, **params)
                except Exception:  # noqa: BLE001 - cleanup only
                    pass

    def _wait(self, done, deadline: float, *, on_timeout, what: str) -> None:
        while not done():
            if time.monotonic() >= deadline:
                if on_timeout is not None:
                    try:
                        on_timeout()
                    except Exception:  # noqa: BLE001
                        pass
                raise ExecutionTimeout(f"ZAP {what} did not finish within the allowed time")
            time.sleep(self.poll_interval)

    @staticmethod
    def _version_ok(version: str) -> bool:
        match = re.match(r"^(\d+)\.(\d+)", version or "")
        if not match:
            return False
        return (int(match.group(1)), int(match.group(2))) >= MIN_ZAP_VERSION

    # ---- parsing ------------------------------------------------------------
    def parse(self, raw: RawOutput, request: ExecutionRequest) -> list[NormalizedFinding]:
        findings, stats = parse_zap_results(
            raw.content, asset_id=request.target.asset_id, job_id=request.job_id,
            max_alerts=int(request.config.get("max_alerts", 500)),
        )
        self._local.parse_stats = stats
        return findings

    def run(self, job_id, target: ScanTarget, config: dict[str, Any]):
        self._local.stats = {}
        self._local.parse_stats = None
        try:
            return super().run(job_id, target, config)
        finally:
            self._local.stats = {}
            self._local.parse_stats = None

    def run_metadata(self, raw: RawOutput, findings: list[NormalizedFinding]) -> dict[str, Any]:
        meta = super().run_metadata(raw, findings)
        meta.update(getattr(self._local, "stats", {}) or {})
        parse_stats: ParseStats | None = getattr(self._local, "parse_stats", None)
        if parse_stats is not None:
            meta.update({
                "alerts_total": parse_stats.alerts_total,
                "alerts_kept": parse_stats.alerts_kept,
                "dropped_out_of_scope": parse_stats.dropped_out_of_scope,
                "dropped_false_positive": parse_stats.dropped_false_positive,
                "dropped_duplicate": parse_stats.dropped_duplicate,
                "alerts_truncated": parse_stats.alerts_truncated,
            })
        return meta
