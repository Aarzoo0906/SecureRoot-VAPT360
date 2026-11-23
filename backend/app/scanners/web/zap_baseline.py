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
from contextlib import contextmanager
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
from app.workers.cancellation import check_cancelled, current_token
from app.schemas.asset import _http_url
from app.schemas.scan_profile import _BaseConfig, _check_shape

MIN_ZAP_VERSION = (2, 14)

# Final sprint Day 1: per-job isolation in the shared daemon.
# Spider options, the passive-scan queue, the site tree and the alert store
# are global to a ZAP daemon; two concurrent jobs would read or delete each
# other's alerts. So ZAP jobs are serialized across every worker with a
# PostgreSQL advisory lock, each job runs in a brand-new ZAP session (no
# history, no alerts from anyone else), and the daemon is reset to an empty
# session afterwards so nothing of this job remains for the next one.
ZAP_LOCK_KEY = 0x5A415000  # constant across workers
ZAP_LOCK_MAX_WAIT_SECONDS = 600


@contextmanager
def postgres_zap_lock(deadline: float, poll_seconds: float = 2.0):
    """Hold the cluster-wide ZAP advisory lock for the duration of a job.

    The lock is session-level in PostgreSQL, i.e. owned by one *connection*.
    So one dedicated connection is checked out (autocommit, no open
    transaction) and held for the whole job: it cannot go back to the pool,
    where another job could reuse it and re-enter the lock. If the worker
    dies, the connection drops and PostgreSQL releases the lock.
    Waits at most until `deadline` (never longer than ZAP_LOCK_MAX_WAIT_SECONDS)."""
    from sqlalchemy import text as sql_text

    from app.db.session import SessionLocal

    engine = SessionLocal.kw["bind"]
    conn = engine.connect().execution_options(isolation_level="AUTOCOMMIT")
    acquired = False
    try:
        wait_until = min(deadline, time.monotonic() + ZAP_LOCK_MAX_WAIT_SECONDS)
        while True:
            acquired = bool(conn.execute(sql_text("SELECT pg_try_advisory_lock(:k)"), {"k": ZAP_LOCK_KEY}).scalar())
            if acquired:
                break
            if time.monotonic() >= wait_until:
                raise ExecutionTimeout("ZAP is busy with another job; this job waited for its turn and timed out")
            check_cancelled()
            time.sleep(poll_seconds)
        yield
    finally:
        try:
            if acquired:
                conn.execute(sql_text("SELECT pg_advisory_unlock(:k)"), {"k": ZAP_LOCK_KEY})
        finally:
            conn.close()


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

    def __init__(self, client: ZapClient | None = None, *, poll_interval_seconds: float = 2.0, lock=None) -> None:
        self._client = client
        # Cross-worker serialization (see ZAP_LOCK_KEY); tests may inject one.
        self._lock = lock or postgres_zap_lock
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
            if (not ip.is_global or ip.is_multicast) and not _in_lab_network(ip):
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

        with self._lock(deadline):
            return self._execute_isolated(client, config, target_url, origin, deadline, context_name, version)

    def _execute_isolated(self, client: ZapClient, config, target_url: str, origin: str,
                          deadline: float, context_name: str, version: str) -> RawOutput:
        """Runs while this job holds the ZAP lock, inside its own ZAP session."""
        stats: dict[str, Any] = {"zap_version": version, "spider_percent": 0, "urls_found": 0,
                                 "zap_isolation": "serialized+fresh_session"}
        # A brand-new session: empty site tree, history and alert store. Every
        # alert read below was raised by this job's own requests.
        client.call("core", "action", "newSession", name=context_name, overwrite="true")
        try:
            client.call("context", "action", "newContext", contextName=context_name)
            client.call("context", "action", "includeInContext", contextName=context_name, regex=self._scope_regex(origin))
            # Passive scanner on; spider limits from the closed config only.
            client.call("pscan", "action", "setEnabled", enabled="true")
            client.call("spider", "action", "setOptionMaxDepth", Integer=int(config["max_depth"]))
            client.call("spider", "action", "setOptionMaxChildren", Integer=int(config["spider_max_children"]))
            client.call("spider", "action", "setOptionMaxDuration", Integer=int(config["spider_max_minutes"]))
            # Day 2 live-lab finding: ZAP's spider submits POST forms by default
            # (it posted the lab login form). A passive baseline must not submit
            # data, so form POSTs are disabled for every job; links and GET forms
            # are still followed.
            client.call("spider", "action", "setOptionPostForm", Boolean="false")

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
            # Best effort cleanup; never masks the real outcome. The context is
            # removed and the daemon reset to an empty session, so none of this
            # job's traffic or alerts survives into the next job.
            for component, action, name, params in (
                ("context", "action", "removeContext", {"contextName": context_name}),
                ("core", "action", "newSession", {"name": "vapt360-idle", "overwrite": "true"}),
            ):
                try:
                    client.call(component, action, name, **params)
                except Exception:  # noqa: BLE001 - cleanup only
                    pass

    def _wait(self, done, deadline: float, *, on_timeout, what: str) -> None:
        token = current_token()
        while not done():
            interrupted = token is not None and token.cancelled
            if interrupted or time.monotonic() >= deadline:
                if on_timeout is not None:
                    try:
                        on_timeout()
                    except Exception:  # noqa: BLE001
                        pass
                if interrupted:
                    # Worker shutdown: stop the spider, then report; the
                    # finally block in execute() still removes the context.
                    token.raise_if_cancelled()
                raise ExecutionTimeout(f"ZAP {what} did not finish within the allowed time")
            if token is not None:
                token.wait(self.poll_interval)
            else:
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


def _in_lab_network(ip) -> bool:
    """Day 2 lab: a private IP literal is acceptable only inside one of the
    operator's SCANNER_LAB_NETWORKS (never loopback/link-local/multicast; see
    app/core/netpolicy.py). Empty setting -> always False."""
    from app.core.netpolicy import address_allowed, parse_lab_networks

    lab = parse_lab_networks(get_settings().scanner_lab_networks)
    return bool(lab) and address_allowed(ip, lab)
