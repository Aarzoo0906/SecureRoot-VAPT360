"""mobsf-static: Android APK static analysis through the internal MobSF service.

Flow per job (one at a time cluster-wide, PostgreSQL advisory lock):
    load the job's artifact (bytes + hashes) -> verify SHA-256
    -> upload -> verify MobSF's hash equals our MD5
    -> scan -> version gate (v4.6.x only) -> scan_logs completeness gate
    -> delete_scan (always, also after failure or cancellation)
    -> parse the report into normalized findings

No network target exists: the "target" is the uploaded binary of an approved
`mobile_application` asset, and MobSF runs on an internal network with no
egress. Static analysis only; MobSF's dynamic analyzer is never called.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import contextmanager
from typing import Any

from pydantic import Field, ValidationError

from app.core.config import get_settings
from app.models.enums import AssetType, ScanModule
from app.scanners.base import AdapterCapabilities, ScannerAdapter
from app.scanners.errors import (
    AdapterUnavailable,
    ExecutionTimeout,
    InvalidConfiguration,
    InvalidScannerOutput,
    OutputParsingFailure,
    UnsupportedScannerVersion,
    UnsupportedTarget,
)
from app.scanners.mobile import mobsf_report
from app.scanners.mobile.mobsf_client import MobsfClient
from app.scanners.schemas import MAX_RAW_OUTPUT_BYTES, ExecutionMode, ExecutionRequest, NormalizedFinding, RawOutput, ScanTarget
from app.schemas.scan_profile import MobileScanConfig
from app.workers.cancellation import check_cancelled

SCANNER_ID = "mobsf-static"
SUPPORTED_VERSION_PREFIX = "v4.6."
MOBSF_LOCK_KEY = 0x4D4F4246   # "MOBF"
MOBSF_LOCK_MAX_WAIT_SECONDS = 1800
# Report sections kept for parsing; everything else (decompiled strings,
# URLs, emails, secrets MobSF extracted) is dropped before it is held.
KEPT_SECTIONS = ("version", "app_name", "package_name", "version_name", "min_sdk", "target_sdk", "permissions",
                 "manifest_analysis", "code_analysis", "network_security", "certificate_analysis", "appsec")

# loader(artifact_id) -> (content, sha256, md5, file_name) | None
ArtifactLoader = Callable[[uuid.UUID], tuple[bytes, str, str, str] | None]


def _default_loader(artifact_id: uuid.UUID):
    from app.services.mobile_artifact_service import load_artifact_bytes

    return load_artifact_bytes(artifact_id)


@contextmanager
def postgres_mobsf_lock(deadline: float, poll_seconds: float = 2.0):
    """One MobSF analysis at a time: MobSF's scan namespace is global (by MD5)
    across projects, so two jobs must never share it. Same connection-scoped
    advisory-lock pattern as ZAP (released if the worker dies)."""
    from sqlalchemy import text as sql_text

    from app.db.session import SessionLocal

    conn = SessionLocal.kw["bind"].connect().execution_options(isolation_level="AUTOCOMMIT")
    acquired = False
    try:
        wait_until = min(deadline, time.monotonic() + MOBSF_LOCK_MAX_WAIT_SECONDS)
        while True:
            acquired = bool(conn.execute(sql_text("SELECT pg_try_advisory_lock(:k)"), {"k": MOBSF_LOCK_KEY}).scalar())
            if acquired:
                break
            if time.monotonic() >= wait_until:
                raise ExecutionTimeout("MobSF is busy with another analysis; this job waited for its turn and timed out")
            check_cancelled()
            time.sleep(poll_seconds)
        yield
    finally:
        try:
            if acquired:
                conn.execute(sql_text("SELECT pg_advisory_unlock(:k)"), {"k": MOBSF_LOCK_KEY})
        finally:
            conn.close()


class MobsfStaticConfig(MobileScanConfig):
    """Closed schema: static analysis only; at most 2 hours."""

    max_duration_minutes: int = Field(default=30, ge=5, le=120)


class MobsfStaticAdapter(ScannerAdapter):
    capabilities = AdapterCapabilities(
        scanner_id=SCANNER_ID,
        display_name="MobSF static analysis",
        module=ScanModule.MOBILE,
        asset_types=frozenset({AssetType.MOBILE_APPLICATION}),
        execution_mode=ExecutionMode.HTTP_API,
        implemented=True,
        version_constraint=">=4.6,<4.7",
        description="Static analysis of an uploaded Android APK by the internal, network-isolated MobSF v4.6.4 service.",
    )

    def __init__(self, loader: ArtifactLoader | None = None, client_factory: Callable[[str, str], MobsfClient] | None = None,
                 lock: Callable[[float], Any] | None = None) -> None:
        self._loader = loader or _default_loader
        self._client_factory = client_factory or (lambda url, key: MobsfClient(url, key))
        self._lock = lock or postgres_mobsf_lock
        self._local = threading.local()

    # ---- validation -----------------------------------------------------------
    def validate_config(self, config: dict[str, Any]) -> dict[str, Any]:
        try:
            return MobsfStaticConfig.model_validate(config).model_dump()
        except ValidationError as exc:
            first = exc.errors()[0]
            loc = ".".join(str(p) for p in first["loc"]) or "config"
            raise InvalidConfiguration(f"invalid mobsf-static config: {loc}: {first['msg']}") from None

    def check_target(self, target: ScanTarget) -> None:
        super().check_target(target)
        platform = str(target.attributes.get("platform", "android")).lower()
        if platform != "android":
            raise UnsupportedTarget("only Android APK static analysis is supported")
        try:
            uuid.UUID(str(target.attributes.get("artifact_id", "")))
        except ValueError:
            raise UnsupportedTarget("no uploaded APK is attached to this job") from None

    # ---- execution ----------------------------------------------------------------
    def execute(self, request: ExecutionRequest) -> RawOutput:
        settings = get_settings()
        if not settings.mobsf_api_url or not settings.mobsf_api_key:
            raise AdapterUnavailable("MobSF is not configured (MOBSF_API_URL / MOBSF_API_KEY are unset)")
        artifact_id = uuid.UUID(str(request.target.attributes["artifact_id"]))
        row = self._loader(artifact_id)
        if row is None:
            raise UnsupportedTarget("the uploaded APK for this job no longer exists")
        content, sha256, md5, file_name = row
        if hashlib.sha256(content).hexdigest() != sha256:
            raise InvalidScannerOutput("stored APK failed its integrity check (SHA-256 mismatch)")

        started = time.monotonic()
        deadline = started + request.timeout_seconds
        remaining = lambda: max(30.0, min(float(settings.mobsf_request_timeout_seconds), deadline - time.monotonic()))  # noqa: E731
        client = self._client_factory(settings.mobsf_api_url, settings.mobsf_api_key)
        meta: dict[str, Any] = {"artifact_sha256": sha256, "artifact_size_bytes": len(content), "network_access": False}
        self._local.meta = meta
        with self._lock(deadline):
            check_cancelled()
            uploaded = False
            try:
                upload = client.upload(file_name, content, timeout=min(300.0, 30.0 + len(content) / 1_000_000))
                uploaded = True
                if str(upload.get("hash", "")).lower() != md5:
                    raise InvalidScannerOutput("MobSF reported a different file hash than the uploaded APK")
                if str(upload.get("scan_type", "")).lower() != "apk":
                    raise UnsupportedTarget(f"MobSF did not accept the file as an APK (scan_type={str(upload.get('scan_type'))[:20]})")
                check_cancelled()
                report = client.scan(md5, timeout=remaining())
                version = str(report.get("version") or "")
                meta["mobsf_version"] = version[:20]
                if not version.startswith(SUPPORTED_VERSION_PREFIX):
                    raise UnsupportedScannerVersion(f"MobSF {version[:20] or 'unknown'} is not the validated 4.6.x release")
                failed_steps = mobsf_report.is_incomplete(client.scan_logs(md5))
                if failed_steps:
                    meta["analysis_incomplete"] = True
                    meta["failed_steps"] = ", ".join(failed_steps)[:300]
            finally:
                if uploaded:
                    try:
                        meta["mobsf_scan_deleted"] = client.delete_scan(md5)
                    except Exception:   # cleanup must not mask the real outcome
                        meta["mobsf_scan_deleted"] = False

        kept = {k: report[k] for k in KEPT_SECTIONS if k in report}
        text = json.dumps(kept, separators=(",", ":"), default=str)
        truncated = False
        if len(text.encode("utf-8")) > MAX_RAW_OUTPUT_BYTES:
            # Code findings can list thousands of files; keep the first 50 per rule.
            for item in ((kept.get("code_analysis") or {}).get("findings") or {}).values():
                if isinstance(item, dict) and isinstance(item.get("files"), dict) and len(item["files"]) > 50:
                    item["files"] = dict(list(item["files"].items())[:50])
            text = json.dumps(kept, separators=(",", ":"), default=str)
            truncated = True
            if len(text.encode("utf-8")) > MAX_RAW_OUTPUT_BYTES:
                raise InvalidScannerOutput("MobSF report exceeds the size limit even after trimming")
        meta.update(mobsf_report.summary(kept))
        return RawOutput(format="json", content=text, scanner_version=version[:50], truncated=truncated)

    def parse(self, raw: RawOutput, request: ExecutionRequest) -> list[NormalizedFinding]:
        try:
            report = json.loads(raw.content)
        except json.JSONDecodeError as exc:
            raise OutputParsingFailure(f"MobSF report is not valid JSON at position {exc.pos}") from None
        findings, dropped = mobsf_report.parse_report(report, asset_id=request.target.asset_id, job_id=request.job_id)
        if dropped:
            self._local.meta["results_truncated"] = True
            self._local.meta["findings_dropped"] = dropped
        return findings

    def run(self, job_id, target: ScanTarget, config: dict[str, Any]):
        self._local.meta = {}
        try:
            return super().run(job_id, target, config)
        finally:
            self._local.meta = {}

    def run_metadata(self, raw: RawOutput, findings: list[NormalizedFinding]) -> dict[str, Any]:
        meta = super().run_metadata(raw, findings)
        meta.update(getattr(self._local, "meta", {}) or {})
        meta["static_only"] = True
        return meta
