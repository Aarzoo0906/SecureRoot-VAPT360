"""Container image SBOM adapter (`syft-image`, Phase 3).

Flow, all inside the isolated scanner worker:

1. The worker has already re-checked authorization and scope for the image asset and looked up the
   organisation's registry record (enabled, auth mode, credential reference name) into the target attributes.
2. The registry must ALSO be on the operator allowlist (CONTAINER_REGISTRY_ALLOWLIST; empty = nothing allowed).
3. `RegistryClient` pulls the image through the egress proxy: manifest digest verified (a pinned reference must
   match exactly), platform selected, size/layer/media-type limits enforced before any layer is fetched, every blob
   digest-verified, uncompressed size counted (decompression-bomb cap). Result: an OCI layout in a private scratch
   directory. Credentials, if any, come from an operator secret file and go only to the registry and its token
   service.
4. Syft (pinned release, checksum-verified in Dockerfile.worker, version checked at run time) reads that local
   layout OFFLINE: no proxy in its environment, no registry credentials, update check disabled, argv from a fixed
   vocabulary, bounded time and output, private working directory on the scratch volume.
5. The CycloneDX JSON SBOM (size-capped, shape-checked) is returned in `AdapterResult.container_image`; the worker
   stores it with the job's completion and the API imports it into SBOM management and vulnerability analysis.
6. The scratch directory (layout, SBOM, Syft's temporary files) is removed in every case.

Nothing from the image (labels, entrypoint, file names, metadata) is ever executed, interpolated into a command or
used as a path. The scanner produces no findings itself; vulnerabilities come from the Phase 2 analysis.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, ClassVar

from pydantic import ValidationError

from app.core.config import get_settings
from app.models.enums import AssetType, ScanModule
from app.modules.container.credentials import CredentialUnavailable, load_credentials
from app.modules.container.reference import InvalidReference, parse_host_list, parse_reference
from app.modules.container.registry_client import PullLimits, PullStopped, RegistryClient, RegistryError
from app.scanners.base import AdapterCapabilities, ScannerAdapter
from app.scanners.errors import (
    AdapterUnavailable,
    ExecutionInterrupted,
    ExecutionTimeout,
    InvalidConfiguration,
    InvalidScannerOutput,
    ScannerExecutionFailure,
    UnsupportedScannerVersion,
)
from app.scanners.schemas import ContainerImageOutput, ExecutionMode, ExecutionRequest, NormalizedFinding, RawOutput, ScanTarget
from app.schemas.scan_profile import ContainerScanConfig, _check_shape
from app.workers import cancellation
from app.workers.execution import ExecutableAllowlist, ExecutionLimits, ExecutionPolicyError, ProcessRunner

EXECUTABLE_NAME = "syft"
SYFT_VERSION = "1.57.2"              # pinned in Dockerfile.worker (release archive SHA-256 verified)
CYCLONEDX_SPEC = "1.6"              # the newest CycloneDX version SBOM import supports
_VERSION_LINE = re.compile(r"^Version:\s+(\S+)\s*$", re.M)
REGISTRY_ERROR_TIMEOUTS = frozenset({"pull_timeout", "registry_timeout"})


def validate_container_config(config: dict[str, Any]) -> dict[str, Any]:
    try:
        _check_shape(config)
        return ContainerScanConfig.model_validate(config).model_dump()
    except ValidationError as exc:
        first = exc.errors()[0]
        raise InvalidConfiguration(f"invalid container scan config: {'.'.join(map(str, first['loc']))}: {first['msg']}") from None
    except ValueError as exc:
        raise InvalidConfiguration(f"invalid container scan config: {exc}") from None


def build_syft_arguments(layout_dir: str, sbom_path: str, source_name: str, source_version: str) -> list[str]:
    """The complete argv after the executable: server-made paths, the validated repository name and the verified
    digest (both already parsed; never anything read from the image). Without --source-name Syft records the scratch
    path as the SBOM's subject (found in the 2026-12-04 real-Syft verification)."""
    # The output spec version is pinned: Syft 1.57.2 defaults to CycloneDX 1.7, which SBOM import (1.4-1.6) refuses
    # (found in the 2026-12-04 real-Syft verification).
    return ["scan", f"oci-dir:{layout_dir}", "--output", f"cyclonedx-json@{CYCLONEDX_SPEC}={sbom_path}",
            "--source-name", source_name, "--source-version", source_version, "--quiet"]


def check_cyclonedx(content: bytes) -> dict[str, Any]:
    """Shape check of the scanner output before it is stored (full validation happens at SBOM import)."""
    try:
        doc = json.loads(content)
    except (ValueError, UnicodeDecodeError):
        raise InvalidScannerOutput("the scanner SBOM is not JSON") from None
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX" or not isinstance(doc.get("specVersion"), str):
        raise InvalidScannerOutput("the scanner output is not a CycloneDX document")
    if doc["specVersion"] != CYCLONEDX_SPEC:
        raise InvalidScannerOutput(f"the scanner produced CycloneDX {doc['specVersion'][:10]}; {CYCLONEDX_SPEC} was requested")
    components = doc.get("components", [])
    if not isinstance(components, list):
        raise InvalidScannerOutput("the scanner SBOM components are not a list")
    return {"spec_version": doc["specVersion"][:10], "component_count": len(components)}


WORK_DIR_PREFIX = "vapt360-image-"


def sweep_stale_work_dirs(base: str | os.PathLike, *, older_than_seconds: float, now: float | None = None) -> int:
    """P1-4: remove image work directories a crashed run left behind (pulled layers can be GiBs).

    Only direct children of `base` named WORK_DIR_PREFIX* that are real directories (never symlinks or
    junctions) and untouched for `older_than_seconds` are removed; anything else is left alone. Returns the
    number removed. Called once at worker start, before any job is claimed."""
    root = Path(base)
    if not root.is_absolute() or not root.is_dir():
        return 0
    now = time.time() if now is None else now
    removed = 0
    for entry in os.scandir(root):
        if not entry.name.startswith(WORK_DIR_PREFIX) or entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
            continue
        if hasattr(os.path, "isjunction") and os.path.isjunction(entry.path):
            continue
        try:
            if now - entry.stat(follow_symlinks=False).st_mtime < older_than_seconds:
                continue
            shutil.rmtree(entry.path)
            removed += 1
        except OSError:
            continue
    return removed


class SyftImageAdapter(ScannerAdapter):
    capabilities: ClassVar[AdapterCapabilities] = AdapterCapabilities(
        scanner_id="syft-image",
        display_name="Syft (container image SBOM)",
        module=ScanModule.CONTAINER,
        asset_types=frozenset({AssetType.CONTAINER_IMAGE}),
        execution_mode=ExecutionMode.SUBPROCESS,
        implemented=True,
        version_constraint=SYFT_VERSION,
        description=("Pulls an approved container image by verified digest from an allowed registry and generates its "
                     "SBOM with Syft offline in the isolated worker; vulnerabilities come from SBOM analysis."),
    )

    def __init__(self, runner: ProcessRunner | None = None, *, transport=None, settings=None) -> None:
        self._runner = runner
        self._transport = transport          # tests only (httpx.MockTransport); production always uses the proxy
        self._settings = settings
        self._outputs: dict[Any, ContainerImageOutput] = {}
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- configuration and target

    def _cfg(self):
        return self._settings or get_settings()

    def validate_config(self, config: dict[str, Any]) -> dict[str, Any]:
        return validate_container_config(config)

    def prepare(self, job_id, target: ScanTarget, config: dict[str, Any]) -> ExecutionRequest:
        request = super().prepare(job_id, target, config)
        try:
            ref = parse_reference(target.target)
        except InvalidReference as exc:
            raise InvalidConfiguration(f"invalid image reference: {exc}") from None
        settings = self._cfg()
        try:
            allowed = parse_host_list(settings.container_registry_allowlist)
        except InvalidReference:
            raise AdapterUnavailable("CONTAINER_REGISTRY_ALLOWLIST is invalid") from None
        if ref.registry not in allowed:
            raise InvalidConfiguration(f"registry {ref.registry} is not on the operator allowlist")
        auth = target.attributes.get("registry_auth")
        if auth not in ("anonymous", "secret_ref"):
            raise InvalidConfiguration("the image's registry is not registered and enabled for this organisation")
        if not self._transport and not settings.scanner_egress_proxy_url:
            raise AdapterUnavailable("scanner egress proxy is not configured; images are never pulled without it")
        limit = min(settings.container_scan_pull_timeout_seconds + settings.container_scan_scanner_timeout_seconds,
                    request.timeout_seconds)
        return request.model_copy(update={"timeout_seconds": limit})

    # ---------------------------------------------------------------- execution

    def _get_runner(self) -> ProcessRunner:
        if self._runner is None:
            settings = self._cfg()
            try:
                allowlist = ExecutableAllowlist.from_setting(settings.scanner_executables)
            except ExecutionPolicyError as exc:
                raise AdapterUnavailable(f"scanner executable allowlist is invalid: {exc}") from None
            self._runner = ProcessRunner(allowlist, ExecutionLimits(
                timeout_seconds=settings.container_scan_scanner_timeout_seconds, stdout_limit_bytes=64 * 1024,
                stderr_limit_bytes=256 * 1024, grace_seconds=settings.execution_grace_seconds))
        return self._runner

    def _scanner_version(self, runner: ProcessRunner, work: str) -> str:
        try:
            result = runner.run(EXECUTABLE_NAME, ["version"], extra_env={"SYFT_CHECK_FOR_APP_UPDATE": "false"},
                                limits=ExecutionLimits(timeout_seconds=30, stdout_limit_bytes=16 * 1024,
                                                       stderr_limit_bytes=16 * 1024, grace_seconds=5),
                                workdir_parent=work)
        except ExecutionPolicyError as exc:
            raise AdapterUnavailable(f"syft is not available: {exc}") from None
        found = _VERSION_LINE.search(result.stdout or "")
        version = found.group(1) if found else None
        if not result.succeeded or version != SYFT_VERSION:
            raise UnsupportedScannerVersion(f"syft {version or 'unknown'} found; {SYFT_VERSION} is required")
        return version

    def execute(self, request: ExecutionRequest) -> RawOutput:
        settings = self._cfg()
        # P1-4 (2026-12-11): the feature flags are re-checked at execution time, not only when the job was
        # created, so turning container scanning off also stops jobs that were already queued.
        if not (settings.feature_sbom_enabled and settings.feature_sbom_vulnerabilities_enabled
                and settings.feature_container_scanning_enabled):
            raise AdapterUnavailable("container scanning is disabled (feature flags)")
        ref = parse_reference(request.target.target)
        attrs = request.target.attributes
        credentials = None
        if attrs.get("registry_auth") == "secret_ref":
            try:
                # SEC-1: the registry record the worker resolved must be the image's own registry, and the secret is
                # read only from that record's organisation directory and only if it was issued for that registry.
                if str(attrs.get("registry_auth_host") or "") != ref.registry:
                    raise CredentialUnavailable("credential_registry_mismatch")
                credentials = load_credentials(settings.container_registry_secrets_dir,
                                               str(attrs.get("registry_auth_ref") or ""),
                                               organization_id=attrs.get("registry_auth_org"), registry=ref.registry)
            except CredentialUnavailable as exc:
                raise AdapterUnavailable(f"registry credentials unavailable ({exc.code})") from None
        try:
            auxiliary = parse_host_list(settings.container_registry_auxiliary_hosts)
        except InvalidReference:
            raise AdapterUnavailable("CONTAINER_REGISTRY_AUXILIARY_HOSTS is invalid") from None
        limits = PullLimits(max_layers=settings.container_scan_max_layers,
                            max_compressed_bytes=settings.container_scan_max_compressed_bytes,
                            max_uncompressed_bytes=settings.container_scan_max_uncompressed_bytes,
                            deadline_seconds=settings.container_scan_pull_timeout_seconds)
        base = Path(settings.container_scan_work_dir)
        if not base.is_absolute() or not base.is_dir():
            raise AdapterUnavailable("the container scan work directory is not available")
        needed = limits.max_compressed_bytes + limits.max_uncompressed_bytes + settings.container_scan_max_sbom_bytes
        if shutil.disk_usage(base).free < needed:
            raise AdapterUnavailable("not enough free scratch space for the configured image limits")
        runner = self._get_runner()
        token = cancellation.current_token()
        work = tempfile.mkdtemp(prefix=WORK_DIR_PREFIX, dir=str(base))
        os.chmod(work, 0o700)
        started = time.monotonic()
        try:
            version = self._scanner_version(runner, work)
            client = None
            try:
                client = RegistryClient(registry_host=ref.api_host, auxiliary_hosts=auxiliary,
                                        proxy_url=settings.scanner_egress_proxy_url, credentials=credentials,
                                        limits=limits, transport=self._transport,
                                        should_stop=lambda: bool(token and token.cancelled))
                pulled = client.pull(ref, Path(work) / "layout", platform=request.config["platform"])
            except PullStopped:
                raise ExecutionInterrupted(f"execution interrupted: {token.reason if token else 'worker shutdown'}") from None
            except RegistryError as exc:
                if exc.code in REGISTRY_ERROR_TIMEOUTS:
                    raise ExecutionTimeout(f"{exc.code}: {exc.detail}") from None
                raise ScannerExecutionFailure(f"{exc.code}: {exc.detail}") from None
            finally:
                if client is not None:
                    client.close()
            remaining = int(request.timeout_seconds - (time.monotonic() - started))
            if remaining < 10:
                raise ExecutionTimeout("no time left to run the scanner after the pull")
            sbom_path = Path(work) / "sbom.json"
            try:
                result = runner.run(
                    EXECUTABLE_NAME, build_syft_arguments(str(pulled.layout_dir), str(sbom_path), ref.name,
                                                          pulled.manifest_digest),
                    extra_env={"SYFT_CHECK_FOR_APP_UPDATE": "false"}, workdir_parent=work,
                    limits=ExecutionLimits(timeout_seconds=min(remaining, settings.container_scan_scanner_timeout_seconds),
                                           stdout_limit_bytes=64 * 1024, stderr_limit_bytes=256 * 1024,
                                           grace_seconds=settings.execution_grace_seconds))
            except ExecutionPolicyError as exc:
                raise AdapterUnavailable(f"syft could not be started: {exc}") from None
            if result.timed_out:
                raise ExecutionTimeout("syft exceeded its time limit")
            if not result.succeeded:
                raise ScannerExecutionFailure(f"syft exited with code {result.exit_code}")
            try:
                size = sbom_path.stat().st_size
            except OSError:
                raise InvalidScannerOutput("syft produced no SBOM") from None
            if size == 0 or size > settings.container_scan_max_sbom_bytes:
                raise InvalidScannerOutput(f"the SBOM is {size} bytes; the limit is {settings.container_scan_max_sbom_bytes}")
            content = sbom_path.read_bytes()
            facts = check_cyclonedx(content)
            output = ContainerImageOutput(
                image_reference=ref.canonical, registry_host=ref.registry, repository=ref.repository, tag=ref.tag,
                requested_digest=ref.digest, resolved_digest=pulled.reference.digest, index_digest=pulled.index_digest,
                manifest_digest=pulled.manifest_digest, config_digest=pulled.config_digest,
                manifest_media_type=pulled.manifest_media_type, platform=pulled.platform, layer_count=pulled.layer_count,
                compressed_bytes=pulled.compressed_bytes, uncompressed_bytes=pulled.uncompressed_bytes,
                sbom_sha256=hashlib.sha256(content).hexdigest(), sbom=content)
            with self._lock:
                self._outputs[request.job_id] = output
            summary = {"resolved_digest": output.resolved_digest, "manifest_digest": output.manifest_digest,
                       "platform": output.platform, "layer_count": output.layer_count,
                       "compressed_bytes": output.compressed_bytes, "uncompressed_bytes": output.uncompressed_bytes,
                       "sbom_bytes": size, **facts}
            return RawOutput(format="json", content=json.dumps(summary), scanner_version=version)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def parse(self, raw: RawOutput, request: ExecutionRequest) -> list[NormalizedFinding]:
        return []                            # the image's vulnerabilities come from SBOM analysis, not the scanner

    def result_extras(self, raw: RawOutput, request: ExecutionRequest) -> dict[str, Any]:
        with self._lock:
            output = self._outputs.pop(request.job_id, None)
        if output is None:
            raise InvalidScannerOutput("the image SBOM is missing")
        return {"container_image": output}

    def run(self, job_id, target: ScanTarget, config: dict[str, Any]):
        try:
            return super().run(job_id, target, config)
        finally:
            with self._lock:
                self._outputs.pop(job_id, None)   # never keep an SBOM past its run (e.g. after a parse failure)

    def run_metadata(self, raw: RawOutput, findings: list[NormalizedFinding]) -> dict[str, Any]:
        meta = super().run_metadata(raw, findings)
        try:
            summary = json.loads(raw.content)
        except ValueError:
            return meta
        for key in ("resolved_digest", "platform", "layer_count", "compressed_bytes", "uncompressed_bytes",
                    "sbom_bytes", "component_count", "spec_version"):
            if key in summary:
                meta[f"image_{key}"] = summary[key]
        return meta
