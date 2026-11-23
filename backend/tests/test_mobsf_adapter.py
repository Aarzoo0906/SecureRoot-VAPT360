"""Day 2 mobile: MobSF client, adapter, report parser and worker integration.

MobSF itself is replaced by an httpx MockTransport that follows the v4.6.4
API contract recorded in docs/mobsf-phase-a2-lab-report.md. These are
fixture tests: they prove our side of the contract, not MobSF's analysis.
"""
import contextlib
import copy
import hashlib
import json
import threading
import uuid
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import select

from app.core.config import get_settings
from app.models.asset import Asset
from app.models.enums import AssetType, ScanModule, ScanStatus, ScopeDecision, Severity
from app.models.finding import Finding
from app.models.mobile_artifact import MobileArtifact
from app.models.scan_profile import ScanProfile
from app.scanners.errors import InvalidScannerOutput
from app.scanners.mobile import mobsf_report
from app.scanners.mobile.mobsf import MobsfStaticAdapter
from app.scanners.mobile.mobsf_client import MobsfClient
from app.scanners.registry import AdapterRegistry
from app.scanners.schemas import ScanTarget
from app.schemas.scan_job import ScanJobCreate
from app.schemas.scope import ScopeEntryCreate
from app.services import mobile_artifact_service, scan_job_service, scope_service
from app.workers.cancellation import CancelToken, active
from tests.test_mobile_artifacts import build_apk

KEY = "k" * 16 + "0123456789abcdef0123456789abcdef"

REPORT = {
    "version": "v4.6.4", "app_name": "Lab App", "package_name": "com.vapt360.labapp", "version_name": "1.0",
    "min_sdk": "21", "target_sdk": "34",
    "permissions": {
        "android.permission.CAMERA": {"status": "dangerous", "info": "take pictures and videos", "description": "Allows the app to use the camera."},
        "android.permission.INTERNET": {"status": "normal", "info": "full Internet access", "description": "..."},
        "android.permission.READ_SMS": {"status": "dangerous", "info": "read SMS", "description": "Allows reading SMS."},
    },
    "manifest_analysis": {"manifest_findings": [
        {"rule": "clear_text_traffic", "title": "Clear text traffic is <strong>Enabled</strong> For App<br>[android:usesCleartextTraffic=true]",
         "severity": "high", "description": "The app allows cleartext traffic.", "name": "android:usesCleartextTraffic=true", "component": []},
        {"rule": "app_is_debuggable", "title": "Debug Enabled For App", "severity": "high", "description": "Debuggable.", "component": []},
        {"rule": "exported_activity", "title": "Activity is exported", "severity": "warning", "description": "Exported.",
         "name": "com.vapt360.labapp.Main", "component": ["com.vapt360.labapp.Main"]},
        {"rule": "good_thing", "title": "Something secure", "severity": "secure", "description": "fine"},
    ]},
    "code_analysis": {"findings": {
        "android_logging": {"files": {"com/vapt360/labapp/Main.java": "12,40"},
                            "metadata": {"severity": "info", "description": "The App logs information.", "cwe": "CWE-532: Insertion of Sensitive Information into Log File",
                                         "owasp-mobile": "M9", "masvs": "MSTG-STORAGE-3", "ref": "https://example.invalid/ref"}},
        "android_insecure_random": {"files": {"com/vapt360/labapp/Util.java": "7"},
                                    "metadata": {"severity": "warning", "description": "Insecure random number generator.", "cwe": "CWE-330"}},
    }},
    "network_security": {"network_findings": [{"scope": ["*"], "severity": "high", "description": "Base config allows cleartext traffic."}]},
    "certificate_analysis": {"certificate_findings": [["warning", "Signed with v1 scheme only.", "Application vulnerable to Janus"]]},
    "appsec": {"security_score": 42},
    "secrets": ["DO-NOT-KEEP-THIS"], "urls": ["http://internal.example"],
}


class FakeMobsf:
    """Records calls; behaviour switchable per test."""

    def __init__(self, report=None, *, hash_override=None, logs=None, deleted="yes", scan_status=200, version=None):
        self.report = copy.deepcopy(report if report is not None else REPORT)
        if version is not None:
            self.report["version"] = version
        self.hash_override, self.logs, self.deleted, self.scan_status = hash_override, logs or [], deleted, scan_status
        self.calls: list[str] = []
        self.keys: set[str] = set()
        self.uploaded_md5: str | None = None

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(path)
        self.keys.add(request.headers.get("X-Mobsf-Api-Key", ""))
        if request.headers.get("X-Mobsf-Api-Key") != KEY:
            return httpx.Response(401, json={"error": "You are unauthorized to make this request."})
        if path == "/api/v1/upload":
            body = request.read()
            start = body.index(b"PK\x03\x04")
            end = body.rindex(b"\r\n--")
            self.uploaded_md5 = hashlib.md5(body[start:end]).hexdigest()
            return httpx.Response(200, json={"analyzer": "static_analyzer", "status": "success",
                                             "hash": self.hash_override or self.uploaded_md5, "scan_type": "apk", "file_name": "x.apk"})
        if path == "/api/v1/scan":
            return httpx.Response(self.scan_status, json=self.report if self.scan_status == 200 else {"error": "boom"})
        if path == "/api/v1/scan_logs":
            return httpx.Response(200, json={"logs": self.logs})
        if path == "/api/v1/delete_scan":
            return httpx.Response(200, json={"deleted": self.deleted})
        return httpx.Response(404, json={"error": "nope"})


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setattr(get_settings(), "mobsf_api_url", "http://mobsf:8000")
    monkeypatch.setattr(get_settings(), "mobsf_api_key", KEY)


def make_adapter(fake: FakeMobsf, content: bytes, *, loader=None):
    sha, md5 = hashlib.sha256(content).hexdigest(), hashlib.md5(content).hexdigest()
    return MobsfStaticAdapter(
        loader=loader or (lambda _id: (content, sha, md5, "lab-app.apk")),
        client_factory=lambda url, key: MobsfClient(url, key, transport=httpx.MockTransport(fake.handler)),
        lock=lambda deadline: contextlib.nullcontext(),
    )


def target(**attrs) -> ScanTarget:
    return ScanTarget(asset_id=uuid.uuid4(), project_id=uuid.uuid4(), asset_type=AssetType.MOBILE_APPLICATION,
                      target="com.vapt360.labapp", attributes={"platform": "android", "artifact_id": str(uuid.uuid4()), **attrs})


CONFIG = {"max_duration_minutes": 30, "analysis": "static", "include_third_party_libraries": False}


# --------------------------------------------------------------------------
# Adapter
# --------------------------------------------------------------------------
def test_full_static_flow(configured):
    content = build_apk()
    fake = FakeMobsf()
    result = make_adapter(fake, content).run(uuid.uuid4(), target(), CONFIG)
    assert result.status.value == "succeeded", result.error
    assert fake.calls == ["/api/v1/upload", "/api/v1/scan", "/api/v1/scan_logs", "/api/v1/delete_scan"]
    assert fake.keys == {KEY}
    assert result.scanner_version == "v4.6.4"
    meta = result.metadata
    assert meta["security_score"] == 42 and meta["permissions_dangerous"] == 2 and meta["permissions_total"] == 3
    assert meta["package_name"] == "com.vapt360.labapp" and meta["mobsf_scan_deleted"] is True and meta["static_only"] is True
    assert "analysis_incomplete" not in meta
    titles = {f.title for f in result.findings}
    assert "Dangerous Android permission requested: android.permission.CAMERA" in titles
    assert not any("INTERNET" in t for t in titles)                    # normal permission: no finding
    assert "Something secure" not in titles                             # positive observation (severity "secure") skipped
    assert all("<" not in f.title for f in result.findings)            # HTML stripped
    assert len(result.findings) == 2 + 3 + 2 + 1 + 1
    blob = json.dumps([f.model_dump(mode="json") for f in result.findings])
    assert "DO-NOT-KEEP-THIS" not in blob and "internal.example" not in blob   # dropped sections never reach findings


def test_severity_mapping_and_fields(configured):
    result = make_adapter(FakeMobsf(), build_apk()).run(uuid.uuid4(), target(), CONFIG)
    by_rule = {f.scanner_finding_id: f for f in result.findings if f.scanner_finding_id != "MOBSF-PERM-DANGEROUS"}
    assert by_rule["MOBSF-MANIFEST-clear_text_traffic"].severity is Severity.HIGH
    assert by_rule["MOBSF-MANIFEST-exported_activity"].severity is Severity.MEDIUM          # warning -> medium
    assert by_rule["MOBSF-CODE-android_logging"].severity is Severity.INFORMATIONAL
    assert by_rule["MOBSF-CODE-android_logging"].cwe_id == "CWE-532"
    assert by_rule["MOBSF-CODE-android_logging"].location == "com/vapt360/labapp/Main.java"
    assert "Main.java:12,40" in by_rule["MOBSF-CODE-android_logging"].evidence[0].excerpt
    perms = [f for f in result.findings if f.scanner_finding_id == "MOBSF-PERM-DANGEROUS"]
    assert {f.identity_extra for f in perms} == {"android.permission.CAMERA", "android.permission.READ_SMS"}
    assert all(f.severity is Severity.LOW for f in perms)



def test_scanner_severity_keeps_mobsfs_own_label(configured):
    # Live run 2026-11-20 (job b62b4118) stored the source tag "scanner" as the
    # label. scanner_severity must be MobSF's label; severity_source the tag.
    result = make_adapter(FakeMobsf(), build_apk()).run(uuid.uuid4(), target(), CONFIG)
    by_rule = {f.scanner_finding_id: f for f in result.findings if f.scanner_finding_id != "MOBSF-PERM-DANGEROUS"}
    assert by_rule["MOBSF-MANIFEST-clear_text_traffic"].scanner_severity == "high"
    assert by_rule["MOBSF-MANIFEST-exported_activity"].scanner_severity == "warning"
    assert by_rule["MOBSF-CODE-android_logging"].scanner_severity == "info"
    assert all(f.severity_source == "scanner" for f in result.findings)
    assert all(f.scanner_severity not in ("scanner", "default") for f in result.findings)
def test_incomplete_analysis_is_partial_not_clean(configured):
    fake = FakeMobsf(logs=[{"timestamp": "t", "status": "Decompiling to Java with JADX", "exception": "jadx failed"}])
    result = make_adapter(fake, build_apk()).run(uuid.uuid4(), target(), CONFIG)
    assert result.status.value == "succeeded"
    assert result.metadata["analysis_incomplete"] is True and "JADX" in result.metadata["failed_steps"]
    from app.workers.scan_worker import partial_result_reasons
    assert partial_result_reasons(result.metadata, {}) == ["analysis_incomplete"]


@pytest.mark.parametrize("fake, category", [
    (FakeMobsf(version="v4.5.0"), "unsupported_scanner_version"),
    (FakeMobsf(hash_override="0" * 32), "invalid_scanner_output"),
    (FakeMobsf(scan_status=500), "scanner_execution_failure"),
    (FakeMobsf(report={"nothing": "useful", "version": "v4.6.4"}), "invalid_scanner_output"),
])
def test_failures_still_delete_the_scan(configured, fake, category):
    result = make_adapter(fake, build_apk()).run(uuid.uuid4(), target(), CONFIG)
    assert result.status.value != "succeeded" and result.error.category.value == category
    assert not result.findings
    if fake.calls and fake.calls[0] == "/api/v1/upload":
        assert fake.calls[-1] == "/api/v1/delete_scan"


def test_unconfigured_or_wrong_key_is_adapter_unavailable(monkeypatch, configured):
    content = build_apk()
    monkeypatch.setattr(get_settings(), "mobsf_api_key", None)
    assert make_adapter(FakeMobsf(), content).run(uuid.uuid4(), target(), CONFIG).error.category.value == "adapter_unavailable"
    monkeypatch.setattr(get_settings(), "mobsf_api_key", "z" * 64)
    result = make_adapter(FakeMobsf(), content).run(uuid.uuid4(), target(), CONFIG)
    assert result.error.category.value == "adapter_unavailable" and "z" * 64 not in result.error.detail


def test_integrity_and_target_checks(configured):
    content = build_apk()
    tampered = MobsfStaticAdapter(loader=lambda _id: (content, "0" * 64, "x", "a.apk"),
                                  client_factory=lambda u, k: MobsfClient(u, k, transport=httpx.MockTransport(FakeMobsf().handler)),
                                  lock=lambda d: contextlib.nullcontext())
    assert tampered.run(uuid.uuid4(), target(), CONFIG).error.category.value == "invalid_scanner_output"
    gone = make_adapter(FakeMobsf(), content, loader=lambda _id: None)
    assert gone.run(uuid.uuid4(), target(), CONFIG).error.category.value == "unsupported_target"
    no_artifact = ScanTarget(asset_id=uuid.uuid4(), project_id=uuid.uuid4(), asset_type=AssetType.MOBILE_APPLICATION,
                             target="com.x", attributes={"platform": "android"})
    assert make_adapter(FakeMobsf(), content).run(uuid.uuid4(), no_artifact, CONFIG).error.category.value == "unsupported_target"
    assert make_adapter(FakeMobsf(), content).run(uuid.uuid4(), target(platform="ios"), CONFIG).error.category.value == "unsupported_target"
    assert make_adapter(FakeMobsf(), content).run(uuid.uuid4(), target(), {**CONFIG, "analysis": "dynamic"}).error.category.value == "invalid_configuration"


def test_cancellation_stops_waiting_and_cleans_up(configured):
    release = threading.Event()
    fake = FakeMobsf()
    inner = fake.handler

    def slow(request):
        if request.url.path == "/api/v1/scan":
            release.wait(10)        # MobSF still "analysing"
        return inner(request)

    adapter = MobsfStaticAdapter(
        loader=lambda _id: (build_apk(), hashlib.sha256(build_apk()).hexdigest(), hashlib.md5(build_apk()).hexdigest(), "a.apk"),
        client_factory=lambda u, k: MobsfClient(u, k, transport=httpx.MockTransport(slow)),
        lock=lambda d: contextlib.nullcontext())
    token = CancelToken()
    threading.Timer(0.5, lambda: token.cancel("cancel requested by user")).start()
    with active(token):
        result = adapter.run(uuid.uuid4(), target(), CONFIG)
    release.set()
    assert result.status.value == "interrupted"
    assert "/api/v1/delete_scan" in fake.calls        # cleanup ran even though the job was cancelled


# --------------------------------------------------------------------------
# Parser
# --------------------------------------------------------------------------
def test_parser_rejects_non_reports_and_unknown_severity():
    with pytest.raises(InvalidScannerOutput):
        mobsf_report.parse_report({"foo": 1}, asset_id=uuid.uuid4(), job_id=uuid.uuid4())
    bad = {"manifest_analysis": {"manifest_findings": [{"rule": "x", "title": "t", "severity": "catastrophic"}]}}
    with pytest.raises(InvalidScannerOutput):
        mobsf_report.parse_report(bad, asset_id=uuid.uuid4(), job_id=uuid.uuid4())


def test_parser_caps_findings():
    many = {"code_analysis": {"findings": {f"rule_{i}": {"files": {}, "metadata": {"severity": "info", "description": f"d{i}"}}
                                           for i in range(mobsf_report.MAX_FINDINGS + 25)}}}
    findings, dropped = mobsf_report.parse_report(many, asset_id=uuid.uuid4(), job_id=uuid.uuid4())
    assert len(findings) == mobsf_report.MAX_FINDINGS and dropped == 25


def test_summary_tolerates_missing_sections():
    assert mobsf_report.summary({})["security_score"] == -1
    assert mobsf_report.is_incomplete([{"status": "ok", "exception": None}, {"status": "JADX", "exception": ""}]) == []


# --------------------------------------------------------------------------
# Worker integration: queued job -> adapter -> findings, deduplicated on rerun
# --------------------------------------------------------------------------
def test_worker_runs_mobsf_job_end_to_end(db, project_a, authorization, admin, configured):
    from tests.test_worker import make_worker
    asset = Asset(project_id=project_a.id, name="Lab Android app", asset_type=AssetType.MOBILE_APPLICATION,
                  target="com.vapt360.labapp", attributes={"platform": "android"})
    db.add(asset); db.commit()
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    content = build_apk()
    artifact = mobile_artifact_service.store_artifact(db, asset.id, "lab-app.apk", content, admin)
    profile = db.scalar(select(ScanProfile).where(ScanProfile.key == "mobile-static"))

    def loader(artifact_id):   # the test transaction is invisible to a separate session
        row = db.get(MobileArtifact, artifact_id)
        return row.content, row.sha256, row.md5, row.file_name

    fake = FakeMobsf()
    registry = AdapterRegistry()
    registry.register(make_adapter(fake, content, loader=loader))
    worker = make_worker(db, "worker-mobsf", registry=registry)

    job = scan_job_service.create_scan_job(db, project_a.id, ScanJobCreate(asset_id=asset.id, profile_id=profile.id, artifact_id=artifact.id), admin)
    assert job.module is ScanModule.MOBILE and job.artifact_id == artifact.id
    done = worker.run_once(db)
    db.refresh(done)
    assert done.status is ScanStatus.COMPLETED and done.outcome == "succeeded", done.error_message
    findings = list(db.scalars(select(Finding).where(Finding.asset_id == asset.id)))
    assert len(findings) == 9 and all(f.project_id == project_a.id for f in findings)

    # Same APK analysed again: no duplicate findings, one more occurrence each.
    job2 = scan_job_service.create_scan_job(db, project_a.id, ScanJobCreate(asset_id=asset.id, profile_id=profile.id, artifact_id=artifact.id), admin)
    worker.run_once(db)
    db.refresh(job2)
    assert job2.status is ScanStatus.COMPLETED
    again = list(db.scalars(select(Finding).where(Finding.asset_id == asset.id)))
    assert len(again) == 9 and all(f.occurrence_count == 2 for f in again)
    assert datetime.now(UTC) >= max(f.last_seen_at for f in again)
