"""Day 12: OWASP ZAP baseline adapter, client, result parser, worker integration.

No ZAP daemon and no network: the client is replaced by a scripted fake, and
urllib is patched to fail if anything tries to open a real connection.
"""
import json
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.models.asset import Asset
from app.models.enums import AssetType, ScanStatus, ScopeDecision, Severity
from app.models.finding import Finding
from app.models.scan_profile import ScanProfile
from app.scanners import ErrorCategory, ExecutionStatus, InvalidConfiguration, UnsupportedTarget, registry
from app.scanners.errors import AdapterUnavailable, ExecutionTimeout, OutputParsingFailure, ScannerExecutionFailure
from app.scanners.schemas import ScanTarget
from app.scanners.web.zap_baseline import ZapBaselineAdapter, ZapBaselineConfig
from app.scanners.web.zap_client import MAX_RESPONSE_BYTES, ZapClient
from app.scanners.web.zap_results import CONFIDENCE_MAP, origin_of, parse_zap_results
from app.schemas.scan_job import ScanJobCreate
from app.schemas.scope import ScopeEntryCreate
from app.services import scan_job_service, scope_service
from app.workers import redaction

JOB = uuid.uuid4()
ASSET = uuid.uuid4()
PROJECT = uuid.uuid4()
ORIGIN = "https://shop.example.com"
KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


def alert(**over):
    base = {
        "pluginId": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "risk": "Medium",
        "confidence": "High", "url": f"{ORIGIN}/app", "param": "", "evidence": "", "otherinfo": "",
        "description": "CSP is an added layer of security.", "solution": "Set a CSP header.",
        "reference": "https://developer.mozilla.org/csp\nhttps://owasp.org/csp\nnot a url", "cweid": "693", "wascid": "15",
    }
    base.update(over)
    return base


class FakeZap:
    """Scripted ZAP API: records calls, answers from a small state machine."""

    def __init__(self, *, version="2.15.0", alerts=None, spider_status=(100,), pscan_remaining=(0,), fail=None, fail_at=None):
        self.version, self.alerts = version, alerts if alerts is not None else [alert()]
        self.spider_status, self.pscan_remaining = list(spider_status), list(pscan_remaining)
        self.fail, self.fail_at = fail, fail_at
        self.calls: list[tuple[str, str, str, dict]] = []

    def call(self, component, kind, name, /, **params):
        self.calls.append((component, kind, name, params))
        if self.fail is not None and (self.fail_at is None or self.fail_at == (component, name)):
            raise self.fail
        key = (component, name)
        if key == ("core", "version"):
            return {"version": self.version}
        if key == ("context", "newContext"):
            return {"contextId": "1"}
        if key == ("spider", "scan"):
            return {"scan": "7"}
        if key == ("spider", "status"):
            return {"status": str(self.spider_status.pop(0) if len(self.spider_status) > 1 else self.spider_status[0])}
        if key == ("spider", "results"):
            return {"results": [f"{ORIGIN}/", f"{ORIGIN}/app", f"{ORIGIN}/login"]}
        if key == ("pscan", "recordsToScan"):
            return {"recordsToScan": str(self.pscan_remaining.pop(0) if len(self.pscan_remaining) > 1 else self.pscan_remaining[0])}
        if key == ("alert", "alerts"):
            return {"alerts": self.alerts}
        return {"Result": "OK"}

    def names(self):
        return [f"{c}/{n}" for c, _, n, _ in self.calls]


def adapter(fake=None, **kw):
    return ZapBaselineAdapter(fake or FakeZap(), poll_interval_seconds=0, **kw)


def target(value=f"{ORIGIN}/app", asset_type=AssetType.WEB_APPLICATION):
    return ScanTarget(asset_id=ASSET, project_id=PROJECT, asset_type=asset_type, target=value)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("urlopen must not be called")))


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
def test_valid_config_and_seeded_profile_compatibility():
    cfg = adapter().validate_config({})
    assert cfg == {"max_duration_minutes": 20, "mode": "passive", "max_depth": 3, "follow_redirects": True,
                   "spider_max_minutes": 2, "spider_max_children": 10, "max_alerts": 500}
    seeded = {"max_duration_minutes": 60, "mode": "passive", "max_depth": 3, "follow_redirects": True}
    assert adapter().validate_config(seeded)["max_duration_minutes"] == 60
    assert ZapBaselineConfig(max_alerts=2000, spider_max_minutes=10).max_alerts == 2000


@pytest.mark.parametrize("config,fragment", [
    ({"mode": "active"}, "mode"),
    ({"mode": "baseline"}, "mode"),                     # even the generic web schema's second mode is refused
    ({"max_depth": 6}, "max_depth"),
    ({"spider_max_minutes": 11}, "spider_max_minutes"),
    ({"spider_max_children": 0}, "spider_max_children"),
    ({"max_alerts": 2001}, "max_alerts"),
    ({"max_duration_minutes": 61}, "max_duration_minutes"),
    ({"ajax_spider": True}, "ajax_spider"),
    ({"scan_policy": "Default Policy"}, "scan_policy"),
    ({"target": "https://evil.example"}, "target"),
    ({"zap_args": "-config ascan.x"}, "zap_args"),
    ({"api_key": "x"}, "credentials"),
])
def test_invalid_config_rejected(config, fragment):
    with pytest.raises(InvalidConfiguration) as exc:
        adapter().validate_config(config)
    assert fragment in exc.value.detail


# --------------------------------------------------------------------------
# Targets
# --------------------------------------------------------------------------
@pytest.mark.parametrize("value,asset_type,fragment", [
    ("shop.example.com", AssetType.WEB_APPLICATION, "not a valid web application URL"),
    ("ftp://shop.example.com", AssetType.WEB_APPLICATION, "http or https"),
    ("https://user:pw@shop.example.com", AssetType.WEB_APPLICATION, "credentials"),
    ("https://shop.example.com/#x", AssetType.WEB_APPLICATION, "fragment"),
    ("http://localhost:8000", AssetType.WEB_APPLICATION, "internal or single-label"),
    ("http://app.localhost", AssetType.WEB_APPLICATION, "internal or single-label"),
    ("http://intranet", AssetType.WEB_APPLICATION, "internal or single-label"),
    ("http://10.0.0.5", AssetType.WEB_APPLICATION, "private, loopback or reserved"),
    ("http://127.0.0.1", AssetType.WEB_APPLICATION, "private, loopback or reserved"),
    ("http://169.254.169.254/latest", AssetType.WEB_APPLICATION, "private, loopback or reserved"),
    ("http://[::1]/", AssetType.WEB_APPLICATION, "private, loopback or reserved"),
    ("shop.example.com", AssetType.DOMAIN, "does not support asset type"),
    ("https://api.example.com", AssetType.API, "does not support asset type"),
    ("10.0.0.1", AssetType.IP_ADDRESS, "does not support asset type"),
])
def test_unsupported_targets_rejected(value, asset_type, fragment):
    with pytest.raises(UnsupportedTarget) as exc:
        adapter().prepare(JOB, target(value, asset_type), {})
    assert fragment in exc.value.detail


def test_private_targets_allowed_only_by_operator_setting(monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "zap_allow_private_targets", True)
    req = adapter().prepare(JOB, target("http://10.0.0.5:8080/app"), {})
    assert req.target.target == "http://10.0.0.5:8080/app" and req.arguments == []
    assert req.execution_mode.value == "http_api"


def test_public_target_prepares_without_argv():
    req = adapter().prepare(JOB, target(), {"max_duration_minutes": 10})
    assert req.arguments == [] and req.timeout_seconds == 600 and req.scanner_id == "zap-baseline"


# --------------------------------------------------------------------------
# Execution through the API (fake)
# --------------------------------------------------------------------------
def test_successful_baseline_run_calls_only_passive_components():
    fake = FakeZap(alerts=[alert(), alert(pluginId="10021", alert="X-Content-Type-Options Header Missing", risk="Low", confidence="Medium", url=f"{ORIGIN}/login")])
    r = adapter(fake).run(JOB, target(), {"max_depth": 2, "spider_max_children": 5, "spider_max_minutes": 1})
    assert r.status is ExecutionStatus.SUCCEEDED, r.error
    assert r.scanner_version == "2.15.0" and not r.synthetic
    components = {c for c, _, _, _ in fake.calls}
    assert components == {"core", "context", "pscan", "spider", "alert"}
    assert "ascan" not in components and "script" not in components
    names = fake.names()
    assert names[:3] == ["core/version", "core/newSession", "context/newContext"]   # fresh session per job
    include = next(p for c, _, n, p in fake.calls if n == "includeInContext")
    assert include["regex"] == r"^https://shop\.example\.com(/.*)?$"
    scan = next(p for c, _, n, p in fake.calls if n == "scan")
    assert scan == {"url": f"{ORIGIN}/app", "contextName": f"vapt360-{JOB}", "subtreeOnly": "true"}
    depth = next(p for c, _, n, p in fake.calls if n == "setOptionMaxDepth")
    assert depth == {"Integer": "2"} or depth == {"Integer": 2}
    assert names[-2:] == ["context/removeContext", "core/newSession"]  # cleanup always last: daemon reset
    assert [f.scanner_finding_id for f in r.findings] == ["10038", "10021"]
    assert r.metadata["urls_found"] == 3 and r.metadata["alerts_total"] == 2 and r.metadata["alerts_kept"] == 2
    assert r.summary.by_severity[Severity.MEDIUM] == 1 and r.summary.by_severity[Severity.LOW] == 1


def test_unconfigured_daemon_is_adapter_unavailable(monkeypatch):
    r = ZapBaselineAdapter().run(JOB, target(), {})
    assert r.status is ExecutionStatus.ADAPTER_UNAVAILABLE and "not configured" in r.error.detail


def test_unreachable_daemon():
    r = adapter(FakeZap(fail=AdapterUnavailable("ZAP API unreachable at http://zap:8080: ConnectionRefusedError"))).run(JOB, target(), {})
    assert r.status is ExecutionStatus.ADAPTER_UNAVAILABLE and "unreachable" in r.error.detail


def test_rejected_api_key_and_zap_errors():
    r = adapter(FakeZap(fail=ScannerExecutionFailure("ZAP rejected the API key"), fail_at=("context", "newContext"))).run(JOB, target(), {})
    assert r.status is ExecutionStatus.EXECUTION_FAILED and "API key" in r.error.detail


def test_old_version_rejected():
    r = adapter(FakeZap(version="2.12.0")).run(JOB, target(), {})
    assert r.status is ExecutionStatus.UNSUPPORTED_VERSION and "2.12.0" in r.error.detail
    r = adapter(FakeZap(version="")).run(JOB, target(), {})
    assert r.status is ExecutionStatus.UNSUPPORTED_VERSION


def test_spider_timeout_stops_spider_and_cleans_up(monkeypatch):
    fake = FakeZap(spider_status=(10, 20, 30))
    a = adapter(fake)
    clock = {"t": 0.0}
    monkeypatch.setattr("app.scanners.web.zap_baseline.time.monotonic", lambda: clock.__setitem__("t", clock["t"] + 200) or clock["t"])
    monkeypatch.setattr("app.scanners.web.zap_baseline.time.sleep", lambda s: None)
    r = a.run(JOB, target(), {"max_duration_minutes": 5})
    assert r.status is ExecutionStatus.TIMED_OUT and "spider" in r.error.detail
    names = fake.names()
    assert "spider/stop" in names and names[-2:] == ["context/removeContext", "core/newSession"]


def test_passive_scan_timeout(monkeypatch):
    fake = FakeZap(pscan_remaining=(50,))
    clock = {"t": 0.0}
    monkeypatch.setattr("app.scanners.web.zap_baseline.time.monotonic", lambda: clock.__setitem__("t", clock["t"] + 400) or clock["t"])
    monkeypatch.setattr("app.scanners.web.zap_baseline.time.sleep", lambda s: None)
    r = adapter(fake).run(JOB, target(), {"max_duration_minutes": 5})
    assert r.status is ExecutionStatus.TIMED_OUT and "passive" in r.error.detail


def test_cleanup_failure_does_not_mask_result():
    class Flaky(FakeZap):
        def call(self, component, kind, name, /, **params):
            if name in ("deleteAlerts", "removeContext"):
                raise ScannerExecutionFailure("cleanup boom")
            return super().call(component, kind, name, **params)
    r = adapter(Flaky()).run(JOB, target(), {})
    assert r.status is ExecutionStatus.SUCCEEDED


# --------------------------------------------------------------------------
# Client safety (no network)
# --------------------------------------------------------------------------
def test_client_refuses_active_scan_and_scripting_components():
    c = ZapClient("http://zap:8080", KEY)
    for comp in ("ascan", "script", "break", "users", "authentication", "bogus"):
        with pytest.raises(ScannerExecutionFailure, match="not permitted"):
            c.call(comp, "action", "scan")
    with pytest.raises(ScannerExecutionFailure):
        c.call("spider", "delete", "scan")
    with pytest.raises(AdapterUnavailable):
        ZapClient("ftp://zap", KEY)


def test_client_registers_key_for_redaction():
    try:
        ZapClient("http://zap:8080", KEY)
        scrubbed = redaction.redact_text(f"X-ZAP-API-Key: {KEY}")
        assert KEY not in scrubbed and "[REDACTED]" in scrubbed
        assert KEY not in redaction.redact_text(f"error for key {KEY} at zap")
    finally:
        redaction.clear_registered_secrets()


def test_client_bounds_and_parses_responses(monkeypatch):
    import io

    class Resp(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): return False

    bodies = {}
    def fake_open(request, timeout):
        bodies["url"] = request.full_url; bodies["key"] = request.get_header("X-zap-api-key")
        return Resp(bodies["body"])
    monkeypatch.setattr(urllib.request, "urlopen", fake_open)
    c = ZapClient("http://zap:8080/", KEY, timeout_seconds=7)
    bodies["body"] = b'{"version": "2.15.0"}'
    assert c.call("core", "view", "version") == {"version": "2.15.0"}
    assert bodies["url"] == "http://zap:8080/JSON/core/view/version/" and bodies["key"] == KEY
    bodies["body"] = b"not json"
    with pytest.raises(OutputParsingFailure, match="invalid JSON"):
        c.call("core", "view", "version")
    bodies["body"] = b"[1,2]"
    with pytest.raises(OutputParsingFailure, match="non-object"):
        c.call("core", "view", "version")
    bodies["body"] = b'{"code": "bad_api_key", "message": "Provided API Key is invalid"}'
    with pytest.raises(ScannerExecutionFailure, match="bad_api_key"):
        c.call("core", "view", "version")
    bodies["body"] = b'{"alerts": "' + b"x" * (MAX_RESPONSE_BYTES + 10) + b'"}'
    with pytest.raises(OutputParsingFailure, match="exceeds"):
        c.call("alert", "view", "alerts")
    redaction.clear_registered_secrets()


# --------------------------------------------------------------------------
# Result parsing
# --------------------------------------------------------------------------
def doc(alerts, origin=ORIGIN):
    return json.dumps({"zap_version": "2.15.0", "target_origin": origin, "alerts": alerts})


def test_origin_of():
    assert origin_of("https://Shop.Example.com:443/a?b=c") == "https://shop.example.com"
    assert origin_of("http://shop.example.com:8080/x") == "http://shop.example.com:8080"
    assert origin_of("ftp://x") is None and origin_of("https://shop.example.com:99999") is None


def test_parse_normalizes_fields_and_maps_severity_confidence():
    findings, stats = parse_zap_results(doc([alert(param="q", evidence="<script>", otherinfo="Authorization: Bearer abcdefghijklmnop")]), asset_id=ASSET, job_id=JOB, max_alerts=100)
    f = findings[0]
    assert f.title.startswith("Content Security Policy") and f.severity is Severity.MEDIUM and f.severity_source == "scanner"
    assert f.confidence.value == "firm" and f.scanner == "zap-baseline" and f.scanner_finding_id == "10038"
    assert f.cwe_id == "CWE-693" and f.location == f"{ORIGIN}/app" and f.remediation == "Set a CSP header."
    assert f.references == ["https://developer.mozilla.org/csp", "https://owasp.org/csp"]
    assert f.evidence[0].reference == f"zap/{JOB}/0" and "param: q" in f.evidence[0].excerpt
    assert "abcdefghijklmnop" not in f.evidence[0].excerpt and "[REDACTED]" in f.evidence[0].excerpt
    assert f.raw_reference == "alerts[0]" and f.first_seen.tzinfo is not None and f.fingerprint
    assert stats.alerts_kept == 1 and stats.by_severity["medium"] == 1


@pytest.mark.parametrize("risk,expected", [("High", Severity.HIGH), ("Medium", Severity.MEDIUM), ("Low", Severity.LOW), ("Informational", Severity.INFORMATIONAL), ("3", Severity.HIGH), ("0", Severity.INFORMATIONAL)])
def test_severity_mapping(risk, expected):
    findings, _ = parse_zap_results(doc([alert(risk=risk)]), asset_id=ASSET, job_id=JOB, max_alerts=10)
    assert findings[0].severity is expected


@pytest.mark.parametrize("confidence,expected", [("Low", "tentative"), ("Medium", "tentative"), ("High", "firm"), ("User Confirmed", "confirmed"), ("3", "firm")])
def test_confidence_mapping(confidence, expected):
    findings, _ = parse_zap_results(doc([alert(confidence=confidence)]), asset_id=ASSET, job_id=JOB, max_alerts=10)
    assert findings[0].confidence.value == expected


def test_missing_optional_fields_and_absent_risk():
    minimal = {"pluginId": "90001", "alert": "Thing", "risk": "", "confidence": "Medium", "url": f"{ORIGIN}/"}
    findings, _ = parse_zap_results(doc([minimal]), asset_id=ASSET, job_id=JOB, max_alerts=10)
    f = findings[0]
    assert f.severity is Severity.INFORMATIONAL and f.severity_source == "default"
    assert f.cwe_id is None and f.references == [] and f.evidence == [] and f.description is None


def test_false_positive_out_of_scope_and_duplicates_are_dropped():
    alerts = [
        alert(confidence="False Positive"),
        alert(url="https://evil.example/redirected"),
        alert(url=f"http://shop.example.com/plain"),          # different scheme = different origin
        alert(url=f"{ORIGIN}:8443/other-port"),
        alert(), alert(),                                      # duplicate (pluginId, url, param)
        alert(param="other"),
    ]
    findings, stats = parse_zap_results(doc(alerts), asset_id=ASSET, job_id=JOB, max_alerts=100)
    assert stats.alerts_total == 7 and stats.alerts_kept == 2
    assert stats.dropped_false_positive == 1 and stats.dropped_out_of_scope == 3 and stats.dropped_duplicate == 1
    assert all(origin_of(f.location) == ORIGIN for f in findings)


def test_excessive_alert_count_is_truncated_and_flagged():
    alerts = [alert(url=f"{ORIGIN}/p{i}") for i in range(30)]
    findings, stats = parse_zap_results(doc(alerts), asset_id=ASSET, job_id=JOB, max_alerts=10)
    assert len(findings) == 10 and stats.alerts_truncated and stats.alerts_total == 30
    findings, stats = parse_zap_results(doc(alerts), asset_id=ASSET, job_id=JOB, max_alerts=5000)
    assert len(findings) == 30 and not stats.alerts_truncated  # hard cap 2000 is above 30


@pytest.mark.parametrize("content,exc,fragment", [
    ("{not json", OutputParsingFailure, "not valid JSON"),
    ('{"alerts": {}}', Exception, "lacks an 'alerts' list"),
    (json.dumps({"alerts": [], "target_origin": "shop.example.com"}), Exception, "target_origin"),
    (doc([{"alert": "no plugin id", "risk": "Low", "confidence": "Low", "url": ORIGIN}]), Exception, "plugin id"),
    (doc([alert(risk="Catastrophic")]), Exception, "unknown severity label"),
    (doc([alert(confidence="Certain")]), Exception, "unknown confidence"),
    (doc(["not an object"]), Exception, "not an object"),
])
def test_invalid_results_classified(content, exc, fragment):
    with pytest.raises(exc) as e:
        parse_zap_results(content, asset_id=ASSET, job_id=JOB, max_alerts=10)
    assert fragment in str(e.value)


def test_long_fields_are_bounded_and_redacted():
    long = alert(description="d" * 30000, solution="s" * 30000, evidence="password=hunter2 " + "e" * 3000, alert="t" * 400)
    findings, _ = parse_zap_results(doc([long]), asset_id=ASSET, job_id=JOB, max_alerts=10)
    f = findings[0]
    assert len(f.title) == 300 and len(f.description) == 20000 and len(f.remediation) == 20000
    assert len(f.evidence[0].excerpt) <= 1500 and "hunter2" not in f.evidence[0].excerpt


def test_adapter_result_metadata_has_no_secrets():
    r = adapter().run(JOB, target(), {})
    dumped = r.model_dump_json()
    assert KEY not in dumped and "X-ZAP-API-Key" not in dumped


# --------------------------------------------------------------------------
# Worker and API integration
# --------------------------------------------------------------------------
@pytest.fixture
def approved_asset(db, authorization, asset_a, admin):
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    return asset_a


@pytest.fixture
def web_profile(db) -> ScanProfile:
    return db.scalar(select(ScanProfile).where(ScanProfile.key == "web-passive"))


@pytest.fixture
def web_asset(db, project_a, authorization, admin) -> Asset:
    asset = Asset(project_id=project_a.id, name="Shop", asset_type=AssetType.WEB_APPLICATION, target=f"{ORIGIN}/app")
    db.add(asset); db.commit()
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    return asset


@pytest.fixture
def fake_zap(monkeypatch):
    fake = FakeZap()
    a = registry.get("zap-baseline")
    monkeypatch.setattr(a, "_client", fake)
    monkeypatch.setattr(a, "poll_interval", 0)
    return fake


def zap_job(db, project, asset, profile, admin, **overrides):
    return scan_job_service.create_scan_job(db, project.id, ScanJobCreate(asset_id=asset.id, profile_id=profile.id, config_overrides=overrides or None), admin)


def test_worker_runs_zap_job_end_to_end(db, project_a, web_asset, web_profile, admin, fake_zap):
    from tests.test_worker import events, make_worker
    job = zap_job(db, project_a, web_asset, web_profile, admin, max_depth=2)
    assert job.scanner == "zap-baseline" and job.config["max_depth"] == 2 and job.config["mode"] == "passive"
    make_worker(db).run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.COMPLETED, job.error_message
    scan = next(p for c, _, n, p in fake_zap.calls if n == "scan")
    assert scan["url"] == f"{ORIGIN}/app"
    done = events(db, job.id, "execution.completed")[0]
    assert done.metadata_["finding_count"] == 1 and done.metadata_["alerts_kept"] == 1 and done.metadata_["urls_found"] == 3
    assert done.metadata_["synthetic"] is False
    stored = db.scalars(select(Finding).where(Finding.asset_id == job.asset_id)).all()   # Day 14: persisted
    assert len(stored) == 1 and stored[0].scanner == "zap-baseline" and stored[0].occurrence_count == 1
    assert done.metadata_["findings_created"] == 1
    assert KEY not in "".join(str(f.occurrences[0].evidence_excerpt) for f in stored)
    assert KEY not in str(done.metadata_)


def test_worker_rejects_zap_job_after_revocation_and_scope_change(client, db, project_a, web_asset, web_profile, authorization, asset_a2, admin, admin_headers, fake_zap):
    from tests.test_worker import events, make_worker
    worker = make_worker(db)
    job = zap_job(db, project_a, web_asset, web_profile, admin)
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a2.id, decision=ScopeDecision.EXCLUDED, reason="prod"), admin)
    worker.run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED and events(db, job.id, "authorization.revalidation")[0].metadata_["reason"] == "approval_invalidated"
    scope_service.approve_scope(db, authorization.id, admin)
    job2 = zap_job(db, project_a, web_asset, web_profile, admin)
    client.post(f"/api/v1/authorizations/{authorization.id}/revoke", json={"reason": "stop"}, headers=admin_headers)
    worker.run_once(db)
    db.refresh(job2)
    assert job2.status is ScanStatus.FAILED and events(db, job2.id, "authorization.revalidation")[0].metadata_["reason"] == "revoked"
    assert fake_zap.calls == []


def test_excluded_web_asset_cannot_be_queued(db, project_a, authorization, web_profile, admin, fake_zap):
    from app.services.exceptions import ScanNotAuthorized
    asset = Asset(project_id=project_a.id, name="Excluded", asset_type=AssetType.WEB_APPLICATION, target="https://payments.example.com")
    db.add(asset); db.commit()
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset.id, decision=ScopeDecision.EXCLUDED, reason="out of contract"), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    with pytest.raises(ScanNotAuthorized) as exc:
        zap_job(db, project_a, asset, web_profile, admin)
    assert exc.value.reason == "asset_excluded" and fake_zap.calls == []


def test_domain_asset_not_eligible_for_web_profile(client, db, project_a, approved_asset, web_profile, admin_headers):
    r = client.post(f"/api/v1/projects/{project_a.id}/scan-jobs", json={"asset_id": str(approved_asset.id), "profile_id": str(web_profile.id)}, headers=admin_headers)
    assert r.status_code == 422 and "does not support asset type 'domain'" in r.json()["detail"]


def test_api_cannot_smuggle_active_scan(client, db, project_a, web_asset, web_profile, admin_headers):
    for overrides in ({"mode": "active"}, {"scan_policy": "x"}, {"target": "https://evil.example"}, {"ajax_spider": True}, {"max_depth": 50}):
        r = client.post(f"/api/v1/projects/{project_a.id}/scan-jobs", json={"asset_id": str(web_asset.id), "profile_id": str(web_profile.id), "config_overrides": overrides}, headers=admin_headers)
        assert r.status_code == 422, overrides
    ok = client.post(f"/api/v1/projects/{project_a.id}/scan-jobs", json={"asset_id": str(web_asset.id), "profile_id": str(web_profile.id), "config_overrides": {"spider_max_minutes": 1, "max_alerts": 50}}, headers=admin_headers)
    assert ok.status_code == 201 and ok.json()["config"]["max_alerts"] == 50


def test_lease_lost_during_zap_run_discards_result(db, project_a, web_asset, web_profile, admin, fake_zap, monkeypatch):
    from tests.test_worker import events, make_worker
    from app.scanners.web.zap_baseline import ZapBaselineAdapter
    original = ZapBaselineAdapter.run

    def run_and_lose(self, job_id, target, config):
        from app.models.scan_job import ScanJob
        row = db.get(ScanJob, job_id)
        scan_job_service.transition(db, row, ScanStatus.FAILED, error_message="recovered elsewhere")
        row.worker_id = "worker-other"; db.commit()
        return original(self, job_id, target, config)

    monkeypatch.setattr(ZapBaselineAdapter, "run", run_and_lose)
    job = zap_job(db, project_a, web_asset, web_profile, admin)
    make_worker(db).run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED and job.worker_id == "worker-other"
    assert events(db, job.id, "worker.lease_lost") and events(db, job.id, "execution.completed") == []


def test_client_classifies_connection_drop_as_rejection(monkeypatch):
    """ZAP 2.17 closes the connection without a response for a wrong key."""
    import http.client

    def drop(request, timeout):
        raise http.client.RemoteDisconnected("Remote end closed connection without response")

    monkeypatch.setattr(urllib.request, "urlopen", drop)
    c = ZapClient("http://zap:8080", KEY)
    with pytest.raises(ScannerExecutionFailure, match="API key rejected"):
        c.call("core", "view", "version")
    redaction.clear_registered_secrets()


def test_client_classifies_refused_connection_as_unavailable(monkeypatch):
    def refuse(request, timeout):
        raise ConnectionRefusedError(111, "Connection refused")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    with pytest.raises(AdapterUnavailable, match="unreachable"):
        ZapClient("http://zap:8080", KEY).call("core", "view", "version")
    redaction.clear_registered_secrets()


# --------------------------------------------------------------------------
# Final sprint Day 1: per-job isolation in the shared daemon
# --------------------------------------------------------------------------
def test_each_job_runs_in_its_own_fresh_session_and_resets_the_daemon():
    fake = FakeZap()
    adapter(fake).run(JOB, target(), {})
    new_sessions = [p for c, _, n, p in fake.calls if (c, n) == ("core", "newSession")]
    assert new_sessions[0] == {"name": f"vapt360-{JOB}", "overwrite": "true"}      # before any request
    assert new_sessions[-1] == {"name": "vapt360-idle", "overwrite": "true"}        # nothing survives the job
    assert "alert/deleteAlerts" not in fake.names()                                 # isolation, not clean-up-by-origin


def test_jobs_are_serialized_through_the_lock():
    import threading
    import time as _time
    order, active, overlap = [], [0], []
    gate = threading.Lock()

    from contextlib import contextmanager

    @contextmanager
    def lock(deadline):
        with gate:
            active[0] += 1
            overlap.append(active[0])
            yield
            active[0] -= 1

    class SlowZap(FakeZap):
        def call(self, component, kind, name, /, **params):
            if (component, name) == ("core", "newSession") and params.get("name", "").startswith("vapt360-") and params["name"] != "vapt360-idle":
                order.append(params["name"]); _time.sleep(0.05)
            return super().call(component, kind, name, **params)

    jobs = [uuid.uuid4() for _ in range(3)]
    threads = [threading.Thread(target=lambda j=j: ZapBaselineAdapter(SlowZap(), poll_interval_seconds=0, lock=lock).run(j, target(), {}))
               for j in jobs]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert len(order) == 3 and max(overlap) == 1                                    # never two jobs in the daemon at once


def test_lock_is_held_for_the_whole_job_and_released_on_failure():
    events = []
    from contextlib import contextmanager

    @contextmanager
    def lock(deadline):
        events.append("acquire")
        try:
            yield
        finally:
            events.append("release")

    fake = FakeZap(fail=ScannerExecutionFailure("ZAP API returned HTTP 500"), fail_at=("spider", "scan"))
    r = ZapBaselineAdapter(fake, poll_interval_seconds=0, lock=lock).run(JOB, target(), {})
    assert r.status.value == "execution_failed" and events == ["acquire", "release"]
    assert fake.names()[-1] == "core/newSession"                                    # daemon still reset


def test_postgres_lock_serializes_across_connections(test_engine):
    """The real advisory lock: a second holder must wait, then gets it."""
    import threading
    import time as _time
    from app.scanners.web.zap_baseline import postgres_zap_lock
    first_in = threading.Event(); release_first = threading.Event(); second_got = []

    def first():
        with postgres_zap_lock(_time.monotonic() + 30, poll_seconds=0.05):
            first_in.set(); release_first.wait(5)

    def second():
        first_in.wait(5)
        t0 = _time.monotonic()
        with postgres_zap_lock(_time.monotonic() + 30, poll_seconds=0.05):
            second_got.append(_time.monotonic() - t0)

    a, b = threading.Thread(target=first), threading.Thread(target=second)
    a.start(); b.start()
    first_in.wait(5); _time.sleep(0.4); release_first.set()
    a.join(10); b.join(10)
    assert second_got and second_got[0] >= 0.3                                      # it had to wait for the first job


def test_postgres_lock_wait_is_bounded(test_engine):
    import threading
    import time as _time
    from app.scanners.web.zap_baseline import postgres_zap_lock
    held = threading.Event(); done = threading.Event()

    def holder():
        with postgres_zap_lock(_time.monotonic() + 30, poll_seconds=0.05):
            held.set(); done.wait(5)
    t = threading.Thread(target=holder); t.start(); held.wait(5)
    try:
        with pytest.raises(ExecutionTimeout, match="busy"):
            with postgres_zap_lock(_time.monotonic() + 0.3, poll_seconds=0.05):
                pass
    finally:
        done.set(); t.join(10)


def test_spider_never_posts_forms_and_option_precedes_the_scan():
    """Day 2 live-lab finding: ZAP's spider posts forms by default. Every job
    disables it before the spider starts, so a passive baseline submits no data."""
    fake = FakeZap(alerts=[alert()])
    r = adapter(fake).run(JOB, target(), {"max_depth": 2, "spider_max_children": 5, "spider_max_minutes": 1})
    assert r.status is ExecutionStatus.SUCCEEDED, r.error
    names = fake.names()
    post = [p for c, _, n, p in fake.calls if n == "setOptionPostForm"]
    assert post == [{"Boolean": "false"}]
    assert names.index("spider/setOptionPostForm") < names.index("spider/scan")
