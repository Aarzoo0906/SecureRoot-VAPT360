"""Day 27: end-to-end workflow through the HTTP API and the real worker.

WHAT IS REAL: every HTTP route (auth, clients, projects, assets,
authorizations, scope, profiles, jobs, findings, comments, status, history,
rerun, comparison, reports, audit), the scope/authorization service, the
database queue and claim, the ScanWorker (lease, pre-run re-validation,
execution, ingestion, audit), finding identity/dedup/redaction, PDF rendering.

WHAT IS NOT: no scanner runs. `StandInZap` is a TEST STAND-IN registered under
the `zap-baseline` id so the worker's profile/adapter checks apply unchanged;
it returns synthetic, scripted findings and never opens a socket. Nothing here
is evidence that ZAP itself works (that is covered by tests/test_zap_adapter.py
with a fake ZAP API, and was never executed against a live target).
"""
import io
import json
import socket
import uuid

import pytest
from sqlalchemy import select

from app.models.audit_event import AuditEvent
from app.models.enums import AssetType, Confidence, ScanModule, ScanStatus, Severity
from app.models.scan_job import ScanJob
from app.reports import renderer
from app.scanners.base import AdapterCapabilities, ScannerAdapter
from app.scanners.errors import ScannerExecutionFailure
from app.scanners.registry import AdapterRegistry
from app.scanners.schemas import EvidenceReference, ExecutionMode, NormalizedFinding, RawOutput
from tests.conftest import authorization_body
from tests.test_worker import make_worker

API = "/api/v1"
TOKEN = "Bearer E2ESECRET-0123456789abcdefABCDEF"
PASSWORD = "password=E2E-Hunter2-Pass"


class StandInZap(ScannerAdapter):
    """TEST STAND-IN for zap-baseline: scripted results, no network, no ZAP."""

    capabilities = AdapterCapabilities(
        scanner_id="zap-baseline", display_name="TEST STAND-IN (no ZAP)", module=ScanModule.WEB,
        asset_types=frozenset({AssetType.WEB_APPLICATION}), execution_mode=ExecutionMode.HTTP_API, implemented=True)

    def __init__(self):
        self.runs: list = []
        self.targets: list[str] = []

    def validate_config(self, config):
        return dict(config)

    def execute(self, request):
        self.targets.append(request.target.target)
        run = self.runs.pop(0)
        if isinstance(run, Exception):
            raise run
        return RawOutput(format="json", content=json.dumps(run), scanner_version="standin-1")

    def parse(self, raw, request):
        return [NormalizedFinding(
            title=f["title"], severity=Severity(f["severity"]), severity_source="scanner", scanner_severity=f["severity"],
            confidence=Confidence.FIRM, asset_id=request.target.asset_id, scanner="zap-baseline", scanner_finding_id=f["rule"],
            location=f["location"], cwe_id=f.get("cwe"), description=f.get("description"), remediation=f.get("remediation"),
            evidence=[EvidenceReference(kind="excerpt", reference=f"standin/{i}", excerpt=f.get("excerpt"))] if f.get("excerpt") else [],
        ) for i, f in enumerate(json.loads(raw.content))]


@pytest.fixture
def standin():
    return StandInZap()


@pytest.fixture
def e2e_worker(db, standin):
    reg = AdapterRegistry()
    reg.register(standin)
    return make_worker(db, "worker-e2e", registry=reg)


F_XFO = {"rule": "10020", "title": "Missing Anti-clickjacking Header", "severity": "medium", "location": "https://shop.e2e.example/",
         "cwe": "CWE-1021", "description": "X-Frame-Options is not set.", "remediation": "Send X-Frame-Options: DENY.",
         "excerpt": f"GET / | Authorization: {TOKEN} | header absent"}
F_CSP = {"rule": "10038", "title": "CSP Header Not Set", "severity": "low", "location": "https://shop.e2e.example/",
         "description": f"No CSP. Debug note {PASSWORD}", "excerpt": "Content-Security-Policy absent"}
F_XSS = {"rule": "40012", "title": "Cross Site Scripting (Reflected)", "severity": "high", "location": "https://shop.e2e.example/search",
         "excerpt": "<script>alert(1)</script> reflected"}


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text)
    return r.json() if r.content and r.headers.get("content-type", "").startswith("application/json") else r


def _setup_project(client, admin_headers, name="E2E Web Assessment"):
    c = _ok(client.post(f"{API}/clients", json={"name": f"{name} Client {uuid.uuid4().hex[:6]}"}, headers=admin_headers), 201)
    p = _ok(client.post(f"{API}/clients/{c['id']}/projects", json={"name": name}, headers=admin_headers), 201)
    shop = _ok(client.post(f"{API}/projects/{p['id']}/assets", json={"name": "Shop", "asset_type": "web_application",
                                                                      "target": "https://shop.e2e.example"}, headers=admin_headers), 201)
    admin_ui = _ok(client.post(f"{API}/projects/{p['id']}/assets", json={"name": "Admin UI", "asset_type": "web_application",
                                                                          "target": "https://admin.e2e.example"}, headers=admin_headers), 201)
    auth = _ok(client.post(f"{API}/projects/{p['id']}/authorizations", json=authorization_body(), headers=admin_headers), 201)
    _ok(client.post(f"{API}/authorizations/{auth['id']}/scope", json={"asset_id": shop["id"], "decision": "included"}, headers=admin_headers), 201)
    _ok(client.post(f"{API}/authorizations/{auth['id']}/scope", json={"asset_id": admin_ui["id"], "decision": "excluded",
                                                                       "reason": "production admin panel"}, headers=admin_headers), 201)
    _ok(client.post(f"{API}/authorizations/{auth['id']}/approve", headers=admin_headers), 201)
    profile = next(x for x in _ok(client.get(f"{API}/scan-profiles", headers=admin_headers)) if x["key"] == "web-passive")
    # Day 28: the admin assigns the team (every non-admin user, at their global role).
    for u in _ok(client.get(f"{API}/users", headers=admin_headers)):
        if u["role"] != "admin":
            _ok(client.post(f"{API}/projects/{p['id']}/members", json={"user_id": u["id"], "role": u["role"]}, headers=admin_headers), 201)
    return c, p, shop, admin_ui, auth, profile


def _queue(client, project, asset, profile, headers):
    return client.post(f"{API}/projects/{project['id']}/scan-jobs", json={"asset_id": asset["id"], "profile_id": profile["id"]}, headers=headers)


# ==========================================================================
# 1. The complete workflow
# ==========================================================================
def test_complete_web_assessment_workflow(client, db, admin_headers, analyst_headers, viewer_headers, e2e_worker, standin):
    # Roles on management endpoints
    assert client.post(f"{API}/clients", json={"name": "Nope"}, headers=analyst_headers).status_code == 403
    assert client.post(f"{API}/clients", json={"name": "Nope"}, headers=viewer_headers).status_code == 403
    assert client.get(f"{API}/clients").status_code == 401

    _, project, shop, admin_ui, auth, profile = _setup_project(client, admin_headers)
    pid = project["id"]

    # Scope: excluded asset refused; viewer cannot queue; approved asset queued
    r = _queue(client, project, admin_ui, profile, analyst_headers)
    assert r.status_code == 409 and "asset_excluded" in r.json()["detail"]
    assert _queue(client, project, shop, profile, viewer_headers).status_code == 403
    job1 = _ok(_queue(client, project, shop, profile, analyst_headers), 201)
    assert job1["status"] == "queued" and job1["authorization_id"] == auth["id"]

    # Worker: claim -> re-validate -> execute (stand-in) -> ingest -> complete
    standin.runs = [[F_XFO, F_CSP, F_XFO]]  # XFO twice: deduplicated to one finding
    assert e2e_worker.run_once(db).status is ScanStatus.COMPLETED
    assert standin.targets == ["https://shop.e2e.example"]
    types = [e.event_type for e in db.scalars(select(AuditEvent).where(AuditEvent.scan_job_id == uuid.UUID(job1["id"]))
                                               .order_by(AuditEvent.occurred_at, AuditEvent.id))]
    assert types == ["scan_job.queued", "scan_job.claimed", "authorization.revalidated", "execution.started",
                     "findings.ingested", "execution.completed"]

    # Findings: project-scoped, deduplicated, evidence and text redacted; viewer can read
    page = _ok(client.get(f"{API}/findings", params={"project_id": pid}, headers=viewer_headers))
    assert page["total"] == 2
    xfo = next(f for f in page["items"] if f["scanner_reference"] == "10020")
    detail = client.get(f"{API}/findings/{xfo['id']}", headers=viewer_headers)
    assert detail.status_code == 200 and "E2ESECRET" not in detail.text and "[REDACTED]" in detail.json()["evidence_excerpt"]
    assert detail.json()["project_name"] == "E2E Web Assessment"

    # Review: comment (viewer refused), stale-safe status change, history
    assert client.post(f"{API}/findings/{xfo['id']}/comments", json={"body": "viewer"}, headers=viewer_headers).status_code == 403
    _ok(client.post(f"{API}/findings/{xfo['id']}/comments", json={"body": "Reproduced in staging."}, headers=analyst_headers), 201)
    _ok(client.patch(f"{API}/findings/{xfo['id']}/status", json={"status": "confirmed", "expected_status": "open"}, headers=analyst_headers))
    assert client.patch(f"{API}/findings/{xfo['id']}/status", json={"status": "in_progress", "expected_status": "open"},
                        headers=admin_headers).status_code == 409
    history = _ok(client.get(f"{API}/findings/{xfo['id']}/history", headers=viewer_headers))
    assert [h["to_status"] for h in history] == ["open", "confirmed"]

    # Rerun -> second worker run with changed results -> comparison
    job2 = _ok(client.post(f"{API}/scan-jobs/{job1['id']}/rerun", headers=analyst_headers), 201)
    assert job2["id"] != job1["id"]
    standin.runs = [[{**F_XFO, "severity": "high"}, F_XSS]]  # XFO escalates, CSP gone, XSS new
    assert e2e_worker.run_once(db).status is ScanStatus.COMPLETED
    cmp_ = _ok(client.get(f"{API}/projects/{pid}/scan-jobs/{job2['id']}/comparison", params={"baseline_job_id": job1["id"]},
                          headers=analyst_headers))
    assert {k: cmp_["counts"][k] for k in ("new", "severity_increased", "no_longer_observed", "unchanged")} == \
        {"new": 1, "severity_increased": 1, "no_longer_observed": 1, "unchanged": 0}
    gone = next(i for i in cmp_["items"] if i["category"] == "no_longer_observed")
    assert gone["current_status"] == "open" and gone["analyst_verdict"] is None  # not declared resolved

    # History with filters and total
    hist = client.get(f"{API}/projects/{pid}/scan-jobs", params={"status": "completed", "asset_id": shop["id"]}, headers=analyst_headers)
    assert hist.headers["x-total-count"] == "2" and {j["finding_count"] for j in hist.json()} == {2}

    # PDF: preview and generation from these records
    prev = _ok(client.post(f"{API}/projects/{pid}/reports/preview", json={}, headers=analyst_headers))
    assert prev["finding_count"] == 3 and prev["assets_assessed"] == 1 and prev["assets_in_authorized_scope"] == 1
    if renderer.renderer_available():
        pypdf = pytest.importorskip("pypdf")
        pdf = client.post(f"{API}/projects/{pid}/reports/pdf", json={}, headers=analyst_headers)
        assert pdf.status_code == 200
        text = " ".join(" ".join(p.extract_text().split()) for p in pypdf.PdfReader(io.BytesIO(pdf.content)).pages)
        assert "Cross Site Scripting (Reflected)" in text and "Reproduced in staging." in text
        assert "E2ESECRET" not in text and "Hunter2" not in text and "<script>alert(1)</script>" in text  # literal text

    # Audit: admin only; contains the full chain, no secrets
    assert client.get(f"{API}/audit-events", params={"project_id": pid}, headers=analyst_headers).status_code == 403
    audit = client.get(f"{API}/audit-events", params={"project_id": pid, "limit": 500}, headers=admin_headers)
    kinds = {e["event_type"] for e in audit.json()}
    assert {"scan_job.queued", "scan_job.rerun", "findings.ingested", "finding.status_changed", "finding.comment_added",
            "report.generated" if renderer.renderer_available() else "scan_job.queued"} <= kinds
    assert "E2ESECRET" not in audit.text and "Hunter2" not in audit.text and "Reproduced in staging" not in audit.text


# ==========================================================================
# 2. Cross-project isolation through the API
# ==========================================================================
def test_cross_project_isolation(client, db, admin_headers, analyst_headers, e2e_worker, standin):
    _, pa, shop_a, _, _, profile = _setup_project(client, admin_headers, "Project Alpha")
    _, pb, shop_b, _, _, _ = _setup_project(client, admin_headers, "Project Beta")
    ja = _ok(_queue(client, pa, shop_a, profile, analyst_headers), 201)
    jb = _ok(_queue(client, pb, shop_b, profile, analyst_headers), 201)
    standin.runs = [[F_XFO], [F_XSS]]
    e2e_worker.run_once(db), e2e_worker.run_once(db)

    # An asset of B cannot be queued, compared or reported under A
    assert _queue(client, pa, shop_b, profile, analyst_headers).status_code == 422
    r = client.get(f"{API}/projects/{pa['id']}/scan-jobs/{ja['id']}/comparison", params={"baseline_job_id": jb["id"]}, headers=analyst_headers)
    assert r.status_code == 404 and r.json()["detail"] == "Scan job not found"
    assert client.post(f"{API}/projects/{pa['id']}/reports/preview", json={"asset_ids": [shop_b["id"]]}, headers=analyst_headers).status_code == 422
    # Project-filtered lists never return the other project's rows
    a_titles = {f["title"] for f in _ok(client.get(f"{API}/findings", params={"project_id": pa["id"]}, headers=analyst_headers))["items"]}
    assert a_titles == {"Missing Anti-clickjacking Header"}
    a_jobs = {j["id"] for j in _ok(client.get(f"{API}/projects/{pa['id']}/scan-jobs", headers=analyst_headers))}
    assert a_jobs == {ja["id"]}
    events = _ok(client.get(f"{API}/audit-events", params={"project_id": pa["id"], "limit": 500}, headers=admin_headers))
    assert all(e["project_id"] in (pa["id"], None) for e in events) and not any(e["scan_job_id"] == jb["id"] for e in events)


# ==========================================================================
# 3. Worker pre-run re-validation (Day 26 fix included)
# ==========================================================================
def _job_row(db, job):
    return db.get(ScanJob, uuid.UUID(job["id"]))


def test_worker_refuses_target_changed_after_queueing(client, db, admin_headers, analyst_headers, e2e_worker, standin):
    _, p, shop, _, _, profile = _setup_project(client, admin_headers)
    job = _ok(_queue(client, p, shop, profile, analyst_headers), 201)
    _ok(client.patch(f"{API}/assets/{shop['id']}", json={"target": "https://unapproved.e2e.example"}, headers=admin_headers))
    standin.runs = [[F_XFO]]
    e2e_worker.run_once(db)
    row = _job_row(db, job)
    # K10 (2026-11-23): the edit now also invalidates the approval outright (stricter).
    assert row.status is ScanStatus.FAILED
    assert ("target changed after approval" in row.error_message
            or "invalidated (asset target changed)" in row.error_message)
    denial = db.scalar(select(AuditEvent).where(AuditEvent.scan_job_id == row.id, AuditEvent.event_type == "authorization.revalidation"))
    assert denial.outcome == "denied" and denial.metadata_["reason"] in ("target_changed_since_approval", "approval_invalidated")
    assert standin.targets == []  # the scanner was never invoked


def test_worker_refuses_revoked_authorization_after_queueing(client, db, admin_headers, analyst_headers, e2e_worker, standin):
    _, p, shop, _, auth, profile = _setup_project(client, admin_headers)
    job = _ok(_queue(client, p, shop, profile, analyst_headers), 201)
    _ok(client.post(f"{API}/authorizations/{auth['id']}/revoke", json={"reason": "engagement ended"}, headers=admin_headers))
    standin.runs = [[F_XFO]]
    e2e_worker.run_once(db)
    row = _job_row(db, job)
    assert row.status is ScanStatus.FAILED and "revoked" in row.error_message and standin.targets == []


def test_cancelled_job_is_never_claimed(client, db, admin_headers, analyst_headers, e2e_worker, standin):
    _, p, shop, _, _, profile = _setup_project(client, admin_headers)
    job = _ok(_queue(client, p, shop, profile, analyst_headers), 201)
    _ok(client.post(f"{API}/scan-jobs/{job['id']}/cancel", json={"reason": "wrong window"}, headers=analyst_headers))
    assert e2e_worker.run_once(db) is None and standin.targets == []
    assert _job_row(db, job).status is ScanStatus.CANCELLED


# ==========================================================================
# 4. Secret leakage through an adapter failure
# ==========================================================================
def test_adapter_failure_text_is_redacted_everywhere(client, db, admin_headers, analyst_headers, e2e_worker, standin):
    """An adapter that breaks the 'redact before raising' contract must still
    not leak a credential into the job, the history API or the audit log."""
    _, p, shop, _, _, profile = _setup_project(client, admin_headers)
    job = _ok(_queue(client, p, shop, profile, analyst_headers), 201)
    standin.runs = [ScannerExecutionFailure(f"upstream refused Authorization: {TOKEN} with {PASSWORD}")]
    e2e_worker.run_once(db)
    row = _job_row(db, job)
    assert row.status is ScanStatus.FAILED
    surfaces = [row.error_message or "",
                client.get(f"{API}/scan-jobs/{job['id']}", headers=analyst_headers).text,
                client.get(f"{API}/projects/{p['id']}/scan-jobs", headers=analyst_headers).text,
                client.get(f"{API}/audit-events", params={"scan_job_id": job["id"]}, headers=admin_headers).text]
    for text in surfaces:
        assert "E2ESECRET" not in text and "Hunter2" not in text, text


# ==========================================================================
# 5. Malformed and oversized input
# ==========================================================================
@pytest.mark.parametrize("method,path,body", [
    ("post", "/clients", {"name": "x" * 201}),
    ("post", "/clients", {"name": "ok", "unexpected": 1}),
    ("post", "/clients/{client}/projects", {"name": "p", "description": "d" * 10_001}),
    ("post", "/projects/{project}/assets", {"name": "a", "asset_type": "web_application", "target": "ftp://x.example"}),
    ("post", "/projects/{project}/assets", {"name": "a", "asset_type": "web_application", "target": "https://" + "a" * 600 + ".example"}),
    ("post", "/projects/{project}/scan-jobs", {"asset_id": "{asset}", "profile_id": "{profile}", "config_overrides": {f"k{i}": 1 for i in range(21)}}),
    ("post", "/projects/{project}/scan-jobs", {"asset_id": "{asset}", "profile_id": "{profile}", "config_overrides": {"command": "rm -rf /"}}),
    ("post", "/projects/{project}/reports/pdf", {"severities": ["x"] * 50}),
])
def test_malformed_and_oversized_input_rejected(client, admin_headers, method, path, body):
    c, p, shop, _, _, profile = _setup_project(client, admin_headers)
    ids = {"client": c["id"], "project": p["id"], "asset": shop["id"], "profile": profile["id"]}
    path = path.format(**ids)
    body = json.loads(json.dumps(body).replace("{asset}", ids["asset"]).replace("{profile}", ids["profile"]))
    r = getattr(client, method)(f"{API}{path}", json=body, headers=admin_headers)
    assert r.status_code == 422, (path, r.status_code, r.text[:200])
    assert "Traceback" not in r.text


def test_no_network_during_reporting_and_comparison(client, db, admin_headers, analyst_headers, e2e_worker, standin, monkeypatch):
    _, p, shop, _, _, profile = _setup_project(client, admin_headers)
    j1 = _ok(_queue(client, p, shop, profile, analyst_headers), 201)
    standin.runs = [[F_XFO], [F_XSS]]
    e2e_worker.run_once(db)
    j2 = _ok(client.post(f"{API}/scan-jobs/{j1['id']}/rerun", headers=analyst_headers), 201)
    e2e_worker.run_once(db)

    def refuse(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    _ok(client.get(f"{API}/projects/{p['id']}/scan-jobs/{j2['id']}/comparison", params={"baseline_job_id": j1["id"]}, headers=analyst_headers))
    _ok(client.post(f"{API}/projects/{p['id']}/reports/preview", json={}, headers=analyst_headers))
    if renderer.renderer_available():
        assert client.post(f"{API}/projects/{p['id']}/reports/pdf", json={}, headers=analyst_headers).status_code == 200


# ==========================================================================
# Day 27 defect D27-1 regression: credentials in error text
# ==========================================================================
def test_safe_detail_and_sanitize_error_redact_before_truncating():
    from app.scanners.errors import ScannerExecutionFailure, safe_detail
    from app.services.scan_job_service import sanitize_error
    for text in (safe_detail(f"x Authorization: {TOKEN}"), ScannerExecutionFailure(f"y {PASSWORD}").detail,
                 sanitize_error(f"z {TOKEN}"), sanitize_error("a" * 280 + f" Authorization: {TOKEN}")):
        assert "E2ESECRET" not in text and "Hunter2" not in text
    assert sanitize_error(None) is None and safe_detail("") == "adapter error"


# ==========================================================================
# API category: specification import never reaches the network
# ==========================================================================
SPEC_YAML = """openapi: 3.0.3
info: {title: E2E Billing, version: "1"}
servers: [{url: "https://api.e2e.example"}]
paths:
  /invoices:
    post:
      requestBody:
        content:
          application/json:
            schema: {$ref: "#/components/schemas/Invoice"}
      responses: {"201": {description: created}}
components:
  schemas:
    Invoice: {type: object, properties: {amount: {type: number, example: 10}}}
"""


def test_specification_import_and_checks_are_offline(client, db, admin_headers, analyst_headers, monkeypatch):
    c = _ok(client.post(f"{API}/clients", json={"name": f"Spec Client {uuid.uuid4().hex[:6]}"}, headers=admin_headers), 201)
    p = _ok(client.post(f"{API}/clients/{c['id']}/projects", json={"name": "E2E API"}, headers=admin_headers), 201)
    for u in _ok(client.get(f"{API}/users", headers=admin_headers)):  # Day 28: team membership
        if u["role"] != "admin":
            _ok(client.post(f"{API}/projects/{p['id']}/members", json={"user_id": u["id"], "role": u["role"]}, headers=admin_headers), 201)
    api = _ok(client.post(f"{API}/projects/{p['id']}/assets", json={"name": "Billing API", "asset_type": "api",
                                                                     "target": "https://api.e2e.example"}, headers=admin_headers), 201)
    calls = []

    def refuse(*a, **k):
        calls.append(a)
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)

    base = f"{API}/assets/{api['id']}/specifications"
    _ok(client.post(f"{base}/validate", json={"content": SPEC_YAML, "format": "yaml"}, headers=analyst_headers))
    spec = _ok(client.post(base, json={"content": SPEC_YAML, "format": "yaml", "acknowledged": True}, headers=analyst_headers), 201)
    assert spec["version"] == 1 and spec["operation_count"] == 1
    external = SPEC_YAML.replace("#/components/schemas/Invoice", "https://evil.e2e.example/schemas/invoice.json")
    r = client.post(f"{base}/validate", json={"content": external, "format": "yaml"}, headers=analyst_headers)
    assert r.status_code in (200, 422) and (r.status_code == 422 or r.json().get("valid") is False)
    assert client.post(base, json={"content": external, "format": "yaml", "acknowledged": True}, headers=analyst_headers).status_code == 422
    assert client.post(f"{base}/validate", json={"content": "{not json", "format": "json"}, headers=analyst_headers).status_code in (200, 422)
    assert calls == []  # no socket was opened by validation, import or rejection
