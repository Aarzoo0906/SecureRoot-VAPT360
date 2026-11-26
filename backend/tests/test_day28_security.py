"""Day 28: security hardening regressions - scanner availability, rate
limiting, audit immutability surface, permission boundaries."""
import uuid

import pytest
from sqlalchemy import select

from app.core import rate_limit
from app.core.config import get_settings
from app.models.asset import Asset
from app.models.enums import AssetType, ScanStatus, ScopeDecision
from app.models.scan_job import ScanJob
from app.models.scan_profile import ScanProfile
from app.reports import renderer
from app.schemas.scope import ScopeEntryCreate
from app.services import audit_service, scan_profile_service, scope_service
from tests.conftest import STRONG_PASSWORD

API = "/api/v1"


def jobs_url(project):
    return f"{API}/projects/{project.id}/scan-jobs"


def approve_asset(db, authorization, admin, asset):
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset.id, decision=ScopeDecision.INCLUDED), admin)
    return scope_service.approve_scope(db, authorization.id, admin)


def profile(db, key):
    return db.scalar(select(ScanProfile).where(ScanProfile.key == key))


# ==========================================================================
# Priority B: unimplemented scanners cannot be queued
# ==========================================================================
def test_unimplemented_profiles_are_refused_via_api(client, db, project_a, authorization, admin, analyst_headers, planned_profile):
    # Every roadmap adapter is implemented since Phase 1; `planned_profile` is a temporary planned one.
    asset = Asset(project_id=project_a.id, name="host", asset_type=AssetType.HOST, target="lab-host-1")
    db.add(asset); db.commit()
    approve_asset(db, authorization, admin, asset)
    before = db.scalar(select(ScanJob.id).limit(1))
    r = client.post(jobs_url(project_a), json={"asset_id": str(asset.id), "profile_id": str(planned_profile.id)}, headers=analyst_headers)
    assert r.status_code == 409 and "not available in this release" in r.json()["detail"]
    assert db.scalar(select(ScanJob.id).limit(1)) == before  # nothing queued


def test_retired_cloud_profiles_are_not_offered(client, db, analyst_headers):
    """2026-11-23: public/private cloud were removed. The migration deletes the
    two seeded cloud profiles, and the API never lists retired modules."""
    listed = client.get(f"{API}/scan-profiles?include_disabled=true", headers=analyst_headers)
    assert listed.status_code == 200
    assert {p["module"] for p in listed.json()} <= {"web", "api", "mobile", "network"}
    assert profile(db, "public-cloud-cis-l1") is None and profile(db, "private-cloud-cis") is None


@pytest.mark.parametrize("adapter,module", [("greenbone-import", "network")])
def test_import_adapters_can_never_be_queued(db, adapter, module):
    """Import adapters cannot back a profile at all; a row inserted by other
    means (seed, SQL) is still refused when queuing."""
    from app.models.enums import ScanModule
    from app.models.scan_profile import ScanProfile
    from app.services.exceptions import ConflictError, ValidationFailed
    with pytest.raises(ValidationFailed, match="imports reports"):
        scan_profile_service.create_profile(db, key=f"t-{adapter}", name="t", module=ScanModule(module), scanner_adapter=adapter, config={})
    row = ScanProfile(key=f"raw-{adapter}", name="raw", module=ScanModule(module), scanner_adapter=adapter, config={}, is_enabled=True)
    db.add(row); db.commit()
    asset_type = next(iter(scan_profile_service.supported_asset_types(row)))
    with pytest.raises(ConflictError, match="import adapter"):
        scan_profile_service.assert_profile_usable(row, asset_type)


def test_implemented_profiles_remain_available(client, db, project_a, authorization, admin, analyst_headers):
    web = Asset(project_id=project_a.id, name="w", asset_type=AssetType.WEB_APPLICATION, target="https://w.example.com")
    api = Asset(project_id=project_a.id, name="a", asset_type=AssetType.API, target="https://api.example.com")
    net = Asset(project_id=project_a.id, name="n", asset_type=AssetType.DOMAIN, target="n.example.com")
    db.add_all([web, api, net]); db.commit()
    for a in (web, api, net):
        scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=a.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, authorization.id, admin)
    for key, asset in (("web-passive", web), ("api-passive", api), ("api-openapi-checks", api), ("network-discovery", net)):
        r = client.post(jobs_url(project_a), json={"asset_id": str(asset.id), "profile_id": str(profile(db, key).id)}, headers=analyst_headers)
        assert r.status_code == 201, (key, r.text)


def test_planned_profiles_and_history_are_preserved(client, db, project_a, admin, analyst_headers, planned_profile):
    planned = planned_profile
    asset = Asset(project_id=project_a.id, name="Host", asset_type=AssetType.HOST, target="lab-host-2")
    db.add(asset); db.commit()
    old = ScanJob(project_id=project_a.id, asset_id=asset.id, profile_id=planned.id, module=planned.module, scanner=planned.scanner_adapter,
                  config=dict(planned.config), status=ScanStatus.FAILED, requested_by_id=admin.id, error_message="adapter not implemented")
    db.add(old); db.commit()
    listed = {p["key"]: p for p in client.get(f"{API}/scan-profiles", headers=analyst_headers).json()}
    assert listed["future-network-planned"]["adapter_implemented"] is False and listed["future-network-planned"]["is_enabled"] is True  # row untouched
    assert str(old.id) in {j["id"] for j in client.get(jobs_url(project_a), headers=analyst_headers).json()}
    r = client.post(f"{API}/scan-jobs/{old.id}/rerun", headers=analyst_headers)
    assert r.status_code == 409 and "not available" in r.json()["detail"]  # rerun cannot bypass


# ==========================================================================
# Priority C: rate limiting
# ==========================================================================
def _login(client, email, password):
    return client.post(f"{API}/auth/login", json={"email": email, "password": password})


def test_login_failures_are_limited_per_ip_and_account(client, analyst):
    for _ in range(rate_limit.LOGIN_FAILURES.max_hits):
        assert _login(client, analyst.email, "Wrong-Password-123").status_code == 401
    blocked = _login(client, analyst.email, STRONG_PASSWORD)  # even the right password waits
    assert blocked.status_code == 429 and int(blocked.headers["retry-after"]) > 0
    assert blocked.json()["detail"] == "Too many requests; try again later."
    assert analyst.email not in blocked.text
    # Another account from the same address is not locked by this one's failures.
    other = _login(client, "someone-else@example.com", "x" * 12)
    assert other.status_code == 401


def test_successful_login_resets_failures(client, analyst):
    for _ in range(rate_limit.LOGIN_FAILURES.max_hits - 1):
        _login(client, analyst.email, "Wrong-Password-123")
    assert _login(client, analyst.email, STRONG_PASSWORD).status_code == 200
    for _ in range(rate_limit.LOGIN_FAILURES.max_hits - 1):
        assert _login(client, analyst.email, "Wrong-Password-123").status_code == 401


def test_login_per_ip_ceiling_slows_spraying(client, monkeypatch):
    monkeypatch.setattr(rate_limit, "LOGIN_PER_IP", rate_limit.Limit("login-ip", 3, 300))
    codes = [_login(client, f"user{i}@example.com", "Wrong-Password-123").status_code for i in range(4)]
    assert codes == [401, 401, 401, 429]


def test_rate_limit_keys_never_contain_secrets(client, analyst):
    _login(client, analyst.email, "Sup3r-Secret-Password!")
    keys = " ".join(f"{b}|{k}" for b, k in rate_limit.limiter._hits)
    assert analyst.email not in keys and "Sup3r-Secret-Password" not in keys
    assert rate_limit.account_key(analyst.email) in keys  # hashed identifier only


def test_lockout_is_isolated_per_ip_unit():
    lim, L = rate_limit.SlidingWindowLimiter(), rate_limit.Limit("t", 2, 60)
    for _ in range(2):
        lim.record(L, "1.1.1.1|acct", now=0)
    assert lim.retry_after(L, "1.1.1.1|acct", now=1) == 59
    assert lim.retry_after(L, "2.2.2.2|acct", now=1) is None  # victim elsewhere unaffected
    assert lim.retry_after(L, "1.1.1.1|acct", now=61) is None  # window slides


def test_limiter_memory_is_bounded(monkeypatch):
    monkeypatch.setattr(rate_limit, "MAX_KEYS", 50)
    lim, L = rate_limit.SlidingWindowLimiter(), rate_limit.Limit("t", 5, 60)
    for i in range(500):
        lim.hit(L, f"k{i}", now=float(i))
    assert len(lim._hits) <= 50


@pytest.fixture
def approved(db, authorization, asset_a, admin):
    approve_asset(db, authorization, admin, asset_a)
    return asset_a


def test_job_creation_and_rerun_share_a_limit(client, db, project_a, approved, analyst_headers, monkeypatch):
    monkeypatch.setattr(rate_limit, "SCAN_JOB_CREATE", rate_limit.Limit("scan-job-create", 2, 600))
    body = {"asset_id": str(approved.id), "profile_id": str(profile(db, "network-discovery").id)}
    first = client.post(jobs_url(project_a), json=body, headers=analyst_headers)
    assert first.status_code == 201
    job = db.get(ScanJob, uuid.UUID(first.json()["id"]))
    job.status = ScanStatus.COMPLETED
    db.commit()
    assert client.post(f"{API}/scan-jobs/{job.id}/rerun", headers=analyst_headers).status_code == 201
    r = client.post(jobs_url(project_a), json=body, headers=analyst_headers)
    assert r.status_code == 429 and "retry-after" in r.headers
    assert client.post(f"{API}/scan-jobs/{job.id}/rerun", headers=analyst_headers).status_code == 429


def test_limits_are_per_user(client, db, project_a, approved, analyst_headers, admin_headers, monkeypatch):
    monkeypatch.setattr(rate_limit, "SCAN_JOB_CREATE", rate_limit.Limit("scan-job-create", 1, 600))
    body = {"asset_id": str(approved.id), "profile_id": str(profile(db, "network-discovery").id)}
    assert client.post(jobs_url(project_a), json=body, headers=analyst_headers).status_code == 201
    assert client.post(jobs_url(project_a), json=body, headers=analyst_headers).status_code == 429
    assert client.post(jobs_url(project_a), json=body, headers=admin_headers).status_code == 201


def test_report_generation_is_limited(client, project_a, asset_a, analyst_headers, monkeypatch):
    monkeypatch.setattr(rate_limit, "REPORT_PDF", rate_limit.Limit("report-pdf", 1, 300))
    monkeypatch.setattr(renderer, "render_pdf", lambda html: b"%PDF-1.7 test")  # no WeasyPrint needed here
    url = f"{API}/projects/{project_a.id}/reports/pdf"
    assert client.post(url, json={}, headers=analyst_headers).status_code == 200
    assert client.post(url, json={}, headers=analyst_headers).status_code == 429
    # Preview stays available (counts only, cheap).
    assert client.post(f"{API}/projects/{project_a.id}/reports/preview", json={}, headers=analyst_headers).status_code == 200


def test_comment_creation_is_limited(client, db, project_a, asset_a, analyst_headers, monkeypatch):
    from tests.test_finding_ingestion import finding, make_job, result
    from app.services import finding_service
    job = make_job(db, asset_a)
    finding_service.ingest_result(db, job, result(job, [finding(asset_a)]))
    db.commit()
    fid = client.get(f"{API}/findings", params={"project_id": str(project_a.id)}, headers=analyst_headers).json()["items"][0]["id"]
    monkeypatch.setattr(rate_limit, "COMMENT_CREATE", rate_limit.Limit("comment-create", 2, 60))
    codes = [client.post(f"{API}/findings/{fid}/comments", json={"body": f"note {i}"}, headers=analyst_headers).status_code for i in range(3)]
    assert codes == [201, 201, 429]


def test_rate_limiting_can_be_disabled(client, analyst, monkeypatch):
    monkeypatch.setattr(get_settings(), "rate_limit_enabled", False)
    for _ in range(rate_limit.LOGIN_FAILURES.max_hits + 3):
        assert _login(client, analyst.email, "Wrong-Password-123").status_code == 401


# ==========================================================================
# Priority D: no API can modify history; audit metadata is redacted
# ==========================================================================
@pytest.mark.parametrize("method,path", [
    ("PUT", "/audit-events"), ("PATCH", "/audit-events"), ("DELETE", "/audit-events"),
    ("PATCH", "/audit-events/{uuid}"), ("DELETE", "/audit-events/{uuid}"),
    ("PATCH", "/findings/{uuid}/history"), ("DELETE", "/findings/{uuid}/history"),
    ("PATCH", "/findings/{uuid}/comments"), ("DELETE", "/findings/{uuid}/comments"),
    ("PATCH", "/authorizations/{uuid}/approvals"), ("DELETE", "/authorizations/{uuid}/approvals"),
])
def test_history_has_no_mutation_routes(client, admin_headers, method, path):
    r = client.request(method, API + path.format(uuid=uuid.uuid4()), json={}, headers=admin_headers)
    assert r.status_code in (404, 405), (method, path, r.status_code)


def test_audit_metadata_and_detail_are_redacted(db, project_a):
    event = audit_service.record(db, "test.event", outcome="success", detail="login with password=Hunter2-Secret-9",
                                 project_id=project_a.id, metadata={"api_key": "sk-abcdefghijklmnopqrstuvwx", "note": "Bearer ABCDEFGH12345678"})
    assert "Hunter2" not in event.detail
    assert event.metadata_["api_key"] == "[REDACTED]" and "ABCDEFGH12345678" not in event.metadata_["note"]


# ==========================================================================
# Permission boundaries (viewer / analyst)
# ==========================================================================
@pytest.mark.parametrize("method,path", [
    ("POST", "/projects/{project}/reports/preview"), ("POST", "/projects/{project}/reports/pdf"),
    ("GET", "/audit-events"), ("GET", "/users"), ("POST", "/clients"),
    # Task 4 (2026-11-25): write routes stay refused for viewers
    ("PATCH", "/projects/{project}"), ("DELETE", "/projects/{project}"), ("POST", "/projects/{project}/assets"),
    ("POST", "/projects/{project}/authorizations"), ("POST", "/projects/{project}/scan-jobs"),
    ("POST", "/projects/{project}/members"), ("POST", "/findings/bulk-status"),
    ("GET", "/organization/users"), ("GET", "/organization/invitations"), ("GET", "/platform/users"),
])
def test_viewer_boundaries(client, project_a, viewer_headers, method, path):
    r = client.request(method, API + path.format(project=project_a.id), json={}, headers=viewer_headers)
    assert r.status_code == 403, (method, path, r.status_code)


@pytest.mark.parametrize("path", [
    "/projects/{project}/scan-jobs", "/projects/{project}", "/projects/{project}/assets",
    "/projects/{project}/authorizations", "/scan-profiles",
])
def test_viewer_member_reads_project_data(client, project_a, viewer_headers, admin_headers, path):
    """Task 4 (2026-11-25): read access for a viewer MEMBER of the project; a
    project of the same organisation the viewer is NOT assigned to stays
    invisible (404). (The shared fixture viewer is a member of both fixture
    projects, so the unassigned project is created here through the API.)"""
    assert client.get(API + path.format(project=project_a.id), headers=viewer_headers).status_code == 200, path
    if "{project}" in path:
        other = client.post(f"{API}/clients/{project_a.client_id}/projects", json={"name": "Unassigned project"},
                            headers=admin_headers)
        assert other.status_code == 201, other.text
        assert client.get(API + path.format(project=other.json()["id"]), headers=viewer_headers).status_code == 404, path


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/clients", {"name": "x"}), ("PATCH", "/projects/{project}", {"name": "x"}),
    ("POST", "/projects/{project}/assets", {"name": "x", "asset_type": "domain", "target": "x.example.com"}),
    ("POST", "/projects/{project}/authorizations", {}), ("GET", "/audit-events", None), ("GET", "/users", None),
])
def test_analyst_boundaries(client, project_a, analyst_headers, method, path, body):
    r = client.request(method, API + path.format(project=project_a.id), json=body, headers=analyst_headers)
    assert r.status_code == 403, (method, path, r.status_code)
