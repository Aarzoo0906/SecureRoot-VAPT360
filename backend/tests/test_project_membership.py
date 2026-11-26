"""Day 28: project membership and project-level access isolation.

Users created here get ONLY the memberships each test grants explicitly
(never the fixture backfill), so the isolation boundaries are real.
"""
import importlib.util
import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import select, text

from app.core.config import get_settings
from app.models.api_specification import ApiSpecification
from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.enums import AssetType, ScanStatus, ScopeDecision, UserRole
from app.models.finding import Finding
from app.models.project_member import ProjectMember
from app.models.scan_job import ScanJob
from app.models.scan_profile import ScanProfile
from app.schemas.api_specification import SpecificationImportRequest
from app.schemas.scope import ScopeEntryCreate
from app.services import auth_service, finding_service, openapi_service, scan_profile_service, scope_service
from tests.conftest import STRONG_PASSWORD, _make_asset, _make_project
from tests.test_finding_ingestion import finding, result

API = "/api/v1"
SPEC = json.dumps({"openapi": "3.0.3", "info": {"title": "T", "version": "1"}, "servers": [{"url": "https://api.a.example"}],
                   "paths": {"/x": {"get": {"responses": {"200": {"description": "ok"}}}}}})


def _user(db, email, role=UserRole.ANALYST):
    return auth_service.register_user(db, organization_id=auth_service.default_organization_id(db), email=email, full_name=email.split("@")[0].title(), password=STRONG_PASSWORD, role=role)


def _headers(client, user):
    r = client.post(f"{API}/auth/login", json={"email": user.email, "password": STRONG_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _member(db, project, user, role):
    db.add(ProjectMember(project_id=project.id, user_id=user.id, role=role))
    db.commit()


@pytest.fixture
def world(db, client, admin, authorization):
    """Project A (with an approved asset, a completed job with a finding, a
    comment and an API specification) and project B, each with its own team."""
    pa = db.get(type(authorization.project), authorization.project_id)
    pb = _make_project(db, admin, "B-world")
    a_asset = _make_asset(db, pa, "web.a.example")
    b_asset = _make_asset(db, pb, "web.b.example")
    api_asset = Asset(project_id=pa.id, name="API", asset_type=AssetType.API, target="https://api.a.example")
    db.add(api_asset); db.commit()
    for asset in (a_asset, api_asset):
        scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset.id, decision=ScopeDecision.INCLUDED), admin)
    approval = scope_service.approve_scope(db, authorization.id, admin)
    profile = db.scalar(select(ScanProfile).where(ScanProfile.key == "network-discovery"))
    job = ScanJob(project_id=pa.id, asset_id=a_asset.id, profile_id=profile.id, module=profile.module, scanner=profile.scanner_adapter,
                  config=scan_profile_service.effective_config(profile, None), status=ScanStatus.RUNNING, requested_by_id=admin.id,
                  authorization_id=authorization.id, scope_approval_id=approval.id)
    db.add(job); db.commit()
    finding_service.ingest_result(db, job, result(job, [finding(a_asset, rule="SECRET-A", title="Project A only finding", scanner="nmap-discovery")]))
    job.status = ScanStatus.COMPLETED
    db.commit()
    f = db.scalar(select(Finding).where(Finding.project_id == pa.id))
    spec = openapi_service.import_specification(db, api_asset.id, SpecificationImportRequest(content=SPEC, acknowledged=True), admin)

    alice, bob = _user(db, "alice@a.example"), _user(db, "bob@b.example")
    victor = _user(db, "victor@b.example", UserRole.VIEWER)
    carol = _user(db, "carol@a.example")  # analyst globally, viewer on A
    _member(db, pa, alice, "analyst")
    _member(db, pb, bob, "analyst")
    _member(db, pb, victor, "viewer")
    _member(db, pa, carol, "viewer")
    c_ok = client.post(f"{API}/findings/{f.id}/comments", json={"body": "A-only comment"}, headers=_headers(client, alice))
    assert c_ok.status_code == 201, c_ok.text
    return {"pa": pa, "pb": pb, "a_asset": a_asset, "b_asset": b_asset, "api_asset": api_asset, "job": job, "finding": f,
            "spec": spec, "auth": authorization, "profile": profile, "alice": alice, "bob": bob, "victor": victor, "carol": carol,
            "approval": approval}


def a_routes(w):
    """Every read route that exposes a project-A resource, by id."""
    pa, job, f, spec, asset, auth = w["pa"].id, w["job"].id, w["finding"].id, w["spec"].id, w["a_asset"].id, w["auth"].id
    return [
        ("GET", f"/projects/{pa}"), ("GET", f"/projects/{pa}/assets"), ("GET", f"/projects/{pa}/authorizations"),
        ("GET", f"/projects/{pa}/scan-jobs"), ("GET", f"/projects/{pa}/scan-jobs/{job}/comparison?baseline_job_id={job}"),
        ("GET", f"/clients/{w['pa'].client_id}"), ("GET", f"/clients/{w['pa'].client_id}/projects"),
        ("GET", f"/assets/{asset}"), ("GET", f"/assets/{asset}/authorization-status"),
        ("GET", f"/authorizations/{auth}"), ("GET", f"/authorizations/{auth}/scope"), ("GET", f"/authorizations/{auth}/approvals"),
        ("GET", f"/scan-jobs/{job}"),
        ("GET", f"/findings/{f}"), ("GET", f"/findings/{f}/occurrences"), ("GET", f"/findings/{f}/history"), ("GET", f"/findings/{f}/comments"),
        ("GET", f"/findings?project_id={pa}"), ("GET", f"/findings/summary?project_id={pa}"),
        ("GET", f"/assets/{w['api_asset'].id}/specifications"), ("GET", f"/specifications/{spec}"),
        ("GET", f"/specifications/{spec}/document"), ("GET", f"/specifications/{spec}/inventory"),
        ("POST", f"/projects/{pa}/reports/preview"),
    ]


def a_writes(w):
    pa, job, f = w["pa"].id, w["job"].id, w["finding"].id
    return [
        ("POST", f"/projects/{pa}/scan-jobs", {"asset_id": str(w["a_asset"].id), "profile_id": str(w["profile"].id)}),
        ("POST", f"/scan-jobs/{job}/rerun", None), ("POST", f"/scan-jobs/{job}/cancel", {}),
        ("PATCH", f"/findings/{f}/status", {"status": "confirmed"}), ("POST", f"/findings/{f}/comments", {"body": "x"}),
        ("POST", f"/projects/{pa}/reports/pdf", {}),
        ("POST", f"/assets/{w['api_asset'].id}/specifications/validate", {"content": SPEC}),
        ("POST", f"/assets/{w['api_asset'].id}/specifications", {"content": SPEC, "acknowledged": True}),
    ]


# ==========================================================================
# Non-members: uniform 404, no data
# ==========================================================================
def test_non_member_gets_404_on_every_project_a_route(client, world):
    bob = _headers(client, world["bob"])
    for method, path in a_routes(world):
        r = client.request(method, API + path, json={} if method == "POST" else None, headers=bob)
        assert r.status_code == 404, (method, path, r.status_code, r.text[:200])
        assert "Project A only" not in r.text and "A-only comment" not in r.text


def test_non_member_cannot_write_to_project_a(client, db, world):
    bob = _headers(client, world["bob"])
    before = db.scalar(select(ScanJob.id).where(ScanJob.project_id == world["pa"].id).order_by(ScanJob.created_at.desc()).limit(1))
    for method, path, body in a_writes(world):
        r = client.request(method, API + path, json=body, headers=bob)
        assert r.status_code == 404, (method, path, r.status_code, r.text[:200])
    assert db.scalar(select(ScanJob.id).where(ScanJob.project_id == world["pa"].id).order_by(ScanJob.created_at.desc()).limit(1)) == before
    db.refresh(world["finding"])
    assert world["finding"].status.value == "open"


def test_unfiltered_lists_hide_other_projects(client, world):
    for user in ("bob", "victor"):
        h = _headers(client, world[user])
        listed = client.get(f"{API}/findings", headers=h).json()
        assert listed["total"] == 0 and listed["items"] == []
        assert client.get(f"{API}/findings/summary", headers=h).json()["total"] == 0
    bob = _headers(client, world["bob"])
    assert {p["id"] for p in client.get(f"{API}/projects", headers=bob).json()} == {str(world["pb"].id)}
    assert {c["id"] for c in client.get(f"{API}/clients", headers=bob).json()} == {str(world["pb"].client_id)}


def test_cross_project_id_substitution(client, world):
    """A's ids under B's project path (where B is visible) never resolve."""
    bob = _headers(client, world["bob"])
    pb, job = world["pb"].id, world["job"].id
    assert client.get(f"{API}/projects/{pb}/scan-jobs/{job}/comparison?baseline_job_id={job}", headers=bob).status_code == 404
    r = client.post(f"{API}/projects/{pb}/scan-jobs", json={"asset_id": str(world["a_asset"].id), "profile_id": str(world["profile"].id)}, headers=bob)
    assert r.status_code == 422  # asset belongs to a different project
    r = client.post(f"{API}/projects/{pb}/reports/preview", json={"asset_ids": [str(world["a_asset"].id)]}, headers=bob)
    assert r.status_code == 422 and str(world["a_asset"].id) not in r.text
    assert client.get(f"{API}/findings?project_id={pb}&asset_id={world['a_asset'].id}", headers=bob).json()["total"] == 0


# ==========================================================================
# Members: analyst, viewer, downgraded analyst
# ==========================================================================
def test_analyst_member_reads_and_works_in_own_project(client, world):
    alice = _headers(client, world["alice"])
    for method, path in [r for r in a_routes(world) if "comparison" not in r[1]]:  # comparison: see below
        r = client.request(method, API + path, json={} if method == "POST" else None, headers=alice)
        assert r.status_code == 200, (method, path, r.status_code, r.text[:200])
    assert client.patch(f"{API}/findings/{world['finding'].id}/status", json={"status": "confirmed"}, headers=alice).status_code == 200
    r = client.post(f"{API}/scan-jobs/{world['job'].id}/rerun", headers=alice)
    assert r.status_code == 201, r.text
    # ...but nothing of project B
    assert client.get(f"{API}/projects/{world['pb'].id}", headers=alice).status_code == 404
    # Comparison: members get the real validation answer (same job twice -> 422), not a 404.
    job = world["job"].id
    r = client.get(f"{API}/projects/{world['pa'].id}/scan-jobs/{job}/comparison?baseline_job_id={job}", headers=alice)
    assert r.status_code == 422


def test_viewer_member_reads_findings_only(client, db, world):
    _member(db, world["pa"], world["victor"], "viewer")
    v = _headers(client, world["victor"])
    f = world["finding"].id
    for path in (f"/findings/{f}", f"/findings/{f}/comments", f"/findings/{f}/history", f"/findings?project_id={world['pa'].id}"):
        assert client.get(API + path, headers=v).status_code == 200, path
    assert client.post(f"{API}/findings/{f}/comments", json={"body": "v"}, headers=v).status_code == 403
    assert client.patch(f"{API}/findings/{f}/status", json={"status": "confirmed"}, headers=v).status_code == 403
    # Task 4 (2026-11-25): a viewer MEMBER reads the project's scan jobs; writes stay refused.
    assert client.get(f"{API}/projects/{world['pa'].id}/scan-jobs", headers=v).status_code == 200
    assert client.post(f"{API}/projects/{world['pa'].id}/scan-jobs", json={}, headers=v).status_code == 403


def test_analyst_with_viewer_membership_is_read_only(client, world):
    carol = _headers(client, world["carol"])
    assert client.get(f"{API}/projects/{world['pa'].id}/scan-jobs", headers=carol).status_code == 200
    assert client.get(f"{API}/findings/{world['finding'].id}", headers=carol).status_code == 200
    for method, path, body in a_writes(world):
        r = client.request(method, API + path, json=body, headers=carol)
        assert r.status_code == 403, (method, path, r.status_code)


def test_admin_reaches_every_project_without_membership(client, world, admin_headers):
    for method, path in [r for r in a_routes(world) if "comparison" not in r[1]]:
        r = client.request(method, API + path, json={} if method == "POST" else None, headers=admin_headers)
        assert r.status_code == 200, (method, path, r.status_code)
    assert {str(world["pa"].id), str(world["pb"].id)} <= {p["id"] for p in client.get(f"{API}/projects", headers=admin_headers).json()}


# ==========================================================================
# Membership management
# ==========================================================================
def members_url(project):
    return f"{API}/projects/{project.id}/members"


def test_admin_manages_memberships_with_audit(client, db, world, admin_headers):
    dave = _user(db, "dave@a.example")
    dh = _headers(client, dave)
    assert client.get(f"{API}/projects/{world['pa'].id}", headers=dh).status_code == 404
    r = client.post(members_url(world["pa"]), json={"user_id": str(dave.id), "role": "viewer"}, headers=admin_headers)
    assert r.status_code == 201 and r.json()["effective_role"] == "viewer" and r.json()["origin"] == "manual"
    assert client.get(f"{API}/projects/{world['pa'].id}", headers=dh).status_code == 200
    assert client.post(f"{API}/findings/{world['finding'].id}/comments", json={"body": "d"}, headers=dh).status_code == 403
    # role change takes effect immediately
    assert client.patch(f"{members_url(world['pa'])}/{dave.id}", json={"role": "analyst"}, headers=admin_headers).status_code == 200
    assert client.post(f"{API}/findings/{world['finding'].id}/comments", json={"body": "d"}, headers=dh).status_code == 201
    listed = {m["user_email"]: m for m in client.get(members_url(world["pa"]), headers=admin_headers).json()}
    assert listed["dave@a.example"]["role"] == "analyst" and "bob@b.example" not in listed
    # removal takes effect immediately
    assert client.delete(f"{members_url(world['pa'])}/{dave.id}", headers=admin_headers).status_code == 204
    assert client.get(f"{API}/projects/{world['pa'].id}", headers=dh).status_code == 404
    assert client.get(f"{API}/findings/{world['finding'].id}", headers=dh).status_code == 404
    kinds = [e.event_type for e in db.scalars(select(AuditEvent).where(AuditEvent.project_id == world["pa"].id,
                                                                       AuditEvent.event_type.like("project.member%"))
                                              .order_by(AuditEvent.occurred_at, AuditEvent.id))]
    assert kinds == ["project.member_added", "project.member_role_changed", "project.member_removed"]


def test_membership_validation(client, db, world, admin, admin_headers):
    url = members_url(world["pa"])
    assert client.post(url, json={"user_id": str(world["alice"].id), "role": "analyst"}, headers=admin_headers).status_code == 409
    assert client.post(url, json={"user_id": str(admin.id), "role": "analyst"}, headers=admin_headers).status_code == 422
    r = client.post(url, json={"user_id": str(world["victor"].id), "role": "analyst"}, headers=admin_headers)
    assert r.status_code == 422 and "viewer" in r.json()["detail"]  # never elevate a global viewer
    assert client.post(url, json={"user_id": str(uuid.uuid4()), "role": "viewer"}, headers=admin_headers).status_code == 404
    assert client.post(url, json={"user_id": str(world["bob"].id), "role": "owner"}, headers=admin_headers).status_code == 422
    assert client.post(url, json={"user_id": str(world["bob"].id), "role": "viewer", "x": 1}, headers=admin_headers).status_code == 422
    assert client.post(f"{API}/projects/{uuid.uuid4()}/members", json={"user_id": str(world["bob"].id), "role": "viewer"},
                       headers=admin_headers).status_code == 404
    assert client.delete(f"{url}/{world['bob'].id}", headers=admin_headers).status_code == 404  # not a member of A


def test_only_admins_manage_memberships(client, world):
    for user in ("alice", "victor"):
        h = _headers(client, world[user])
        assert client.get(members_url(world["pa"]), headers=h).status_code == 403
        assert client.post(members_url(world["pa"]), json={"user_id": str(world["bob"].id), "role": "viewer"}, headers=h).status_code == 403
        assert client.delete(f"{members_url(world['pa'])}/{world['carol'].id}", headers=h).status_code == 403


def test_duplicate_membership_is_refused_by_the_database(db, world):
    from sqlalchemy.exc import IntegrityError
    with pytest.raises(IntegrityError):
        with db.begin_nested():
            db.add(ProjectMember(project_id=world["pa"].id, user_id=world["alice"].id, role="viewer"))
            db.flush()
    with pytest.raises(IntegrityError):
        with db.begin_nested():
            db.add(ProjectMember(project_id=world["pb"].id, user_id=world["alice"].id, role="owner"))
            db.flush()


def test_user_and_project_deletion_cascade(db, world, admin):
    member = ProjectMember(project_id=world["pb"].id, user_id=world["carol"].id, role="viewer")
    db.add(member); db.commit()
    db.delete(world["carol"]); db.commit()
    assert db.scalar(select(ProjectMember).where(ProjectMember.user_id == world["carol"].id)) is None


# ==========================================================================
# Backfill, rollback switch, worker
# ==========================================================================
def _migration_module():
    path = next(Path(__file__).resolve().parents[1].glob("alembic/versions/*a9c3e1f7d2b4_project_members.py"))
    spec = importlib.util.spec_from_file_location("m_a9c3", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_backfill_reproduces_existing_access_without_elevation(db, world, admin):
    db.execute(text("DELETE FROM project_members"))
    db.commit()
    db.execute(text(_migration_module().BACKFILL_SQL))
    db.commit()
    rows = db.execute(select(ProjectMember.user_id, ProjectMember.project_id, ProjectMember.role, ProjectMember.origin)).all()
    from app.models.project import Project
    from app.models.user import User
    users = {u.id: u for u in db.scalars(select(User))}
    projects = set(db.scalars(select(Project.id)))
    non_admin = {uid for uid, u in users.items() if u.role is not UserRole.ADMIN}
    assert {(u, p) for u, p, _, _ in rows} == {(u, p) for u in non_admin for p in projects}  # every pair, nothing more
    assert all(role == users[u].role.value and origin == "backfill" for u, _, role, origin in rows)  # role = global role
    assert admin.id not in {u for u, *_ in rows}
    db.execute(text(_migration_module().BACKFILL_SQL))  # idempotent
    db.commit()
    assert len(db.execute(select(ProjectMember.id)).all()) == len(rows)


def test_isolation_cannot_be_switched_off(client, world, monkeypatch):
    """Multi-tenancy (2026-11-23): the Day 28 rollback switch was removed. Even
    an old PROJECT_ISOLATION_ENABLED=false in the environment changes nothing."""
    bob = _headers(client, world["bob"])
    assert client.get(f"{API}/findings/{world['finding'].id}", headers=bob).status_code == 404
    monkeypatch.setenv("PROJECT_ISOLATION_ENABLED", "false")
    assert not hasattr(get_settings(), "project_isolation_enabled")
    assert client.get(f"{API}/findings/{world['finding'].id}", headers=bob).status_code == 404


def test_worker_ignores_requester_membership_changes(client, db, world, admin, admin_headers):
    """Execution is authorized by the client authorization + scope approval on
    the job, not by the requester's current membership (documented policy)."""
    from tests.test_e2e_workflow import F_XFO, StandInZap
    from tests.test_worker import make_worker
    from app.scanners.registry import AdapterRegistry
    web = Asset(project_id=world["pa"].id, name="Shop", asset_type=AssetType.WEB_APPLICATION, target="https://shop.a.example")
    db.add(web); db.commit()
    scope_service.add_scope_entry(db, world["auth"].id, ScopeEntryCreate(asset_id=web.id, decision=ScopeDecision.INCLUDED), admin)
    scope_service.approve_scope(db, world["auth"].id, admin)
    profile = db.scalar(select(ScanProfile).where(ScanProfile.key == "web-passive"))
    alice = _headers(client, world["alice"])
    job = client.post(f"{API}/projects/{world['pa'].id}/scan-jobs", json={"asset_id": str(web.id), "profile_id": str(profile.id)}, headers=alice)
    assert job.status_code == 201, job.text
    assert client.delete(f"{members_url(world['pa'])}/{world['alice'].id}", headers=admin_headers).status_code == 204
    standin = StandInZap(); standin.runs = [[{**F_XFO, "location": "https://shop.a.example/"}]]
    reg = AdapterRegistry(); reg.register(standin)
    make_worker(db, "worker-membership", registry=reg).run_once(db)
    row = db.get(ScanJob, uuid.UUID(job.json()["id"]))
    assert row.status is ScanStatus.COMPLETED and standin.targets == ["https://shop.a.example"]
    # ...while the removed requester can no longer see the job or its findings.
    assert client.get(f"{API}/scan-jobs/{row.id}", headers=alice).status_code == 404



# Membership UX contract and current-project selection --------------------------
def test_inactive_user_cannot_be_added(client, db, world, admin_headers):
    dora = _user(db, "dora@a.example")
    dora.is_active = False
    db.commit()
    r = client.post(members_url(world["pa"]), json={"user_id": str(dora.id), "role": "viewer"}, headers=admin_headers)
    assert r.status_code == 422 and "inactive" in r.json()["detail"]
    listed = client.get(members_url(world["pa"]), headers=admin_headers).json()
    assert str(dora.id) not in {m["user_id"] for m in listed}


def test_add_member_returns_identity_and_appears_in_list(client, db, world, admin_headers):
    erin = _user(db, "erin@a.example")
    r = client.post(members_url(world["pa"]), json={"user_id": str(erin.id), "role": "analyst"}, headers=admin_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["user_email"] == "erin@a.example" and body["role"] == "analyst" and body["user_is_active"] is True
    assert body["effective_role"] == "analyst" and body["user_global_role"] == "analyst"
    listed = {m["user_email"]: m for m in client.get(members_url(world["pa"]), headers=admin_headers).json()}
    assert listed["erin@a.example"]["role"] == "analyst"
    # Role change takes effect and is reported back; a second add is a 409.
    r = client.patch(f"{members_url(world['pa'])}/{erin.id}", json={"role": "viewer"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["role"] == "viewer"
    again = client.post(members_url(world["pa"]), json={"user_id": str(erin.id), "role": "viewer"}, headers=admin_headers)
    assert again.status_code == 409


def test_current_project_selection_is_enforced_server_side(client, world):
    """The UI's current project is only a preference: the server still decides.
    A member opens their project; a non-member who puts another id in the
    request gets 404 (never 403, so ids do not leak), and the project list only
    offers projects the caller may select."""
    alice, bob = _headers(client, world["alice"]), _headers(client, world["bob"])
    assert client.get(f"{API}/projects/{world['pa'].id}", headers=alice).status_code == 200
    assert client.get(f"{API}/projects/{world['pa'].id}", headers=bob).status_code == 404
    assert client.get(f"{API}/projects/{world['pa'].id}/assets", headers=bob).status_code == 404
    selectable = {p["id"] for p in client.get(f"{API}/projects", headers=bob).json()}
    assert str(world["pb"].id) in selectable and str(world["pa"].id) not in selectable
