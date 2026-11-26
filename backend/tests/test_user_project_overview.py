"""Task 5 (2026-11-25): User-to-Project Overview.

GET /organization/users/{id}/projects (Organisation Admin, own organisation)
GET /platform/users/{id}/projects     (Super Admin, via platform_user_projects())
"""
import uuid

import pytest
from sqlalchemy import text

from app.models.enums import ProjectStatus, UserRole
from app.models.project import Project
from app.models.project_member import ProjectMember
from app.services import auth_service
from tests.conftest import STRONG_PASSWORD
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)

API = "/api/v1"


def org_url(uid):
    return f"{API}/organization/users/{uid}/projects"


def plat_url(uid):
    return f"{API}/platform/users/{uid}/projects"


def _user(db, email, role, org_id):
    return auth_service.register_user(db, email=email, full_name=email.split("@")[0], password=STRONG_PASSWORD,
                                      role=role, organization_id=org_id)


def _member(db, project, user, role, origin="manual"):
    db.add(ProjectMember(project_id=project.id, user_id=user.id, role=role, origin=origin))
    db.commit()


@pytest.fixture
def people(db, project_a, project_b):
    org = project_a.organization_id
    ana = _user(db, "ana.multi@example.com", UserRole.ANALYST, org)
    _member(db, project_a, ana, "analyst")
    _member(db, project_b, ana, "viewer")                 # an analyst account, viewer on B
    vic = _user(db, "vic.viewer@example.com", UserRole.VIEWER, org)
    _member(db, project_a, vic, "analyst")                 # membership cannot elevate a viewer
    lonely = _user(db, "no.projects@example.com", UserRole.ANALYST, org)
    return {"ana": ana, "vic": vic, "lonely": lonely}


def _by_project(body):
    return {a["project_id"]: a for a in body["assignments"]}


# 1, 2, 9 -------------------------------------------------------------------------
@pytest.mark.parametrize("route,headers_fixture", [(org_url, "admin_headers"), (plat_url, "super_admin_headers")])
def test_admins_see_explicit_assignments_with_roles(client, request, people, project_a, project_b, route, headers_fixture):
    h = request.getfixturevalue(headers_fixture)
    r = client.get(route(people["ana"].id), headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["account_role"] == "analyst" and body["organization_wide_access"] is False
    rows = _by_project(body)
    assert set(rows) == {str(project_a.id), str(project_b.id)}
    assert rows[str(project_a.id)]["project_role"] == "analyst" and rows[str(project_a.id)]["effective_role"] == "analyst"
    assert rows[str(project_b.id)]["project_role"] == "viewer" and rows[str(project_b.id)]["effective_role"] == "viewer"
    a = rows[str(project_a.id)]
    assert a["organization_name"] == body["organization_name"]
    assert a["origin"] == "manual" and a["assigned_at"] and a["project_status"]
    if route is org_url:
        assert a["project_name"] == project_a.name                      # own organisation: names are visible
    else:
        assert a["project_name"] is None and a["project_code"] is None  # platform: minimum visibility (d5f7a9c1e3b2)
    assert "password_hash" not in r.text


# 7 + membership never elevates ------------------------------------------------------
@pytest.mark.parametrize("route,headers_fixture", [(org_url, "admin_headers"), (plat_url, "super_admin_headers")])
def test_viewer_account_with_analyst_membership_is_effectively_viewer(client, request, people, project_a, route, headers_fixture):
    body = client.get(route(people["vic"].id), headers=request.getfixturevalue(headers_fixture)).json()
    [row] = body["assignments"]
    assert row["project_role"] == "analyst" and row["effective_role"] == "viewer"


# 8 ------------------------------------------------------------------------------------
@pytest.mark.parametrize("route,headers_fixture", [(org_url, "admin_headers"), (plat_url, "super_admin_headers")])
def test_user_without_assignments_gets_an_empty_list(client, request, people, route, headers_fixture):
    r = client.get(route(people["lonely"].id), headers=request.getfixturevalue(headers_fixture))
    assert r.status_code == 200 and r.json()["assignments"] == [] and r.json()["organization_wide_access"] is False


# 10 -----------------------------------------------------------------------------------
@pytest.mark.parametrize("route,headers_fixture", [(org_url, "admin_headers"), (plat_url, "super_admin_headers")])
def test_organisation_admin_access_is_reported_as_organisation_wide_not_as_memberships(
        client, db, request, admin, project_a, project_b, route, headers_fixture):
    body = client.get(route(admin.id), headers=request.getfixturevalue(headers_fixture)).json()
    assert body["account_role"] == "admin" and body["organization_wide_access"] is True
    org_projects = db.scalar(text("SELECT count(*) FROM projects WHERE organization_id = :o"), {"o": admin.organization_id})
    assert body["organization_project_count"] == org_projects >= 2
    assert body["assignments"] == []                                   # no artificial membership rows
    assert db.scalar(text("SELECT count(*) FROM project_members WHERE user_id = :u"), {"u": admin.id}) == 0


# 11 -----------------------------------------------------------------------------------
def test_inactive_users_and_projects_are_shown_with_their_status(client, db, people, project_b, admin_headers, super_admin_headers):
    ana = people["ana"]
    ana.is_active = False
    db.get(Project, project_b.id).status = ProjectStatus.ARCHIVED
    db.commit()
    for r in (client.get(org_url(ana.id), headers=admin_headers), client.get(plat_url(ana.id), headers=super_admin_headers)):
        body = r.json()
        assert r.status_code == 200 and body["is_active"] is False
        assert _by_project(body)[str(project_b.id)]["project_status"] == "archived"


# 3, 4, 5, 12 --------------------------------------------------------------------------
def test_organisation_admin_is_limited_to_own_organisation(client, tenant_b, admin_headers, people):  # noqa: F811
    b_analyst = tenant_b["users"][UserRole.ANALYST]
    assert client.get(org_url(b_analyst.id), headers=admin_headers).status_code == 404
    assert client.get(org_url(tenant_b["users"][UserRole.ADMIN].id), headers=admin_headers).status_code == 404
    assert client.get(org_url(uuid.uuid4()), headers=admin_headers).status_code == 404
    body = client.get(org_url(people["ana"].id), headers=admin_headers).json()
    assert str(tenant_b["project"].id) not in _by_project(body)


def test_org_admin_of_b_sees_only_b(client, tenant_b, people):  # noqa: F811
    from tests.conftest import _login
    hb = _login(client, tenant_b["users"][UserRole.ADMIN].email)
    assert client.get(org_url(people["ana"].id), headers=hb).status_code == 404
    body = client.get(org_url(tenant_b["users"][UserRole.ANALYST].id), headers=hb).json()
    assert [a["project_id"] for a in body["assignments"]] == [str(tenant_b["project"].id)]
    assert body["organization_name"] == tenant_b["org"].name


def test_super_admin_sees_each_users_own_organisation(client, tenant_b, super_admin, super_admin_headers):  # noqa: F811
    body = client.get(plat_url(tenant_b["users"][UserRole.VIEWER].id), headers=super_admin_headers).json()
    assert body["organization_name"] == tenant_b["org"].name
    assert [a["project_id"] for a in body["assignments"]] == [str(tenant_b["project"].id)]
    assert all(a["organization_id"] == str(tenant_b["org"].id) for a in body["assignments"])
    assert client.get(plat_url(uuid.uuid4()), headers=super_admin_headers).status_code == 404
    assert client.get(plat_url(super_admin.id), headers=super_admin_headers).status_code == 404     # not a tenant user


# 6, 7 ---------------------------------------------------------------------------------
@pytest.mark.parametrize("who", ["analyst_headers", "viewer_headers"])
def test_analysts_and_viewers_cannot_use_the_overview(client, request, people, who):
    h = request.getfixturevalue(who)
    assert client.get(org_url(people["ana"].id), headers=h).status_code == 403
    assert client.get(plat_url(people["ana"].id), headers=h).status_code == 403


def test_org_admin_cannot_use_the_platform_overview(client, people, admin_headers):
    assert client.get(plat_url(people["ana"].id), headers=admin_headers).status_code == 403


def test_super_admin_cannot_use_the_organisation_overview(client, people, super_admin_headers):
    assert client.get(org_url(people["ana"].id), headers=super_admin_headers).status_code == 403


# Function platform_user_projects(): strict scope and minimum platform columns ------------
# (migration c2e4a6b8d0f1, refined by d5f7a9c1e3b2 after the security review)
from sqlalchemy.exc import DBAPIError  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.db import rls  # noqa: E402

FN = "platform_user_projects(uuid)"
FN_COLUMNS = ["project_id", "project_status", "organization_id", "project_role", "origin", "assigned_at"]
# (id, app.scope to set, None = not set in this transaction; app.org_id: None | "own" | "other"; answers?)
SCOPE_STATES = [
    ("unset", None, None, False),
    ("empty", "", None, False),
    ("auth", "auth", None, False),
    ("tenant-own-org", "tenant", "own", False),
    ("tenant-other-org", "tenant", "other", False),
    ("none", "none", None, False),
    ("worker", "worker", None, False),
    ("platform-with-org", "platform", "own", False),
    ("platform", "platform", None, True),
]


def _fn_rows(db, user_id, *, role, scope, org=None):
    """Call the function in its own savepoint: role None = owner mode (no SET ROLE)."""
    sp = db.begin_nested()
    try:
        if role:
            db.execute(text(f"SET LOCAL ROLE {role}"))
        if scope is None:
            assert db.execute(text("SELECT coalesce(current_setting('app.scope', true), '')")).scalar() == ""
        else:
            db.execute(text("SELECT set_config('app.scope', :s, true), set_config('app.org_id', :o, true)"),
                       {"s": scope, "o": str(org) if org else ""})
        return db.execute(text("SELECT * FROM platform_user_projects(:u)"), {"u": user_id}).mappings().all()
    finally:
        sp.rollback()


@pytest.mark.parametrize("mode", ["api_role", "owner"])
@pytest.mark.parametrize("state,scope,org,answers", SCOPE_STATES, ids=[s[0] for s in SCOPE_STATES])
def test_function_answers_only_in_the_platform_scope(db, people, tenant_b, project_a, mode, state, scope, org, answers):  # noqa: F811
    org_id = {None: None, "own": project_a.organization_id, "other": tenant_b["org"].id}[org]
    rows = _fn_rows(db, people["ana"].id, role="vapt360_app" if mode == "api_role" else None, scope=scope, org=org_id)
    assert len(rows) == (2 if answers else 0), state


def test_function_returns_minimum_platform_columns_only(db, people, project_a):
    rows = _fn_rows(db, people["ana"].id, role="vapt360_app", scope="platform")
    assert len(rows) == 2 and all(list(r.keys()) == FN_COLUMNS for r in rows)
    assert {r["organization_id"] for r in rows} == {project_a.organization_id}
    result = db.scalar(text(f"SELECT pg_get_function_result('{FN}'::regprocedure)"))
    assert "name" not in result and "code" not in result


def test_function_catalog_properties_owner_and_grants(db):
    row = db.execute(text(f"""
        SELECT pg_get_userbyid(p.proowner) AS owner, p.prosecdef, p.provolatile, p.proconfig, p.prosrc,
               p.proacl::text[] AS acl,
               (SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE oid = 'platform_org_stats()'::regprocedure) AS peer_owner
        FROM pg_proc p WHERE p.oid = '{FN}'::regprocedure""")).mappings().one()
    assert row["prosecdef"] is True                                   # SECURITY DEFINER kept
    assert row["provolatile"] == "s"                                  # STABLE: read-only
    assert row["proconfig"] == ["search_path=public, pg_temp"]        # pinned search_path kept
    assert row["owner"] == row["peer_owner"]                          # same owner as the other definer functions
    owner = row["owner"]
    assert sorted(row["acl"]) == sorted([f"{owner}=X/{owner}", f"vapt360_app=X/{owner}"])
    assert not any(a.startswith("=") for a in row["acl"])             # no PUBLIC entry
    for role, expected in (("vapt360_app", True), ("vapt360_worker", False)):
        assert db.scalar(text(f"SELECT has_function_privilege(:r, '{FN}', 'EXECUTE')"), {"r": role}) is expected
    body = row["prosrc"]
    assert "app_current_scope() = 'platform'" in body and "app_current_org() IS NULL" in body
    assert "current_setting" not in body                              # no unset-context bypass
    assert "p.name" not in body and "p.code" not in body              # neither selected nor used for ordering
    assert "execute" not in body.lower() and "format(" not in body.lower()   # static SQL


def test_worker_role_cannot_execute_the_function(db, people):
    sp = db.begin_nested()
    try:
        db.execute(text("SET LOCAL ROLE vapt360_worker"))
        db.execute(text("SELECT set_config('app.scope', 'platform', true)"))
        with pytest.raises(DBAPIError) as exc:
            db.execute(text("SELECT * FROM platform_user_projects(:u)"), {"u": people["ana"].id}).all()
        assert "permission denied" in str(exc.value).lower()
    finally:
        sp.rollback()


def test_memberships_outside_the_users_organisation_are_never_returned(client, db, people, tenant_b, project_a,  # noqa: F811
                                                                       super_admin_headers):
    ana = people["ana"]
    _member(db, tenant_b["project"], ana, "viewer")       # inconsistent row written as owner (add_member refuses this)
    rows = _fn_rows(db, ana.id, role="vapt360_app", scope="platform")
    assert len(rows) == 2 and str(tenant_b["project"].id) not in {str(r["project_id"]) for r in rows}
    assert {r["organization_id"] for r in rows} == {project_a.organization_id}
    body = client.get(plat_url(ana.id), headers=super_admin_headers).json()
    assert str(tenant_b["project"].id) not in _by_project(body) and len(body["assignments"]) == 2


# rls.apply_platform_scope() ------------------------------------------------------------
@pytest.mark.parametrize("ctx", [
    None,
    {"org": "", "scope": "auth"},
    {"org": str(uuid.uuid4()), "scope": "tenant"},
    {"org": "", "scope": "none"},
    {"org": "", "scope": "worker"},
    {"org": str(uuid.uuid4()), "scope": "platform"},     # platform scope never carries an organisation
], ids=["no-context", "auth", "tenant", "none", "worker", "platform-with-org"])
def test_helper_never_establishes_platform_scope(test_engine, ctx):
    with Session(bind=test_engine) as s:
        if ctx is not None:
            s.info["rls"] = dict(ctx)
        before = s.execute(text("SELECT coalesce(current_setting('app.scope', true), '')")).scalar()
        with pytest.raises(RuntimeError):
            rls.apply_platform_scope(s)
        assert s.execute(text("SELECT coalesce(current_setting('app.scope', true), '')")).scalar() == before
        assert s.info.get("rls") == ctx                                   # recorded context untouched
        s.rollback()


def test_helper_owner_mode_reasserts_platform_for_this_transaction_only(test_engine):
    assert get_settings().db_session_role is None                        # owner mode
    with Session(bind=test_engine) as s:
        rls.preset_context(s, organization_id=None, scope="platform")
        s.execute(text("SELECT 1"))                                       # owner mode: nothing sent at begin
        assert s.execute(text("SELECT app_current_scope()")).scalar() == "none"
        rls.apply_platform_scope(s)
        assert tuple(s.execute(text("SELECT app_current_scope(), app_current_org()")).one()) == ("platform", None)
        s.commit()
        assert s.execute(text("SELECT app_current_scope()")).scalar() == "none"   # ended with the transaction
        s.rollback()


def test_helper_normal_api_mode_runs_under_the_application_role(test_engine, monkeypatch):
    monkeypatch.setattr(get_settings(), "db_session_role", "vapt360_app")
    with Session(bind=test_engine) as s:
        rls.preset_context(s, organization_id=None, scope="platform")
        s.execute(text("SELECT 1"))                                       # begin: SET LOCAL ROLE + context
        rls.apply_platform_scope(s)
        assert tuple(s.execute(text("SELECT current_user, app_current_scope(), app_current_org()")).one()) == \
            ("vapt360_app", "platform", None)
        s.rollback()


# Routes in normal API mode (RLS enforced) and the platform visibility decision -------------
def _enforce(db, monkeypatch):
    """Run the next requests as the live API does: SET LOCAL ROLE vapt360_app per transaction."""
    db.commit()                                                           # next transaction begins under the role
    monkeypatch.setattr(get_settings(), "db_session_role", "vapt360_app")
    rls.preset_context(db, organization_id=None, scope="auth")             # what get_db does for each request


def test_platform_route_in_normal_api_mode(client, db, people, super_admin_headers, monkeypatch):
    _enforce(db, monkeypatch)
    r = client.get(plat_url(people["ana"].id), headers=super_admin_headers)
    assert r.status_code == 200, r.text
    rows = r.json()["assignments"]
    assert len(rows) == 2 and all(a["project_name"] is None and a["project_code"] is None for a in rows)
    assert db.execute(text("SELECT current_user")).scalar() == "vapt360_app"   # really ran under the API role


def test_organisation_route_in_normal_api_mode_keeps_names(client, db, people, project_a, project_b, admin_headers,
                                                           monkeypatch):
    _enforce(db, monkeypatch)
    r = client.get(org_url(people["ana"].id), headers=admin_headers)
    assert r.status_code == 200, r.text
    assert {a["project_name"] for a in r.json()["assignments"]} == {project_a.name, project_b.name}
    assert db.execute(text("SELECT current_user")).scalar() == "vapt360_app"


@pytest.mark.parametrize("who", ["admin_headers", "analyst_headers", "viewer_headers"])
def test_platform_route_refuses_tenant_roles_in_normal_api_mode(client, db, request, people, who, monkeypatch):
    headers = request.getfixturevalue(who)                                # log in first (owner mode)
    _enforce(db, monkeypatch)
    assert client.get(plat_url(people["ana"].id), headers=headers).status_code == 403


def test_platform_route_never_exposes_project_names_or_codes(client, db, people, project_a, project_b,
                                                             super_admin_headers, admin_headers):
    for project, code in ((project_a, "SECRET-CODE-A"), (project_b, "SECRET-CODE-B")):
        db.get(Project, project.id).code = code
    db.commit()
    r = client.get(plat_url(people["ana"].id), headers=super_admin_headers)
    assert r.status_code == 200 and len(r.json()["assignments"]) == 2
    assert all(a["project_name"] is None and a["project_code"] is None for a in r.json()["assignments"])
    for secret in (project_a.name, project_b.name, "SECRET-CODE-A", "SECRET-CODE-B"):
        assert secret not in r.text
    # Organisation Admin route, own organisation: names and codes are still shown.
    o = client.get(org_url(people["ana"].id), headers=admin_headers).json()
    assert {a["project_code"] for a in o["assignments"]} == {"SECRET-CODE-A", "SECRET-CODE-B"}
    assert {a["project_name"] for a in o["assignments"]} == {project_a.name, project_b.name}
