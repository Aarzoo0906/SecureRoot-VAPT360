"""Super Admin user management (2026-11-25): list, details, activate/deactivate
Organisation Admin accounts; everything else stays with the Organisation Admin."""
import uuid

import pytest
from sqlalchemy import select, text

from app.models.audit_event import AuditEvent
from app.models.enums import UserRole
from app.models.identity import RefreshToken
from app.models.user import User
from app.services import auth_service
from tests.conftest import STRONG_PASSWORD, _login
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)

API = "/api/v1"
P = f"{API}/platform/users"


@pytest.fixture
def second_admin(db) -> User:
    return auth_service.register_user(db, email="second.admin@example.com", full_name="Second Admin",
                                      password=STRONG_PASSWORD, role=UserRole.ADMIN,
                                      organization_id=auth_service.default_organization_id(db))


def _set(client, user_id, active, headers):
    return client.patch(f"{P}/{user_id}", json={"is_active": active}, headers=headers)


# 1, 9 (identification), 11 -------------------------------------------------
def test_super_admin_lists_users_of_every_organisation_with_their_organisation(
        client, super_admin, super_admin_headers, admin, analyst, tenant_b):  # noqa: F811
    rows = client.get(P, params={"limit": 500}, headers=super_admin_headers)
    assert rows.status_code == 200, rows.text
    by_email = {r["email"]: r for r in rows.json()}
    assert by_email[admin.email]["organization_slug"] == "secureroot"
    assert by_email[tenant_b["users"][UserRole.ADMIN].email]["organization_slug"] == "org-b"
    assert by_email[admin.email]["manageable"] is True and by_email[analyst.email]["manageable"] is False
    assert super_admin.email not in by_email                                   # super admins are never listed
    assert all("password" not in k for k in rows.json()[0])
    only_b = client.get(P, params={"organization_id": str(tenant_b["org"].id)}, headers=super_admin_headers).json()
    assert {r["organization_slug"] for r in only_b} == {"org-b"} and len(only_b) == 3
    admins = client.get(P, params={"role": "admin"}, headers=super_admin_headers).json()
    assert admins and all(r["role"] == "admin" for r in admins)
    assert client.get(P, params={"role": "super_admin"}, headers=super_admin_headers).status_code == 422
    assert client.get(P, params={"search": "ADMIN.B"}, headers=super_admin_headers).json()[0]["email"] == "admin.b@example.org"


# 2, 10 ------------------------------------------------------------------------
def test_super_admin_views_user_details(client, super_admin, super_admin_headers, admin):
    d = client.get(f"{P}/{admin.id}", headers=super_admin_headers)
    assert d.status_code == 200
    body = d.json()
    assert body["email"] == admin.email and body["organization_name"] and "created_at" in body
    assert body["last_active_admin"] is True                                  # the fixture org's only admin
    assert {"password_changed_at", "invited_by_email", "invitation_accepted_at"} <= set(body)
    assert client.get(f"{P}/{uuid.uuid4()}", headers=super_admin_headers).status_code == 404
    assert client.get(f"{P}/{super_admin.id}", headers=super_admin_headers).status_code == 404   # not a tenant user
    assert client.get(f"{P}/not-a-uuid", headers=super_admin_headers).status_code == 422


# 3, 4, 5, 12 ------------------------------------------------------------------
def test_deactivate_and_reactivate_an_organisation_admin_with_audit(client, db, super_admin, super_admin_headers,
                                                                    admin, second_admin):
    h_second = _login(client, second_admin.email)
    assert client.get(f"{API}/auth/me", headers=h_second).status_code == 200
    r = _set(client, second_admin.id, False, super_admin_headers)
    assert r.status_code == 200 and r.json()["is_active"] is False
    assert client.get(f"{API}/auth/me", headers=h_second).status_code == 401              # access ends at once
    assert client.post(f"{API}/auth/login", json={"email": second_admin.email, "password": STRONG_PASSWORD}).status_code in (401, 403)
    assert all(t.revoked_at for t in db.scalars(select(RefreshToken).where(RefreshToken.user_id == second_admin.id)))
    platform_ev = db.scalar(select(AuditEvent).where(AuditEvent.event_type == "platform.user_status_changed"))
    assert platform_ev.organization_id is None and platform_ev.actor_id == super_admin.id
    assert platform_ev.metadata_["target_user_id"] == str(second_admin.id)
    assert platform_ev.metadata_["active_before"] is True and platform_ev.metadata_["active_after"] is False
    assert platform_ev.metadata_["target_organization_id"] == str(admin.organization_id) and "client_ip" in platform_ev.metadata_
    assert not any(k for k in platform_ev.metadata_ if "password" in k or "token" in k)
    org_ev = db.scalar(select(AuditEvent).where(AuditEvent.event_type == "user.updated",
                                                AuditEvent.organization_id == admin.organization_id))
    assert org_ev.actor_id == super_admin.id and org_ev.metadata_["changed_by"] == "platform"
    trail = client.get(f"{API}/platform/audit-events", headers=super_admin_headers).json()
    assert any(e["event_type"] == "platform.user_status_changed" for e in trail)          # in the platform trail
    org_trail = client.get(f"{API}/audit-events", headers=_login(client, admin.email)).json()
    assert any(e["event_type"] == "user.updated" for e in org_trail)                      # and visible to the org

    r = _set(client, second_admin.id, True, super_admin_headers)
    assert r.status_code == 200 and r.json()["is_active"] is True
    assert client.get(f"{API}/auth/me", headers=_login(client, second_admin.email)).status_code == 200
    assert _set(client, second_admin.id, True, super_admin_headers).status_code == 200   # idempotent, not audited again
    assert len(db.scalars(select(AuditEvent).where(AuditEvent.event_type == "platform.user_status_changed")).all()) == 2


def test_last_active_admin_of_an_active_organisation_cannot_be_deactivated(client, db, super_admin_headers, admin, tenant_b):  # noqa: F811
    r = _set(client, admin.id, False, super_admin_headers)
    assert r.status_code == 409 and "only active Organisation Admin" in r.json()["detail"]
    db.refresh(admin)
    assert admin.is_active is True
    # once the organisation is suspended, its last admin may be deactivated
    b_admin = tenant_b["users"][UserRole.ADMIN]
    assert client.patch(f"{API}/platform/organizations/{tenant_b['org'].id}", json={"status": "suspended"},
                        headers=super_admin_headers).status_code == 200
    assert _set(client, b_admin.id, False, super_admin_headers).status_code == 200


# 9, super admin accounts and non-admin targets --------------------------------
def test_super_admin_cannot_change_own_or_other_super_admin_accounts(client, db, super_admin, super_admin_headers):
    assert _set(client, super_admin.id, False, super_admin_headers).status_code == 409
    other = auth_service.register_user(db, email="other.root@example.com", full_name="Other Root",
                                       password=STRONG_PASSWORD, role=UserRole.SUPER_ADMIN, organization_id=None)
    r = _set(client, other.id, False, super_admin_headers)
    assert r.status_code == 403 and "operator CLI" in r.json()["detail"]
    db.refresh(super_admin)
    assert super_admin.is_active is True
    assert client.get(f"{API}/auth/me", headers=super_admin_headers).status_code == 200


def test_analysts_and_viewers_stay_with_their_organisation_admin(client, db, super_admin_headers, analyst, viewer):
    for u in (analyst, viewer):
        r = _set(client, u.id, False, super_admin_headers)
        assert r.status_code == 403 and "managed by their Organisation Admin" in r.json()["detail"]
        db.refresh(u)
        assert u.is_active is True
    assert _set(client, uuid.uuid4(), False, super_admin_headers).status_code == 404
    assert client.patch(f"{P}/{analyst.id}", json={"is_active": False, "role": "admin"},
                        headers=super_admin_headers).status_code == 422                     # status only


# 6, 7, 8, 11 ---------------------------------------------------------------------
@pytest.mark.parametrize("who", ["admin_headers", "analyst_headers", "viewer_headers"])
def test_tenant_roles_cannot_use_platform_user_management(client, request, who, second_admin, tenant_b):  # noqa: F811
    h = request.getfixturevalue(who)
    assert client.get(P, headers=h).status_code == 403
    assert client.get(f"{P}/{second_admin.id}", headers=h).status_code == 403
    assert client.patch(f"{P}/{second_admin.id}", json={"is_active": False}, headers=h).status_code == 403
    assert client.patch(f"{P}/{tenant_b['users'][UserRole.ADMIN].id}", json={"is_active": False}, headers=h).status_code == 403
    assert client.get(P).status_code in (401, 403)                                          # unauthenticated


def test_org_admin_cannot_reach_other_organisation_users_through_org_routes(client, admin_headers, tenant_b):  # noqa: F811
    b_admin = tenant_b["users"][UserRole.ADMIN]
    assert client.patch(f"{API}/organization/users/{b_admin.id}", json={"is_active": False},
                        headers=admin_headers).status_code == 404
    emails = {u["email"] for u in client.get(f"{API}/organization/users", headers=admin_headers).json()}
    assert b_admin.email not in emails


# 13 -----------------------------------------------------------------------------
def test_organisation_admin_user_management_is_unchanged(client, admin, analyst, admin_headers, analyst_headers):
    url = f"{API}/organization/users/{analyst.id}"
    assert client.patch(url, json={"role": "viewer"}, headers=admin_headers).json()["role"] == "viewer"
    assert client.patch(url, json={"is_active": False}, headers=admin_headers).json()["is_active"] is False
    assert client.patch(f"{API}/organization/users/{admin.id}", json={"is_active": False}, headers=admin_headers).status_code == 409
    assert client.patch(f"{API}/organization/users/{admin.id}", json={"role": "analyst"}, headers=admin_headers).status_code == 409


# RLS: the platform scope may read and update users across organisations ---------
def test_platform_scope_rls_permits_the_new_operations(db, tenant_b):  # noqa: F811
    b_admin = tenant_b["users"][UserRole.ADMIN]
    sp = db.begin_nested()
    db.execute(text("SET LOCAL ROLE vapt360_app"))
    db.execute(text("SELECT set_config('app.org_id', '', true), set_config('app.scope', 'platform', true)"))
    assert db.execute(text("SELECT count(*) FROM users WHERE id = :u"), {"u": b_admin.id}).scalar() == 1
    assert db.execute(text("UPDATE users SET is_active = false WHERE id = :u"), {"u": b_admin.id}).rowcount == 1
    assert db.execute(text("SELECT count(*) FROM findings")).scalar() == 0                # still no tenant data
    sp.rollback()
