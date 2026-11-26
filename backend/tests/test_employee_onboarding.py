"""Employee onboarding and account safety (master sprint, 2026-11-26).

Phase 1: no SecureRoot fallback, audited account creation, invitation-only
sign-up, cross-tenant privacy of invitation conflicts, admin elevation and
last-admin rules. Phase 4: employee name and project access chosen at
invitation time, applied only when the invitation is accepted (migration
e6a8c0b2d4f7). Team Members data: invited by, project count, last sign-in,
user activity.
"""
import uuid

import pytest
from sqlalchemy import select, text

from app.core.config import get_settings
from app.db import rls
from app.models.audit_event import AuditEvent
from app.models.enums import UserRole
from app.models.identity import Invitation, InvitationProjectGrant
from app.models.project_member import ProjectMember
from app.models.user import User
from app.services import auth_service, identity_service
from app.services.exceptions import ConflictError
from tests.conftest import STRONG_PASSWORD, _login
from tests.test_identity import _token, dev_no_smtp  # noqa: F401  (fixture)
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)

API = "/api/v1"
ORG_INV = f"{API}/organization/invitations"


def _invite(client, headers, **body):
    body.setdefault("role", "analyst")
    return client.post(ORG_INV, json=body, headers=headers)


def _accept(client, token, name="New Employee"):
    return client.post(f"{API}/auth/invitations/accept", json={"token": token, "full_name": name, "password": STRONG_PASSWORD})


def _events(db, event_type, **meta):
    q = select(AuditEvent).where(AuditEvent.event_type == event_type)
    for k, v in meta.items():
        q = q.where(AuditEvent.metadata_[k].astext == str(v))
    return list(db.scalars(q))


# ------------------------------------------------------------- project access at invitation
def test_invitation_with_name_and_projects_grants_access_only_after_acceptance(
        client, db, admin, admin_headers, project_a, project_b, dev_no_smtp):  # noqa: F811
    r = _invite(client, admin_headers, email="Emp.One@Example.com", full_name="  Emp One ",
                project_access=[{"project_id": str(project_a.id), "role": "analyst"},
                                {"project_id": str(project_b.id), "role": "viewer"}])
    assert r.status_code == 201, r.text
    inv = r.json()["invitation"]
    assert inv["full_name"] == "Emp One" and inv["invited_by_email"] == admin.email
    assert {(a["project_id"], a["role"]) for a in inv["project_access"]} == {
        (str(project_a.id), "analyst"), (str(project_b.id), "viewer")}
    assert all(a["project_name"] for a in inv["project_access"])
    # Before acceptance: no account and no membership exists.
    assert db.scalar(select(User).where(User.email == "emp.one@example.com")) is None
    listed = client.get(ORG_INV, headers=admin_headers).json()
    assert any(i["id"] == inv["id"] and len(i["project_access"]) == 2 for i in listed)

    assert _accept(client, _token(r.json()["dev_invite_url"])).status_code == 201
    user = db.scalar(select(User).where(User.email == "emp.one@example.com"))
    members = {m.project_id: m for m in db.scalars(select(ProjectMember).where(ProjectMember.user_id == user.id))}
    assert set(members) == {project_a.id, project_b.id}
    assert members[project_a.id].role == "analyst" and members[project_b.id].role == "viewer"
    assert all(m.origin == "invitation" and m.created_by_id == admin.id for m in members.values())
    created = _events(db, "user.created", user_id=user.id)
    assert len(created) == 1 and created[0].metadata_["created_via"] == "invitation"
    assert created[0].metadata_["invited_by_id"] == str(admin.id)
    assert len(_events(db, "project.member_added", user_id=user.id)) == 2
    token = _token(r.json()["dev_invite_url"])
    for e in db.scalars(select(AuditEvent)):
        assert token not in str(e.metadata_) and token not in e.detail


def test_project_access_is_validated(client, admin_headers, project_a, tenant_b, dev_no_smtp):  # noqa: F811
    other_org_project = str(tenant_b["project"].id)
    cases = [
        ({"project_access": [{"project_id": other_org_project, "role": "analyst"}]}, 404),     # another organisation
        ({"project_access": [{"project_id": str(uuid.uuid4()), "role": "analyst"}]}, 404),     # unknown
        ({"project_access": [{"project_id": str(project_a.id), "role": "analyst"}] * 2}, 422),  # duplicate
        ({"role": "viewer", "project_access": [{"project_id": str(project_a.id), "role": "analyst"}]}, 422),  # above role
        ({"role": "admin", "confirm_admin": True,
          "project_access": [{"project_id": str(project_a.id), "role": "analyst"}]}, 422),       # admins: all projects
        ({"project_access": [{"project_id": str(project_a.id), "role": "admin"}]}, 422),        # invalid project role
    ]
    for i, (body, expected) in enumerate(cases):
        r = _invite(client, admin_headers, email=f"case{i}@example.com", **body)
        assert r.status_code == expected, (i, r.text)
    assert "another" not in _invite(client, admin_headers, email="x@example.com",
                                    project_access=[{"project_id": other_org_project, "role": "viewer"}]).text.lower()


def test_revoked_or_deleted_project_access_never_applies(client, db, admin_headers, project_a, project_b, dev_no_smtp):  # noqa: F811
    r = _invite(client, admin_headers, email="later@example.com",
                project_access=[{"project_id": str(project_a.id), "role": "analyst"}])
    inv_id, token = r.json()["invitation"]["id"], _token(r.json()["dev_invite_url"])
    assert client.post(f"{ORG_INV}/{inv_id}/revoke", headers=admin_headers).status_code == 200
    assert _accept(client, token).status_code in (400, 404, 409, 410)
    assert db.scalar(select(User).where(User.email == "later@example.com")) is None


def test_accepting_with_project_access_under_enforced_rls(client, db, admin_headers, project_a, dev_no_smtp, monkeypatch):  # noqa: F811
    r = _invite(client, admin_headers, email="rls.emp@example.com",
                project_access=[{"project_id": str(project_a.id), "role": "viewer"}])
    token = _token(r.json()["dev_invite_url"])
    db.commit()
    monkeypatch.setattr(get_settings(), "db_session_role", "vapt360_app")
    rls.preset_context(db, organization_id=None, scope="auth")          # what get_db does for the public route
    assert _accept(client, token).status_code == 201
    assert db.execute(text("SELECT current_user")).scalar() == "vapt360_app"
    assert db.execute(text("SELECT count(*) FROM project_members m JOIN users u ON u.id = m.user_id "
                           "WHERE u.email = 'rls.emp@example.com'")).scalar() == 1


# ------------------------------------------------------------- cross-tenant privacy
def test_invitation_never_reveals_an_account_in_another_organisation(client, db, admin_headers, tenant_b, dev_no_smtp):  # noqa: F811
    b_user = tenant_b["users"][UserRole.ANALYST]
    fresh = _invite(client, admin_headers, email="brand.new@example.com")
    other = _invite(client, admin_headers, email=b_user.email)
    assert fresh.status_code == other.status_code == 201
    assert set(fresh.json()) == set(other.json()) and fresh.json()["emailed"] == other.json()["emailed"]
    # The invitation can never be used to touch the existing account.
    assert _accept(client, _token(other.json()["dev_invite_url"])).status_code == 409
    db.refresh(b_user)
    assert b_user.organization_id == tenant_b["org"].id and b_user.role is UserRole.ANALYST


def test_same_organisation_member_gets_a_useful_message(client, analyst, admin_headers, dev_no_smtp):  # noqa: F811
    r = _invite(client, admin_headers, email=analyst.email)
    assert r.status_code == 409 and r.json()["detail"] == identity_service.SAME_ORG_MEMBER


# ------------------------------------------------------------- admin elevation and last admin
def test_admin_invitation_needs_explicit_confirmation(client, admin_headers, dev_no_smtp):  # noqa: F811
    r = _invite(client, admin_headers, email="co.admin@example.com", role="admin")
    assert r.status_code == 422 and "Organisation Admin" in r.text
    assert _invite(client, admin_headers, email="co.admin@example.com", role="admin", confirm_admin=True).status_code == 201


def test_promotion_needs_confirmation_and_is_audited(client, db, analyst, admin, admin_headers):
    url = f"{API}/organization/users/{analyst.id}"
    assert client.patch(url, json={"role": "admin"}, headers=admin_headers).status_code == 422
    r = client.patch(url, json={"role": "admin", "confirm_admin": True}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["role"] == "admin"
    assert _events(db, "user.updated", user_id=analyst.id, role_after="admin")
    # Demotion of another admin is allowed while an active admin remains.
    assert client.patch(url, json={"role": "analyst"}, headers=admin_headers).status_code == 200


def test_last_active_admin_is_protected(db, admin, analyst):
    second = auth_service.register_user(db, organization_id=admin.organization_id, email="second.adm@example.com",
                                        full_name="Second", password=STRONG_PASSWORD, role=UserRole.ADMIN)
    admin.is_active = False                     # the acting admin's account was deactivated meanwhile
    db.commit()
    for change in ({"is_active": False}, {"role": UserRole.ANALYST}):
        with pytest.raises(ConflictError, match="at least one active Organisation Admin"):
            identity_service.update_user(db, admin, second.id, **change)
    db.refresh(second)
    assert second.is_active and second.role is UserRole.ADMIN


@pytest.mark.parametrize("who", ["analyst_headers", "viewer_headers"])
def test_analysts_and_viewers_cannot_change_roles_or_invite(client, request, analyst, viewer, who, dev_no_smtp):  # noqa: F811
    h = request.getfixturevalue(who)
    me = analyst if who == "analyst_headers" else viewer
    assert client.patch(f"{API}/organization/users/{me.id}", json={"role": "admin", "confirm_admin": True},
                        headers=h).status_code == 403
    assert _invite(client, h, email="sneaky@example.com").status_code == 403
    assert client.get(f"{API}/organization/users", headers=h).status_code == 403


def test_org_admin_cannot_change_another_organisations_user(client, admin_headers, tenant_b):  # noqa: F811
    b = tenant_b["users"][UserRole.ANALYST]
    assert client.patch(f"{API}/organization/users/{b.id}", json={"is_active": False}, headers=admin_headers).status_code == 404


# ------------------------------------------------------------- Team Members data
def test_team_members_list_shows_inviter_projects_and_last_sign_in(client, db, admin, admin_headers, project_a, dev_no_smtp):  # noqa: F811
    r = _invite(client, admin_headers, email="tm.one@example.com",
                project_access=[{"project_id": str(project_a.id), "role": "analyst"}])
    _accept(client, _token(r.json()["dev_invite_url"]))
    _login(client, "tm.one@example.com")
    rows = {u["email"]: u for u in client.get(f"{API}/organization/users", headers=admin_headers).json()}
    emp = rows["tm.one@example.com"]
    assert emp["invited_by_email"] == admin.email and emp["invited_at"] and emp["project_count"] == 1
    assert emp["last_login_at"] is not None
    assert rows[admin.email]["project_count"] is None                    # admins reach every project
    assert "password_hash" not in str(rows)


def test_user_activity_is_scoped_to_the_organisation(client, db, admin_headers, analyst, tenant_b):  # noqa: F811
    client.patch(f"{API}/organization/users/{analyst.id}", json={"is_active": False}, headers=admin_headers)
    events = client.get(f"{API}/organization/users/{analyst.id}/activity", headers=admin_headers).json()
    assert any(e["event_type"] == "user.updated" for e in events)
    b = tenant_b["users"][UserRole.ANALYST]
    assert client.get(f"{API}/organization/users/{b.id}/activity", headers=admin_headers).status_code == 404


# ------------------------------------------------------------- grants table under RLS
def test_invitation_grants_are_tenant_scoped(db, admin, project_a, tenant_b):  # noqa: F811
    inv = Invitation(organization_id=admin.organization_id, email="g@example.com", role=UserRole.ANALYST,
                     token_hash=uuid.uuid4().hex * 2, invited_by_id=admin.id,
                     expires_at=identity_service._now())
    db.add(inv)
    db.flush()
    db.add(InvitationProjectGrant(invitation_id=inv.id, organization_id=admin.organization_id,
                                  project_id=project_a.id, role="analyst"))
    db.commit()
    for scope, org, expected in (("tenant", admin.organization_id, 1), ("tenant", tenant_b["org"].id, 0),
                                 ("platform", None, 0), ("auth", None, 0), ("none", None, 0)):
        sp = db.begin_nested()
        db.execute(text("SET LOCAL ROLE vapt360_app"))
        db.execute(text("SELECT set_config('app.org_id', :o, true), set_config('app.scope', :s, true)"),
                   {"o": str(org) if org else "", "s": scope})
        assert db.execute(text("SELECT count(*) FROM invitation_project_grants")).scalar() == expected, scope
        sp.rollback()
    assert db.execute(text("SELECT has_table_privilege('vapt360_worker', 'invitation_project_grants', 'SELECT')")).scalar() is False
