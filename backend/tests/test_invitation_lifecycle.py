"""Invitation lifecycle (2026-11-25): resend, platform invitation management,
expired-invitation re-invites, token invalidation, delivery failure."""
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import event, select

from app.core.config import get_settings
from app.models.audit_event import AuditEvent
from app.models.identity import Invitation
from app.models.organization import Organization
from app.services import email_service
from tests.conftest import STRONG_PASSWORD, _login
from tests.test_identity import _token, dev_no_smtp  # noqa: F401  (fixture)
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)

API = "/api/v1"
ORG_INV = f"{API}/organization/invitations"
PLAT_INV = f"{API}/platform/invitations"


def _invite(client, headers, email="new.person@example.com", role="analyst"):
    r = client.post(ORG_INV, json={"email": email, "role": role}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def _platform_invite(client, super_admin_headers, org_id, email="new.admin@example.com"):
    r = client.post(f"{API}/platform/organizations/{org_id}/invitations", json={"email": email, "role": "admin"},
                    headers=super_admin_headers)
    assert r.status_code == 201, r.text
    return r.json()


def _preview(client, token):
    return client.post(f"{API}/auth/invitations/preview", json={"token": token}).status_code


def _accept(client, token, name="New Person"):
    return client.post(f"{API}/auth/invitations/accept", json={"token": token, "full_name": name, "password": STRONG_PASSWORD})


def _expire(db, inv_id):
    inv = db.get(Invitation, inv_id)
    inv.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()


# 1-5 ---------------------------------------------------------------------------
def test_org_admin_resends_a_pending_invitation(client, db, admin_headers, dev_no_smtp):  # noqa: F811
    first = _invite(client, admin_headers)
    inv_id, old_token = first["invitation"]["id"], _token(first["dev_invite_url"])
    old_expiry = db.get(Invitation, inv_id).expires_at
    old_hash = db.get(Invitation, inv_id).token_hash
    r = client.post(f"{ORG_INV}/{inv_id}/resend", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    new_token = _token(body["dev_invite_url"])
    assert body["invitation"]["id"] == inv_id and body["invitation"]["status"] == "open"   # same invitation, no duplicate
    assert new_token != old_token
    db.expire_all()
    row = db.get(Invitation, inv_id)
    assert row.token_hash != old_hash and row.expires_at >= old_expiry                       # rotated, expiry refreshed
    assert _preview(client, old_token) == 400                                               # previous link is dead
    assert _accept(client, new_token).status_code == 201                                    # newest link works
    assert len(db.scalars(select(Invitation).where(Invitation.email == "new.person@example.com")).all()) == 1


# 9: expired invitations can be resent (they become pending again) ---------------
def test_expired_invitation_can_be_resent_and_then_accepted(client, db, admin_headers, dev_no_smtp):  # noqa: F811
    first = _invite(client, admin_headers)
    _expire(db, first["invitation"]["id"])
    listed = {i["id"]: i for i in client.get(ORG_INV, headers=admin_headers).json()}
    assert listed[first["invitation"]["id"]]["status"] == "expired"
    r = client.post(f"{ORG_INV}/{first['invitation']['id']}/resend", headers=admin_headers).json()
    assert r["invitation"]["status"] == "open"
    assert _accept(client, _token(r["dev_invite_url"])).status_code == 201


# 5 (expired re-invite fix), 10 ---------------------------------------------------
def test_expired_invitation_no_longer_blocks_a_new_invitation(client, db, admin_headers, dev_no_smtp):  # noqa: F811
    first = _invite(client, admin_headers)
    assert client.post(ORG_INV, json={"email": "new.person@example.com", "role": "viewer"},
                       headers=admin_headers).status_code == 409                          # 10: one valid invitation only
    _expire(db, first["invitation"]["id"])
    second = client.post(ORG_INV, json={"email": "new.person@example.com", "role": "viewer"}, headers=admin_headers)
    assert second.status_code == 201, second.text
    listed = {i["id"]: i["status"] for i in client.get(ORG_INV, headers=admin_headers).json()}
    assert listed[first["invitation"]["id"]] == "expired" and listed[second.json()["invitation"]["id"]] == "open"
    assert _preview(client, _token(first["dev_invite_url"])) == 400
    assert db.get(Invitation, first["invitation"]["id"]) is not None                       # history kept, not deleted
    ev = db.scalar(select(AuditEvent).where(AuditEvent.event_type == "invitation.created")
                   .order_by(AuditEvent.occurred_at.desc()))
    assert ev.metadata_["superseded_invitation_ids"] == first["invitation"]["id"]


def test_revoked_invitation_does_not_block_a_new_one(client, db, admin_headers, dev_no_smtp):  # noqa: F811
    first = _invite(client, admin_headers)
    client.post(f"{ORG_INV}/{first['invitation']['id']}/revoke", headers=admin_headers)
    assert client.post(ORG_INV, json={"email": "new.person@example.com", "role": "analyst"},
                       headers=admin_headers).status_code == 201


# 7, 8, 17, 18, 19 ------------------------------------------------------------------
def test_accepted_and_revoked_invitations_cannot_be_resent_or_reused(client, db, admin_headers, dev_no_smtp):  # noqa: F811
    accepted = _invite(client, admin_headers, email="done@example.com")
    tok = _token(accepted["dev_invite_url"])
    assert _accept(client, tok).status_code == 201
    r = client.post(f"{ORG_INV}/{accepted['invitation']['id']}/resend", headers=admin_headers)
    assert r.status_code == 409 and "accepted" in r.json()["detail"]
    assert _accept(client, tok, "Again").status_code in (400, 409)                       # 17: single use
    revoked = _invite(client, admin_headers, email="gone@example.com")
    assert client.post(f"{ORG_INV}/{revoked['invitation']['id']}/revoke", headers=admin_headers).status_code == 200
    r = client.post(f"{ORG_INV}/{revoked['invitation']['id']}/resend", headers=admin_headers)
    assert r.status_code == 409 and "revoked" in r.json()["detail"]
    assert _accept(client, _token(revoked["dev_invite_url"])).status_code == 400          # 18
    assert client.post(f"{ORG_INV}/{revoked['invitation']['id']}/revoke", headers=admin_headers).status_code == 409
    expired = _invite(client, admin_headers, email="late@example.com")
    _expire(db, expired["invitation"]["id"])
    assert _accept(client, _token(expired["dev_invite_url"])).status_code == 400          # 19


# 6, 24 ------------------------------------------------------------------------------
def test_org_admin_cannot_resend_or_revoke_another_organisations_invitation(client, db, admin_headers, tenant_b, dev_no_smtp):  # noqa: F811
    hb = _login(client, tenant_b["users"][__import__("app.models.enums", fromlist=["UserRole"]).UserRole.ADMIN].email)
    theirs = _invite(client, hb, email="b.person@example.com")
    inv_id = theirs["invitation"]["id"]
    assert client.post(f"{ORG_INV}/{inv_id}/resend", headers=admin_headers).status_code == 404
    assert client.post(f"{ORG_INV}/{inv_id}/revoke", headers=admin_headers).status_code == 404
    assert inv_id not in {i["id"] for i in client.get(ORG_INV, headers=admin_headers).json()}
    assert client.post(f"{ORG_INV}/{uuid.uuid4()}/resend", headers=admin_headers).status_code == 404
    assert _preview(client, _token(theirs["dev_invite_url"])) == 200                       # untouched


# 11-14, 21 ----------------------------------------------------------------------------
def test_super_admin_lists_resends_and_revokes_platform_invitations(client, db, super_admin, super_admin_headers,
                                                                    admin, admin_headers, tenant_b, dev_no_smtp):  # noqa: F811
    org_a = admin.organization_id
    created = _platform_invite(client, super_admin_headers, org_a)
    analyst_inv = _invite(client, admin_headers, email="org.analyst@example.com")         # not a platform invitation
    rows = client.get(PLAT_INV, headers=super_admin_headers)
    assert rows.status_code == 200
    by_id = {r["id"]: r for r in rows.json()}
    row = by_id[created["invitation"]["id"]]
    assert row["status"] == "open" and row["organization_slug"] == "secureroot" and row["email"] == "new.admin@example.com"
    assert row["invited_by_email"] == super_admin.email and row["role"] == "admin"
    assert analyst_inv["invitation"]["id"] not in by_id                                   # only admin invitations
    assert client.get(PLAT_INV, params={"organization_id": str(tenant_b["org"].id)}, headers=super_admin_headers).json() == []
    assert client.get(PLAT_INV, params={"status": "bogus"}, headers=super_admin_headers).status_code == 422

    r = client.post(f"{PLAT_INV}/{created['invitation']['id']}/resend", headers=super_admin_headers)
    assert r.status_code == 200
    assert _preview(client, _token(created["dev_invite_url"])) == 400 and _preview(client, _token(r.json()["dev_invite_url"])) == 200
    assert client.post(f"{PLAT_INV}/{analyst_inv['invitation']['id']}/resend", headers=super_admin_headers).status_code == 404
    rv = client.post(f"{PLAT_INV}/{created['invitation']['id']}/revoke", headers=super_admin_headers)
    assert rv.status_code == 200 and rv.json()["status"] == "revoked"
    assert client.get(PLAT_INV, params={"status": "revoked"}, headers=super_admin_headers).json()[0]["id"] == created["invitation"]["id"]
    trail = {e["event_type"] for e in client.get(f"{API}/platform/audit-events", headers=super_admin_headers).json()}
    assert {"platform.invitation_created", "platform.invitation_resent", "platform.invitation_revoked"} <= trail
    org_events = {e.event_type: e for e in db.scalars(select(AuditEvent).where(AuditEvent.organization_id == org_a))}
    resent = org_events["invitation.resent"]
    assert resent.actor_id == super_admin.id and resent.metadata_["previous_state"] == "open"
    assert resent.metadata_["new_expires_at"] and resent.metadata_["email"] == "new.admin@example.com"
    assert "invitation.revoked" in org_events and "invitation.created" in org_events


# 15, 16 --------------------------------------------------------------------------------
@pytest.mark.parametrize("who", ["admin_headers", "analyst_headers", "viewer_headers"])
def test_tenant_roles_cannot_use_platform_invitation_endpoints(client, request, who, super_admin_headers, admin, dev_no_smtp):  # noqa: F811
    inv = _platform_invite(client, super_admin_headers, admin.organization_id)
    h = request.getfixturevalue(who)
    assert client.get(PLAT_INV, headers=h).status_code == 403
    assert client.post(f"{PLAT_INV}/{inv['invitation']['id']}/resend", headers=h).status_code == 403
    assert client.post(f"{PLAT_INV}/{inv['invitation']['id']}/revoke", headers=h).status_code == 403


def test_analysts_and_viewers_cannot_resend_org_invitations(client, admin_headers, analyst_headers, viewer_headers, dev_no_smtp):  # noqa: F811
    inv = _invite(client, admin_headers)
    for h in (analyst_headers, viewer_headers):
        assert client.post(f"{ORG_INV}/{inv['invitation']['id']}/resend", headers=h).status_code == 403


# 20 -------------------------------------------------------------------------------------
def test_tokens_never_appear_in_list_responses(client, db, admin_headers, super_admin_headers, admin, dev_no_smtp):  # noqa: F811
    org_inv = _invite(client, admin_headers)
    plat_inv = _platform_invite(client, super_admin_headers, admin.organization_id)
    hashes = {db.get(Invitation, x["invitation"]["id"]).token_hash for x in (org_inv, plat_inv)}
    raw = {_token(x["dev_invite_url"]) for x in (org_inv, plat_inv)}
    for text_ in (client.get(ORG_INV, headers=admin_headers).text, client.get(PLAT_INV, headers=super_admin_headers).text):
        assert "token" not in text_ and not any(h in text_ for h in hashes) and not any(t in text_ for t in raw)
    for ev in db.scalars(select(AuditEvent).where(AuditEvent.event_type.like("%invitation%"))):
        dumped = str(ev.metadata_) + ev.detail
        assert not any(t in dumped for t in raw) and not any(h in dumped for h in hashes)


# 22 -------------------------------------------------------------------------------------
def test_resend_is_rate_limited(client, admin_headers, monkeypatch, dev_no_smtp):  # noqa: F811
    monkeypatch.setattr(get_settings(), "rate_limit_enabled", True)
    inv = _invite(client, admin_headers)
    codes = [client.post(f"{ORG_INV}/{inv['invitation']['id']}/resend", headers=admin_headers).status_code for _ in range(6)]
    assert codes[:5] == [200] * 5 and codes[5] == 429


# 23 -------------------------------------------------------------------------------------
def test_failed_delivery_leaves_the_previous_link_in_force(client, db, admin_headers, monkeypatch, dev_no_smtp):  # noqa: F811
    inv = _invite(client, admin_headers)
    inv_id, old_token = inv["invitation"]["id"], _token(inv["dev_invite_url"])
    before = db.get(Invitation, inv_id)
    old_hash, old_expiry = before.token_hash, before.expires_at
    monkeypatch.setattr(get_settings(), "smtp_host", "smtp.example.test")

    def boom(*a, **k):
        raise email_service.EmailDeliveryFailed("Email could not be delivered")
    monkeypatch.setattr(email_service, "deliver", boom)
    r = client.post(f"{ORG_INV}/{inv_id}/resend", headers=admin_headers)
    assert r.status_code == 409 and "not completed" in r.json()["detail"]
    db.expire_all()
    row = db.get(Invitation, inv_id)
    assert row.token_hash == old_hash and row.expires_at == old_expiry                     # nothing changed
    assert _preview(client, old_token) == 200                                              # old link still valid
    assert db.scalar(select(AuditEvent).where(AuditEvent.event_type == "invitation.resent")) is None
    # production without SMTP: refused, nothing changed
    monkeypatch.setattr(get_settings(), "smtp_host", None)
    monkeypatch.setattr(get_settings(), "app_env", "production")
    assert client.post(f"{ORG_INV}/{inv_id}/resend", headers=admin_headers).status_code == 409
    db.expire_all()
    assert db.get(Invitation, inv_id).token_hash == old_hash


def test_resend_is_refused_for_a_suspended_organisation(client, db, admin, admin_headers, dev_no_smtp):  # noqa: F811
    inv = _invite(client, admin_headers)
    org = db.get(Organization, admin.organization_id)
    from app.models.organization import OrganizationStatus
    org.status = OrganizationStatus.SUSPENDED
    db.commit()
    from app.services import identity_service
    from app.services.exceptions import ConflictError
    with pytest.raises(ConflictError):
        identity_service.resend_invitation(db, admin, uuid.UUID(inv["invitation"]["id"]))


# 25 -------------------------------------------------------------------------------------
def test_resend_locks_the_row_and_only_the_newest_token_is_valid(client, db, admin_headers, dev_no_smtp):  # noqa: F811
    inv = _invite(client, admin_headers)
    inv_id = inv["invitation"]["id"]
    seen: list[str] = []

    def capture(conn, cursor, statement, params, context, executemany):
        if "FROM invitations" in statement and "FOR UPDATE" in statement:
            seen.append(statement)
    engine_conn = db.connection()
    event.listen(engine_conn, "before_cursor_execute", capture)
    try:
        tokens = [_token(inv["dev_invite_url"])]
        for _ in range(3):
            tokens.append(_token(client.post(f"{ORG_INV}/{inv_id}/resend", headers=admin_headers).json()["dev_invite_url"]))
    finally:
        event.remove(engine_conn, "before_cursor_execute", capture)
    assert seen, "resend must lock the invitation row (SELECT ... FOR UPDATE)"
    assert [_preview(client, t) for t in tokens] == [400, 400, 400, 200]                   # exactly one valid link
    assert len(db.scalars(select(Invitation).where(Invitation.id == inv_id)).all()) == 1
