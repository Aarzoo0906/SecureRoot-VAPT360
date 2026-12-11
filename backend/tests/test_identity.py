"""Invitations, password reset, refresh-token rotation and logout (2026-11-23)."""
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.core.config import get_settings
from app.models.audit_event import AuditEvent
from app.models.enums import UserRole
from app.models.identity import Invitation, PasswordResetToken, RefreshToken
from app.models.user import User
from app.services import email_service
from tests.conftest import STRONG_PASSWORD, _login

API = "/api/v1"
NEW_PASSWORD = "Another-Strong-Pass-42"


@pytest.fixture
def dev_no_smtp(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "app_env", "development")
    monkeypatch.setattr(s, "smtp_host", None)


@pytest.fixture
def outbox(monkeypatch):
    sent = []
    monkeypatch.setattr(get_settings(), "smtp_host", "smtp.example.test")
    monkeypatch.setattr(email_service, "deliver", lambda to, subject, body: sent.append((to, subject, body)))
    return sent


def _token(url: str) -> str:
    return url.split("token=", 1)[1]


# ---------------------------------------------------------------- invitations
def test_invitation_full_flow_in_development(client, db, admin, admin_headers, dev_no_smtp):
    r = client.post(f"{API}/organization/invitations", json={"email": "New.Analyst@Example.com", "role": "analyst"},
                    headers=admin_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["emailed"] is False and body["dev_invite_url"].startswith(get_settings().public_app_url)
    token = _token(body["dev_invite_url"])
    inv = db.get(Invitation, body["invitation"]["id"])
    assert inv.token_hash != token and len(inv.token_hash) == 64           # only the hash is stored
    preview = client.post(f"{API}/auth/invitations/preview", json={"token": token}).json()
    assert preview["email"] == "new.analyst@example.com" and preview["role"] == "analyst"
    r = client.post(f"{API}/auth/invitations/accept", json={"token": token, "full_name": "New Analyst", "password": STRONG_PASSWORD})
    assert r.status_code == 201, r.text
    user = db.scalar(select(User).where(User.email == "new.analyst@example.com"))
    assert user.role is UserRole.ANALYST and user.organization_id == admin.organization_id
    assert client.post(f"{API}/auth/invitations/accept",
                       json={"token": token, "full_name": "Again", "password": STRONG_PASSWORD}).status_code == 400   # single use
    assert _login(client, user.email)
    types = set(db.scalars(select(AuditEvent.event_type).where(AuditEvent.organization_id == admin.organization_id)))
    assert {"invitation.created", "invitation.accepted"} <= types
    meta = [e.metadata_ for e in db.scalars(select(AuditEvent).where(AuditEvent.event_type == "invitation.created"))]
    assert all(token not in str(m) for m in meta)                           # the token never reaches the audit log


def test_invitation_is_emailed_when_smtp_is_configured(client, admin_headers, outbox):
    r = client.post(f"{API}/organization/invitations", json={"email": "mail@example.com", "role": "viewer"}, headers=admin_headers)
    assert r.status_code == 201 and r.json()["emailed"] is True and r.json()["dev_invite_url"] is None
    [(to, subject, body)] = outbox
    assert to == "mail@example.com" and "accept-invitation?token=" in body


def test_production_without_smtp_refuses_and_persists_nothing(client, db, admin_headers, monkeypatch):
    monkeypatch.setattr(get_settings(), "app_env", "production")
    monkeypatch.setattr(get_settings(), "smtp_host", None)
    r = client.post(f"{API}/organization/invitations", json={"email": "x@example.com", "role": "viewer"}, headers=admin_headers)
    assert r.status_code == 409 and "SMTP" in r.json()["detail"]
    assert db.scalar(select(Invitation).where(Invitation.email == "x@example.com")) is None


def test_invitation_rules(client, db, admin, admin_headers, analyst_headers, super_admin_headers, dev_no_smtp):
    url = f"{API}/organization/invitations"
    assert client.post(url, json={"email": "a@example.com", "role": "analyst"}, headers=analyst_headers).status_code == 403
    assert client.post(url, json={"email": "a@example.com", "role": "super_admin"}, headers=admin_headers).status_code == 422
    assert client.post(url, json={"email": admin.email, "role": "viewer"}, headers=admin_headers).status_code == 409   # existing account
    assert client.post(url, json={"email": "dup@example.com", "role": "viewer"}, headers=admin_headers).status_code == 201
    assert client.post(url, json={"email": "dup@example.com", "role": "viewer"}, headers=admin_headers).status_code == 409  # open duplicate
    # super admin may only invite organisation admins, into an existing organisation
    org = admin.organization_id
    sa = f"{API}/platform/organizations/{org}/invitations"
    assert client.post(sa, json={"email": "boss@example.com", "role": "analyst"}, headers=super_admin_headers).status_code == 403
    assert client.post(sa, json={"email": "boss@example.com", "role": "admin"}, headers=super_admin_headers).status_code == 201


def test_expired_and_revoked_invitations_cannot_be_used(client, db, admin_headers, dev_no_smtp):
    r = client.post(f"{API}/organization/invitations", json={"email": "late@example.com", "role": "viewer"}, headers=admin_headers).json()
    token = _token(r["dev_invite_url"])
    inv = db.get(Invitation, r["invitation"]["id"])
    inv.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    assert client.post(f"{API}/auth/invitations/preview", json={"token": token}).status_code == 400
    r = client.post(f"{API}/organization/invitations", json={"email": "gone@example.com", "role": "viewer"}, headers=admin_headers).json()
    assert client.post(f"{API}/organization/invitations/{r['invitation']['id']}/revoke", headers=admin_headers).json()["status"] == "revoked"
    assert client.post(f"{API}/auth/invitations/accept",
                       json={"token": _token(r["dev_invite_url"]), "full_name": "G", "password": STRONG_PASSWORD}).status_code == 400


# ---------------------------------------------------------------- user administration
def test_org_admin_deactivates_and_changes_roles(client, db, admin, analyst, admin_headers, analyst_headers):
    url = f"{API}/organization/users/{analyst.id}"
    assert client.patch(url, json={"role": "viewer"}, headers=admin_headers).json()["role"] == "viewer"
    assert client.patch(url, json={"is_active": False}, headers=admin_headers).json()["is_active"] is False
    assert client.get(f"{API}/auth/me", headers=analyst_headers).status_code == 401      # deactivated: session dead
    assert client.patch(f"{API}/organization/users/{admin.id}", json={"is_active": False}, headers=admin_headers).status_code == 409
    assert client.patch(url, json={"role": "super_admin"}, headers=admin_headers).status_code == 422


# ---------------------------------------------------------------- password reset
def test_password_reset_flow(client, db, analyst, dev_no_smtp):
    old = _login(client, analyst.email)
    unknown = client.post(f"{API}/auth/password-reset/request", json={"email": "nobody@example.com"})
    known = client.post(f"{API}/auth/password-reset/request", json={"email": analyst.email})
    assert unknown.status_code == known.status_code == 202
    assert unknown.json()["detail"] == known.json()["detail"]                       # no enumeration through the message
    token = _token(known.json()["dev_reset_url"])
    assert client.post(f"{API}/auth/password-reset/confirm", json={"token": token, "new_password": NEW_PASSWORD}).status_code == 204
    assert client.get(f"{API}/auth/me", headers=old).status_code == 401              # old sessions end
    assert client.post(f"{API}/auth/login", json={"email": analyst.email, "password": NEW_PASSWORD}).status_code == 200
    assert client.post(f"{API}/auth/password-reset/confirm", json={"token": token, "new_password": "Yet-Another-Pass-77"}).status_code == 400
    row = db.scalar(select(PasswordResetToken).where(PasswordResetToken.user_id == analyst.id))
    assert row.used_at is not None and row.token_hash != token


def test_expired_reset_token_refused(client, db, analyst, dev_no_smtp):
    token = _token(client.post(f"{API}/auth/password-reset/request", json={"email": analyst.email}).json()["dev_reset_url"])
    row = db.scalar(select(PasswordResetToken).where(PasswordResetToken.user_id == analyst.id))
    row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()
    assert client.post(f"{API}/auth/password-reset/confirm", json={"token": token, "new_password": NEW_PASSWORD}).status_code == 400


# ---------------------------------------------------------------- refresh / logout
CSRF = {"X-VAPT360-Request": "1"}


def test_refresh_rotation_reuse_detection_and_logout(client, db, analyst):
    r = client.post(f"{API}/auth/login", json={"email": analyst.email, "password": STRONG_PASSWORD})
    cookie_name = get_settings().refresh_cookie_name
    first = r.cookies.get(cookie_name)
    assert first and "httponly" in r.headers["set-cookie"].lower() and "samesite=strict" in r.headers["set-cookie"].lower()
    assert client.post(f"{API}/auth/refresh").status_code == 403                       # CSRF header required
    r2 = client.post(f"{API}/auth/refresh", headers=CSRF)
    assert r2.status_code == 200 and r2.json()["access_token"]
    second = r2.cookies.get(cookie_name)
    assert second and second != first
    # replaying the rotated (first) token ends the whole family
    client.cookies.clear()                                      # send only this token (httpx2 keeps per-domain duplicates)
    client.cookies.set(cookie_name, first, path="/api/v1/auth")
    assert client.post(f"{API}/auth/refresh", headers=CSRF).status_code == 401
    client.cookies.clear()                                      # send only this token (httpx2 keeps per-domain duplicates)
    client.cookies.set(cookie_name, second, path="/api/v1/auth")
    assert client.post(f"{API}/auth/refresh", headers=CSRF).status_code == 401
    assert all(t.revoked_at or t.rotated_at for t in db.scalars(select(RefreshToken).where(RefreshToken.user_id == analyst.id)))


def test_logout_revokes_access_token_and_refresh_session(client, analyst):
    r = client.post(f"{API}/auth/login", json={"email": analyst.email, "password": STRONG_PASSWORD})
    headers = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert client.get(f"{API}/auth/me", headers=headers).status_code == 200
    assert client.post(f"{API}/auth/logout", headers=headers).status_code == 204
    assert client.get(f"{API}/auth/me", headers=headers).status_code == 401           # revoked before expiry
    assert client.post(f"{API}/auth/refresh", headers=CSRF).status_code == 401


def test_password_change_ends_refresh_sessions(client, db, analyst):
    cookie_name = get_settings().refresh_cookie_name
    r = client.post(f"{API}/auth/login", json={"email": analyst.email, "password": STRONG_PASSWORD})
    old_cookie = r.cookies.get(cookie_name)
    headers = {"Authorization": f"Bearer {r.json()['access_token']}"}
    changed = client.post(f"{API}/auth/change-password", json={"current_password": STRONG_PASSWORD, "new_password": NEW_PASSWORD},
                          headers=headers)
    assert changed.status_code == 200
    new_cookie = changed.cookies.get(cookie_name)
    assert new_cookie and new_cookie != old_cookie            # this device gets a fresh session
    rows = list(db.scalars(select(RefreshToken).where(RefreshToken.user_id == analyst.id)))
    assert sum(t.revoked_at is None for t in rows) == 1        # every earlier session ended
    client.cookies.clear()                                      # send only this token (httpx2 keeps per-domain duplicates)
    client.cookies.set(cookie_name, old_cookie, path="/api/v1/auth")
    assert client.post(f"{API}/auth/refresh", headers=CSRF).status_code == 401
    client.cookies.clear()                                      # send only this token (httpx2 keeps per-domain duplicates)
    client.cookies.set(cookie_name, new_cookie, path="/api/v1/auth")
    assert client.post(f"{API}/auth/refresh", headers=CSRF).status_code == 200


def test_cors_preflight_allows_the_csrf_header_for_refresh(client):
    """Found in the Approval 2 live browser run: without X-VAPT360-Request in
    allow_headers the browser blocks POST /auth/refresh, so a reload signs out."""
    r = client.options(f"{API}/auth/refresh", headers={
        "Origin": "http://127.0.0.1:5173", "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "x-vapt360-request"})
    assert r.status_code == 200
    assert "x-vapt360-request" in r.headers["access-control-allow-headers"].lower()
    assert r.headers["access-control-allow-credentials"] == "true"
    assert r.headers["access-control-allow-origin"] == "http://127.0.0.1:5173"
