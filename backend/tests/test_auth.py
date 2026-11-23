from datetime import timedelta

import pytest

import jwt
from sqlalchemy import select

from app.core.config import get_settings
from app.core.security import create_access_token, hash_password, verify_password
from app.models.user import User
from tests.conftest import STRONG_PASSWORD, bearer

REGISTER = "/api/v1/auth/register"
LOGIN = "/api/v1/auth/login"
ME = "/api/v1/auth/me"
USERS_ME = "/api/v1/users/me"
USERS = "/api/v1/users"

NEW_USER = {"email": "New.Person@Example.com", "full_name": "New Person", "password": STRONG_PASSWORD}


# 1. Successful registration -------------------------------------------------
def test_register_creates_analyst_with_normalised_email(client, db, registration_enabled):
    response = client.post(REGISTER, json=NEW_USER)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["email"] == "new.person@example.com"
    assert body["role"] == "analyst"
    assert body["is_active"] is True
    assert "password_hash" not in body and "password" not in body

    stored = db.scalar(select(User).where(User.email == "new.person@example.com"))
    assert stored is not None
    assert stored.password_hash != STRONG_PASSWORD
    assert stored.password_hash.startswith("$argon2id$")


def test_register_rejects_role_field(client, registration_enabled):
    response = client.post(REGISTER, json={**NEW_USER, "role": "admin"})
    assert response.status_code == 422


def test_register_rejects_weak_password(client, registration_enabled):
    response = client.post(REGISTER, json={**NEW_USER, "password": "short"})
    assert response.status_code == 422


# 2. Duplicate e-mail --------------------------------------------------------
def test_register_duplicate_email_conflict(client, analyst, registration_enabled):
    response = client.post(
        REGISTER, json={**NEW_USER, "email": analyst.email.upper()}
    )
    assert response.status_code == 409
    assert "already exists" in response.json()["detail"]


# 3. Successful login --------------------------------------------------------
def test_login_returns_bearer_token(client, analyst):
    response = client.post(LOGIN, json={"email": analyst.email, "password": STRONG_PASSWORD})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == get_settings().access_token_expire_minutes * 60
    claims = jwt.decode(body["access_token"], options={"verify_signature": False})
    assert claims["sub"] == str(analyst.id)
    assert claims["type"] == "access"
    assert "role" not in claims and "email" not in claims


# 4. Incorrect password ------------------------------------------------------
def test_login_wrong_password(client, analyst):
    response = client.post(LOGIN, json={"email": analyst.email, "password": "Wrong-Password-99"})
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


# 5. Unknown e-mail ----------------------------------------------------------
def test_login_unknown_email_same_response_as_wrong_password(client, analyst):
    wrong = client.post(LOGIN, json={"email": analyst.email, "password": "Wrong-Password-99"})
    unknown = client.post(LOGIN, json={"email": "nobody@example.com", "password": STRONG_PASSWORD})
    assert unknown.status_code == 401
    assert unknown.json() == wrong.json()


# 6. Inactive user -----------------------------------------------------------
def test_inactive_user_cannot_login_or_use_token(client, db, analyst, analyst_headers):
    analyst.is_active = False
    db.commit()

    login = client.post(LOGIN, json={"email": analyst.email, "password": STRONG_PASSWORD})
    assert login.status_code == 403

    # A token issued before deactivation stops working immediately.
    assert client.get(ME, headers=analyst_headers).status_code == 401


# 7. Successful token verification ------------------------------------------
def test_me_returns_current_user(client, analyst, analyst_headers):
    response = client.get(ME, headers=analyst_headers)
    assert response.status_code == 200
    assert response.json()["id"] == str(analyst.id)
    assert response.json()["email"] == analyst.email


# 8. Invalid token -----------------------------------------------------------
def test_invalid_tokens_rejected(client, analyst):
    assert client.get(ME, headers=bearer("not-a-jwt")).status_code == 401

    settings = get_settings()
    forged = jwt.encode(
        {"sub": str(analyst.id), "type": "access", "iat": 0, "exp": 2_000_000_000},
        "wrong-key-" * 5,
        algorithm=settings.jwt_algorithm,
    )
    assert client.get(ME, headers=bearer(forged)).status_code == 401

    # "none" algorithm must never be accepted.
    unsigned = jwt.encode({"sub": str(analyst.id), "type": "access"}, key=None, algorithm="none")
    assert client.get(ME, headers=bearer(unsigned)).status_code == 401

    # Correct signature but wrong token type.
    wrong_type = jwt.encode(
        {"sub": str(analyst.id), "type": "refresh", "iat": 0, "exp": 2_000_000_000},
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )
    assert client.get(ME, headers=bearer(wrong_type)).status_code == 401


# 9. Expired token -----------------------------------------------------------
def test_expired_token_rejected(client, analyst):
    token, _ = create_access_token(str(analyst.id), expires_delta=timedelta(minutes=-1))
    response = client.get(ME, headers=bearer(token))
    assert response.status_code == 401


# 10. Missing header ---------------------------------------------------------
def test_missing_authorization_header(client):
    response = client.get(ME)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert client.get(ME, headers={"Authorization": "Basic abc"}).status_code == 401


# 11. Protected endpoint -----------------------------------------------------
def test_users_me_protected(client, analyst, analyst_headers):
    assert client.get(USERS_ME).status_code == 401
    response = client.get(USERS_ME, headers=analyst_headers)
    assert response.status_code == 200
    assert response.json()["role"] == "analyst"


# 12. Admin-only endpoint ----------------------------------------------------
def test_admin_can_list_users(client, admin, analyst, admin_headers):
    response = client.get(USERS, headers=admin_headers)
    assert response.status_code == 200
    emails = {u["email"] for u in response.json()}
    assert {admin.email, analyst.email} <= emails


# 13. Analyst denied ---------------------------------------------------------
def test_analyst_forbidden_from_admin_endpoint(client, analyst_headers):
    response = client.get(USERS, headers=analyst_headers)
    assert response.status_code == 403


# 14. Hash never leaks -------------------------------------------------------
def test_password_hash_never_in_responses(client, admin, analyst, admin_headers, analyst_headers, registration_enabled):
    responses = [
        client.post(REGISTER, json=NEW_USER),
        client.get(ME, headers=analyst_headers),
        client.get(USERS_ME, headers=admin_headers),
        client.get(USERS, headers=admin_headers),
    ]
    for response in responses:
        assert response.status_code in (200, 201)
        assert "password_hash" not in response.text
        assert "$argon2" not in response.text


# Unit-level checks ----------------------------------------------------------
def test_hashing_roundtrip_and_salting():
    h1, h2 = hash_password(STRONG_PASSWORD), hash_password(STRONG_PASSWORD)
    assert h1 != h2
    assert verify_password(STRONG_PASSWORD, h1) and verify_password(STRONG_PASSWORD, h2)
    assert not verify_password("other", h1)
    assert not verify_password(STRONG_PASSWORD, "garbage")


# Secure defaults (pre-commit hardening) -------------------------------------
def test_registration_is_disabled_by_default():
    from app.core.config import Settings
    assert Settings.model_fields["allow_public_registration"].default is False


def test_registration_rejected_when_disabled(client, db, registration_disabled):
    response = client.post(REGISTER, json=NEW_USER)
    assert response.status_code == 403
    assert response.json()["detail"] == "Public registration is disabled"
    assert db.scalar(select(User).where(User.email == "new.person@example.com")) is None


def test_admin_bootstrap_works_with_registration_disabled(db, registration_disabled):
    from app.models.enums import UserRole
    from app.services import auth_service
    admin = auth_service.register_user(
        db, email="bootstrap@example.com", full_name="Boot Strap", password=STRONG_PASSWORD, role=UserRole.ADMIN
    )
    assert admin.role is UserRole.ADMIN and admin.is_active


def test_cors_preflight_allows_patch(client):
    response = client.options(
        "/api/v1/clients/00000000-0000-0000-0000-000000000000",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "PATCH",
            "Access-Control-Request-Headers": "Authorization, Content-Type",
        },
    )
    assert response.status_code == 200, response.text
    assert "PATCH" in response.headers["access-control-allow-methods"]
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "authorization" in response.headers["access-control-allow-headers"].lower()
    # Origins and headers are unchanged: an unknown origin gets no CORS grant.
    denied = client.options(
        "/api/v1/clients/00000000-0000-0000-0000-000000000000",
        headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "PATCH"},
    )
    assert "access-control-allow-origin" not in denied.headers


def test_security_refuses_to_sign_without_secret(monkeypatch):
    from app.core.security import create_access_token, decode_access_token
    monkeypatch.setattr(get_settings(), "jwt_secret_key", None)
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        create_access_token("x")
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        decode_access_token("eyJ.x.y")


def test_settings_load_without_jwt_secret_for_worker(monkeypatch):
    """The worker container is not given the API secret and must still start."""
    from app.core.config import Settings
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    s = Settings(_env_file=None, database_url="postgresql://u:p@h/db")
    assert s.jwt_secret_key is None and s.allow_public_registration is False
