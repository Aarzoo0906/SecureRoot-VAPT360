"""Password hashing (Argon2id) and JWT access tokens (PyJWT).

Nothing in this module touches the database or the request. It is the only
place that knows how hashes and tokens are built, so policy changes stay local.
"""
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.config import get_settings

# argon2-cffi defaults: Argon2id, time_cost=3, memory_cost=64 MiB, parallelism=4,
# 16-byte salt, 32-byte hash. These are the OWASP-recommended parameters.
_hasher = PasswordHasher()

# Verified against when the e-mail is unknown so that login timing does not
# reveal whether an account exists.
DUMMY_PASSWORD_HASH = _hasher.hash("dummy-password-for-constant-time-check")

ACCESS_TOKEN_TYPE = "access"


class TokenError(Exception):
    """Raised for any token that must not be trusted: malformed, bad signature,
    wrong algorithm, wrong type, or expired."""


def _signing_key() -> str:
    """The API secret. Processes that never mint or verify tokens (the scan
    worker) run without it; here its absence is a hard error, never a
    fallback to an empty key."""
    key = get_settings().jwt_secret_key
    if not key:
        raise RuntimeError("JWT_SECRET_KEY is not configured; tokens cannot be issued or verified")
    return key


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    """True if the stored hash uses weaker parameters than the current policy."""
    return _hasher.check_needs_rehash(password_hash)


def password_version(changed_at: datetime | None) -> int:
    """Claim value binding a token to the password it was issued under:
    microseconds since the epoch of the last password change, 0 if never."""
    return int(changed_at.timestamp() * 1_000_000) if changed_at is not None else 0


def create_access_token(subject: str, expires_delta: timedelta | None = None, *, pwd: int = 0) -> tuple[str, int]:
    """Return (token, lifetime_seconds). `subject` is the user id as a string;
    `pwd` is `password_version(user.password_changed_at)`."""
    settings = get_settings()
    lifetime = expires_delta if expires_delta is not None else timedelta(
        minutes=settings.access_token_expire_minutes
    )
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": subject,
        "type": ACCESS_TOKEN_TYPE,
        "iat": now,
        "exp": now + lifetime,
        "pwd": pwd,
        # Token id (2026-11-23): lets logout revoke this exact token.
        "jti": secrets.token_hex(16),
    }
    token = jwt.encode(payload, _signing_key(), algorithm=settings.jwt_algorithm)
    return token, int(lifetime.total_seconds())


def decode_access_token(token: str) -> dict[str, Any]:
    """Validate signature, algorithm, expiry and token type. Raises TokenError."""
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            _signing_key(),
            algorithms=[settings.jwt_algorithm],  # never accept alg from the token
            options={"require": ["sub", "exp", "iat", "type"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("Token has expired") from exc
    except jwt.InvalidTokenError as exc:  # covers signature, algorithm, claims, format
        raise TokenError("Token is invalid") from exc

    if payload.get("type") != ACCESS_TOKEN_TYPE:
        raise TokenError("Token is not an access token")
    return payload
