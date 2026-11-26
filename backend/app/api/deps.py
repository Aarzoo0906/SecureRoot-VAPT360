"""Request-scoped dependencies: database session, current user, role guards."""
import uuid
from collections.abc import Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.security import TokenError, decode_access_token, password_version
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.user import User
from app.services import auth_service

# auto_error=False so a missing header is handled here with a consistent
# 401 + WWW-Authenticate instead of FastAPI's default 403.
_bearer = HTTPBearer(auto_error=False, description="JWT access token")

_UNAUTHENTICATED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Not authenticated",
    headers={"WWW-Authenticate": "Bearer"},
)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the bearer token to an active user. The user is loaded from the
    database on every request, so role changes and deactivation take effect
    immediately rather than at token expiry."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _UNAUTHENTICATED

    try:
        payload = decode_access_token(credentials.credentials)
        user_id = uuid.UUID(str(payload["sub"]))
    except (TokenError, ValueError, KeyError):
        raise _UNAUTHENTICATED from None

    user = auth_service.get_user_by_id(db, user_id)
    if user is None or not user.is_active:
        raise _UNAUTHENTICATED
    # Logout (2026-11-23): a revoked token id is dead even before it expires.
    jti = payload.get("jti")
    if jti is not None:
        from app.models.identity import RevokedAccessToken
        if db.get(RevokedAccessToken, str(jti)) is not None:
            raise _UNAUTHENTICATED
    # Final sprint Day 1: a token issued before the latest password change
    # (or one without the claim, once a password has been changed) is dead.
    if payload.get("pwd", 0) != password_version(user.password_changed_at):
        raise _UNAUTHENTICATED
    # Multi-tenancy (2026-11-23): a suspended organisation's users are refused.
    if user.organization_id is not None:
        from app.models.organization import Organization, OrganizationStatus
        org = db.get(Organization, user.organization_id)
        if org is None or org.status is not OrganizationStatus.ACTIVE:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Organisation is suspended")
    # Row-level security context for the rest of the request (every later
    # transaction of this session re-applies it; app/db/rls.py).
    from app.db import rls
    if user.role is UserRole.SUPER_ADMIN:
        rls.set_context(db, organization_id=None, scope="platform")
    else:
        rls.set_context(db, organization_id=user.organization_id, scope="tenant")
    return user


def require_roles(*roles: UserRole) -> Callable[..., User]:
    """Build a dependency that allows only the given roles (403 otherwise)."""
    allowed = frozenset(roles)

    def _check(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return user

    return _check


# ADMIN is the Organisation Admin (scoped to one organisation by access_service);
# SUPER_ADMIN is the platform operator and is deliberately NOT included here.
require_admin = require_roles(UserRole.ADMIN)
require_super_admin = require_roles(UserRole.SUPER_ADMIN)
require_analyst_or_admin = require_roles(UserRole.ADMIN, UserRole.ANALYST)
# Task 4 (2026-11-25): READ routes of project data. Any organisation role may
# call them; WHAT they may read is then decided by access_service
# (organisation first, then project membership: Viewers and Analysts see only
# projects they are members of, Organisation Admins their whole organisation).
# Write routes keep require_analyst_or_admin / require_admin. Super admins have
# no tenant data access and stay excluded (403), as before.
require_tenant_member = require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER)
