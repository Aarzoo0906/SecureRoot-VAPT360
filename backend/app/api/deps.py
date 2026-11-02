"""Request-scoped dependencies: database session, current user, role guards."""
import uuid
from collections.abc import Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.security import TokenError, decode_access_token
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


require_admin = require_roles(UserRole.ADMIN)
require_analyst_or_admin = require_roles(UserRole.ADMIN, UserRole.ANALYST)
