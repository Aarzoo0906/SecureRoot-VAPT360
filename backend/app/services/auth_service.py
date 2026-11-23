"""Authentication use-cases. Raises domain exceptions; HTTP mapping lives in
the API layer so this module stays testable without FastAPI."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import (
    password_version,
    DUMMY_PASSWORD_HASH,
    create_access_token,
    hash_password,
    verify_password,
)
from app.models.enums import UserRole
from app.models.user import User
from app.schemas.auth import TokenResponse


class AuthError(Exception):
    """Base class for authentication failures."""


class EmailAlreadyRegistered(AuthError):
    pass


class InvalidCredentials(AuthError):
    pass


class InactiveUser(AuthError):
    pass


def normalize_email(email: str) -> str:
    return email.strip().lower()


def get_user_by_email(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == normalize_email(email)))


def default_organization_id(db: Session) -> uuid.UUID:
    from app.models.organization import DEFAULT_ORGANIZATION_SLUG, Organization
    org_id = db.scalar(select(Organization.id).where(Organization.slug == DEFAULT_ORGANIZATION_SLUG))
    if org_id is None:
        raise RuntimeError("default organisation is missing; run the database migrations")
    return org_id


def get_user_by_id(db: Session, user_id: uuid.UUID) -> User | None:
    return db.get(User, user_id)


def register_user(
    db: Session,
    *,
    email: str,
    full_name: str,
    password: str,
    role: UserRole = UserRole.ANALYST,
    organization_id: uuid.UUID | None = None,
) -> User:
    """Create a user. Public registration always passes the default role;
    only the admin bootstrap command passes `UserRole.ADMIN`.

    The pre-check gives a friendly error in the common case; the unique
    constraint on users.email is the real guard against two concurrent
    registrations, hence the IntegrityError handling."""
    email = normalize_email(email)
    if get_user_by_email(db, email) is not None:
        raise EmailAlreadyRegistered(email)
    # Tenancy (2026-11-23): a super admin belongs to no organisation; every
    # other account belongs to exactly one (default: the seeded organisation,
    # used by public registration and the bootstrap command).
    if role is UserRole.SUPER_ADMIN:
        organization_id = None
    elif organization_id is None:
        organization_id = default_organization_id(db)

    user = User(
        email=email,
        full_name=full_name.strip(),
        password_hash=hash_password(password),
        role=role,
        organization_id=organization_id,
        is_active=True,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise EmailAlreadyRegistered(email) from exc
    db.refresh(user)
    return user


def authenticate_user(db: Session, *, email: str, password: str) -> User:
    """Verify credentials. Unknown e-mail and wrong password are
    indistinguishable to the caller and take comparable time."""
    user = get_user_by_email(db, email)
    if user is None:
        verify_password(password, DUMMY_PASSWORD_HASH)
        raise InvalidCredentials()
    if not verify_password(password, user.password_hash):
        raise InvalidCredentials()
    if not user.is_active:
        raise InactiveUser()
    return user


def change_password(db: Session, user: User, *, current_password: str, new_password: str) -> None:
    """Verify the current password, then store the new hash and audit it.
    Raises InvalidCredentials for a wrong current password and ValueError
    when the new password equals the current one. Commits."""
    from app.services import audit_service

    if not verify_password(current_password, user.password_hash):
        raise InvalidCredentials()
    if verify_password(new_password, user.password_hash):
        raise ValueError("The new password must differ from the current one")
    user.password_hash = hash_password(new_password)
    # Ends every session issued under the old password (deps.get_current_user).
    user.password_changed_at = datetime.now(timezone.utc)
    audit_service.record(db, "user.password_changed", outcome="success", detail="password changed by the account owner",
                         actor=user, metadata={})
    db.commit()


def issue_token(user: User) -> TokenResponse:
    token, lifetime = create_access_token(subject=str(user.id), pwd=password_version(user.password_changed_at))
    return TokenResponse(access_token=token, expires_in=lifetime)
