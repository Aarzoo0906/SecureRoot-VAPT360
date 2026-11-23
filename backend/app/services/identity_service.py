"""Invitations, password resets, refresh tokens and logout (2026-11-23).

Tokens: 32 random bytes (urlsafe). Only SHA-256 hashes are stored; the raw
token appears once (email, or in development the acting admin's response)
and is never logged or written to audit metadata.
"""
from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import hash_password
from app.models.enums import TENANT_ROLES, UserRole
from app.models.identity import Invitation, PasswordResetToken, RefreshToken, RevokedAccessToken
from app.models.organization import Organization, OrganizationStatus
from app.models.user import User
from app.services import audit_service, auth_service, email_service
from app.services.exceptions import ConflictError, NotFoundError, PermissionDenied, ValidationFailed


def _new_token() -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    return raw, hash_token(raw)


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass
class Delivery:
    """How a one-time link reached its recipient."""
    emailed: bool
    dev_link: str | None = None   # development only, when SMTP is not configured


def _send(to: str, subject: str, body: str, link: str) -> Delivery:
    try:
        email_service.deliver(to, subject, body)
        return Delivery(emailed=True)
    except email_service.EmailNotConfigured:
        if get_settings().app_env == "development":
            return Delivery(emailed=False, dev_link=link)
        raise ConflictError("Email delivery is not configured (SMTP_HOST); the action was not completed") from None
    except email_service.EmailDeliveryFailed:
        raise ConflictError("The email could not be delivered; the action was not completed") from None


# --------------------------------------------------------------------------- invitations
def invite(db: Session, actor: User, *, organization_id: uuid.UUID, email: str, role: UserRole) -> tuple[Invitation, Delivery]:
    """Organisation Admin: own organisation, any tenant role. Super admin: any
    organisation, Organisation Admin role only (to bootstrap a tenant)."""
    email = auth_service.normalize_email(email)
    if role not in TENANT_ROLES:
        raise ValidationFailed("role must be admin, analyst or viewer")
    org = db.get(Organization, organization_id)
    if actor.role is UserRole.SUPER_ADMIN:
        if org is None:
            raise NotFoundError("Organisation not found")
        if role is not UserRole.ADMIN:
            raise PermissionDenied("A super admin can only invite organisation admins")
    elif actor.role is UserRole.ADMIN:
        if org is None or actor.organization_id != organization_id:
            raise NotFoundError("Organisation not found")
    else:
        raise PermissionDenied("Only administrators can invite users")
    if org.status is not OrganizationStatus.ACTIVE:
        raise ConflictError("The organisation is suspended")
    if auth_service.get_user_by_email(db, email) is not None:
        raise ConflictError("An account with this email already exists")
    raw, digest = _new_token()
    inv = Invitation(organization_id=organization_id, email=email, role=role, token_hash=digest,
                     invited_by_id=actor.id,
                     expires_at=_now() + timedelta(hours=get_settings().invitation_ttl_hours))
    db.add(inv)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ConflictError("An open invitation for this email already exists") from None
    link = f"{get_settings().public_app_url.rstrip('/')}/#/accept-invitation?token={raw}"
    org_name = org.name
    try:
        delivery = _send(email, f"You are invited to {org_name} on SecureRoot VAPT360",
                         f"You have been invited to join {org_name} on SecureRoot VAPT360 as {role.value}.\n\n"
                         f"Accept the invitation and choose a password:\n{link}\n\n"
                         f"The link expires in {get_settings().invitation_ttl_hours} hours and can be used once.\n", link)
    except ConflictError:
        db.rollback()   # undelivered: the invitation must not exist
        raise
    audit_service.record(db, "invitation.created", outcome="success", detail=f"invitation created ({role.value})",
                         actor=actor, organization_id=organization_id,
                         metadata={"invitation_id": str(inv.id), "email": email, "role": role.value,
                                   "emailed": delivery.emailed})
    db.commit()
    db.refresh(inv)
    return inv, delivery


def list_invitations(db: Session, organization_id: uuid.UUID) -> list[Invitation]:
    return list(db.scalars(select(Invitation).where(Invitation.organization_id == organization_id)
                           .order_by(Invitation.created_at.desc())))


def revoke_invitation(db: Session, actor: User, invitation_id: uuid.UUID) -> Invitation:
    inv = db.get(Invitation, invitation_id)
    if inv is None or (actor.role is not UserRole.SUPER_ADMIN and inv.organization_id != actor.organization_id):
        raise NotFoundError("Invitation not found")
    if inv.accepted_at is not None or inv.revoked_at is not None:
        raise ConflictError("The invitation is no longer open")
    inv.revoked_at = _now()
    audit_service.record(db, "invitation.revoked", outcome="success", detail="invitation revoked", actor=actor,
                         organization_id=inv.organization_id, metadata={"invitation_id": str(inv.id)})
    db.commit()
    return inv


def _open_invitation(db: Session, raw_token: str) -> Invitation:
    inv = db.scalar(select(Invitation).where(Invitation.token_hash == hash_token(raw_token)))
    if inv is None or inv.accepted_at is not None or inv.revoked_at is not None or inv.expires_at <= _now():
        raise NotFoundError("This invitation is invalid or has expired")
    org = db.get(Organization, inv.organization_id)
    if org is None or org.status is not OrganizationStatus.ACTIVE:
        raise NotFoundError("This invitation is invalid or has expired")
    return inv


def preview_invitation(db: Session, raw_token: str) -> tuple[Invitation, Organization]:
    inv = _open_invitation(db, raw_token)
    return inv, db.get(Organization, inv.organization_id)


def accept_invitation(db: Session, raw_token: str, *, full_name: str, password: str) -> User:
    inv = _open_invitation(db, raw_token)
    db.execute(select(Invitation.id).where(Invitation.id == inv.id).with_for_update())
    if auth_service.get_user_by_email(db, inv.email) is not None:
        raise ConflictError("An account with this email already exists")
    user = User(email=inv.email, full_name=full_name.strip(), password_hash=hash_password(password),
                role=inv.role, organization_id=inv.organization_id, is_active=True)
    db.add(user)
    db.flush()
    inv.accepted_at, inv.accepted_user_id = _now(), user.id
    audit_service.record(db, "invitation.accepted", outcome="success", detail=f"invitation accepted ({inv.role.value})",
                         actor=user, organization_id=inv.organization_id,
                         metadata={"invitation_id": str(inv.id), "role": inv.role.value})
    db.commit()
    db.refresh(user)
    return user


# --------------------------------------------------------------------------- user administration (org admin)
def update_user(db: Session, actor: User, user_id: uuid.UUID, *, role: UserRole | None = None,
                is_active: bool | None = None) -> User:
    user = db.get(User, user_id)
    if user is None or user.organization_id is None or user.organization_id != actor.organization_id:
        raise NotFoundError("User not found")
    if user.id == actor.id and (is_active is False or (role is not None and role is not UserRole.ADMIN)):
        raise ConflictError("You cannot deactivate or demote your own account")
    before = {"role": user.role.value, "is_active": user.is_active}
    if role is not None:
        if role not in TENANT_ROLES:
            raise ValidationFailed("role must be admin, analyst or viewer")
        if role is UserRole.ADMIN:
            # Admins are never project members (Day 28 rule): drop memberships.
            from app.models.project_member import ProjectMember
            for m in db.scalars(select(ProjectMember).where(ProjectMember.user_id == user.id)):
                db.delete(m)
        user.role = role
    if is_active is not None:
        user.is_active = is_active
        if not is_active:
            revoke_all_sessions(db, user)
    audit_service.record(db, "user.updated", outcome="success", detail="user role/status changed by an organisation admin",
                         actor=actor, metadata={"user_id": str(user.id), "role_before": before["role"],
                                                "role_after": user.role.value, "active_before": before["is_active"],
                                                "active_after": user.is_active})
    db.commit()
    db.refresh(user)
    return user


# --------------------------------------------------------------------------- password reset
def request_password_reset(db: Session, email: str) -> Delivery | None:
    """Always succeeds from the caller's point of view (no account enumeration).
    Returns the delivery (for development) or None when nothing was sent."""
    user = auth_service.get_user_by_email(db, auth_service.normalize_email(email))
    if user is None or not user.is_active:
        return None
    raw, digest = _new_token()
    db.add(PasswordResetToken(user_id=user.id, token_hash=digest,
                              expires_at=_now() + timedelta(minutes=get_settings().password_reset_ttl_minutes)))
    db.flush()
    link = f"{get_settings().public_app_url.rstrip('/')}/#/reset-password?token={raw}"
    try:
        delivery = _send(user.email, "Reset your SecureRoot VAPT360 password",
                         "A password reset was requested for your account.\n\n"
                         f"Choose a new password:\n{link}\n\n"
                         f"The link expires in {get_settings().password_reset_ttl_minutes} minutes and can be used once.\n"
                         "If you did not request this, ignore this email.\n", link)
    except ConflictError:
        db.rollback()
        return None
    audit_service.record(db, "user.password_reset_requested", outcome="success", detail="password reset requested",
                         actor=user, metadata={"emailed": delivery.emailed})
    db.commit()
    return delivery


def confirm_password_reset(db: Session, raw_token: str, new_password: str) -> User:
    row = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_token(raw_token))
                    .with_for_update())
    if row is None or row.used_at is not None or row.expires_at <= _now():
        raise NotFoundError("This reset link is invalid or has expired")
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        raise NotFoundError("This reset link is invalid or has expired")
    row.used_at = _now()
    user.password_hash = hash_password(new_password)
    user.password_changed_at = _now()          # ends every existing access token
    revoke_all_sessions(db, user)              # and every refresh token
    audit_service.record(db, "user.password_reset", outcome="success", detail="password reset with a one-time link",
                         actor=user, metadata={})
    db.commit()
    return user


# --------------------------------------------------------------------------- refresh tokens / logout
def issue_refresh_token(db: Session, user: User, family_id: uuid.UUID | None = None) -> tuple[str, datetime]:
    raw, digest = _new_token()
    expires = _now() + timedelta(days=get_settings().refresh_token_ttl_days)
    db.add(RefreshToken(user_id=user.id, family_id=family_id or uuid.uuid4(), token_hash=digest, expires_at=expires))
    db.flush()
    return raw, expires


def rotate_refresh_token(db: Session, raw: str) -> tuple[User, str, datetime]:
    row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw)).with_for_update())
    if row is None:
        raise PermissionDenied("Session expired")
    if row.rotated_at is not None or row.revoked_at is not None:
        # Re-use of an already rotated token: assume theft, end the whole family.
        db.execute(update(RefreshToken).where(RefreshToken.family_id == row.family_id, RefreshToken.revoked_at.is_(None))
                   .values(revoked_at=_now()))
        db.commit()
        raise PermissionDenied("Session expired")
    if row.expires_at <= _now():
        raise PermissionDenied("Session expired")
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        raise PermissionDenied("Session expired")
    if user.organization_id is not None:
        org = db.get(Organization, user.organization_id)
        if org is None or org.status is not OrganizationStatus.ACTIVE:
            raise PermissionDenied("Organisation is suspended")
    row.rotated_at = _now()
    new_raw, expires = issue_refresh_token(db, user, row.family_id)
    db.commit()
    return user, new_raw, expires


def revoke_refresh_token(db: Session, raw: str | None) -> None:
    if raw:
        row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw)))
        if row is not None:
            db.execute(update(RefreshToken).where(RefreshToken.family_id == row.family_id, RefreshToken.revoked_at.is_(None))
                       .values(revoked_at=_now()))


def revoke_access_token(db: Session, user: User, jti: str | None, exp: int | None) -> None:
    if jti and db.get(RevokedAccessToken, jti) is None:
        expires = datetime.fromtimestamp(exp, UTC) if exp else _now() + timedelta(days=1)
        db.add(RevokedAccessToken(jti=jti, user_id=user.id, expires_at=expires))


def revoke_all_sessions(db: Session, user: User) -> None:
    db.execute(update(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
               .values(revoked_at=_now()))
