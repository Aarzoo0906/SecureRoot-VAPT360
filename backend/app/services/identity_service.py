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

from sqlalchemy import func, select, update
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
def invitation_state(inv: Invitation) -> str:
    """open | accepted | revoked | expired (2026-11-25). A row closed after its
    expiry (superseded by a new invitation, or revoked late) reads as expired."""
    if inv.accepted_at is not None:
        return "accepted"
    if inv.revoked_at is not None:
        return "expired" if inv.revoked_at >= inv.expires_at else "revoked"
    return "expired" if inv.expires_at <= _now() else "open"


def _invite_link(raw: str) -> str:
    return f"{get_settings().public_app_url.rstrip('/')}/#/accept-invitation?token={raw}"


def _invite_message(org_name: str, role: UserRole, link: str) -> tuple[str, str]:
    return (f"You are invited to {org_name} on AutoInspect by SecureRoot",
            f"You have been invited to join {org_name} on AutoInspect by SecureRoot as {role.value}.\n\n"
            f"Accept the invitation and choose a password:\n{link}\n\n"
            f"The link expires in {get_settings().invitation_ttl_hours} hours and can be used once.\n")


ADMIN_CONFIRMATION = "Confirm that this person should become an Organisation Admin"
SAME_ORG_MEMBER = "This person already has an account in your organisation"


def _validated_grants(db: Session, organization_id: uuid.UUID, role: UserRole,
                      grants: list[tuple[uuid.UUID, str]] | None) -> list[tuple[uuid.UUID, str]]:
    """Project access chosen at invitation time (2026-11-26). Every project must
    belong to the inviting organisation; a project outside it is reported as
    not found (no cross-organisation existence leak). The project role can
    never exceed the account role."""
    from app.models.project import Project
    from app.services.membership_service import ALLOWED_PROJECT_ROLES

    grants = grants or []
    if not grants:
        return []
    if role is UserRole.ADMIN:
        raise ValidationFailed("Organisation Admins already have access to every project")
    seen: dict[uuid.UUID, str] = {}
    for project_id, project_role in grants:
        if project_id in seen:
            raise ValidationFailed("Each project can be selected only once")
        if project_role not in ALLOWED_PROJECT_ROLES[role]:
            raise ValidationFailed(f"A {role.value} can only be given {' or '.join(sorted(ALLOWED_PROJECT_ROLES[role]))} access")
        seen[project_id] = project_role
    found = set(db.scalars(select(Project.id).where(Project.id.in_(list(seen)),
                                                    Project.organization_id == organization_id)))
    if found != set(seen):
        raise NotFoundError("Project not found")
    return list(seen.items())


def invite(db: Session, actor: User, *, organization_id: uuid.UUID, email: str, role: UserRole,
           full_name: str | None = None, project_grants: list[tuple[uuid.UUID, str]] | None = None,
           confirm_admin: bool = False) -> tuple[Invitation, Delivery]:
    """Organisation Admin: own organisation, any tenant role (an Organisation
    Admin invitation needs `confirm_admin`). Super admin: any organisation,
    Organisation Admin role only (to bootstrap a tenant).

    Cross-tenant privacy (2026-11-26): an Organisation Admin is never told that
    an email belongs to ANOTHER organisation. That invitation is created like
    any other (it cannot be accepted, because the address already has an
    account); only an account in the admin's own organisation is reported."""
    from app.models.identity import InvitationProjectGrant

    email = auth_service.normalize_email(email)
    if role not in TENANT_ROLES:
        raise ValidationFailed("role must be admin, analyst or viewer")
    org = db.get(Organization, organization_id)
    if actor.role is UserRole.SUPER_ADMIN:
        if org is None:
            raise NotFoundError("Organisation not found")
        if role is not UserRole.ADMIN:
            raise PermissionDenied("A super admin can only invite organisation admins")
        if project_grants:
            raise ValidationFailed("Organisation Admins already have access to every project")
    elif actor.role is UserRole.ADMIN:
        if org is None or actor.organization_id != organization_id:
            raise NotFoundError("Organisation not found")
        if role is UserRole.ADMIN and not confirm_admin:
            raise ValidationFailed(ADMIN_CONFIRMATION)
    else:
        raise PermissionDenied("Only administrators can invite users")
    if org.status is not OrganizationStatus.ACTIVE:
        raise ConflictError("The organisation is suspended")
    grants = _validated_grants(db, organization_id, role, project_grants)
    existing = auth_service.get_user_by_email(db, email)
    if existing is not None:
        if actor.role is UserRole.SUPER_ADMIN:
            raise ConflictError("An account with this email already exists")   # platform operator: may know
        if existing.organization_id == organization_id:
            raise ConflictError(SAME_ORG_MEMBER)
        # Another organisation (or a platform account): answer exactly as for a
        # new address. Acceptance will refuse, so no access is ever granted.
    # An EXPIRED open invitation for the same address no longer blocks a new
    # one (2026-11-25): it is closed (kept as history, reads as "expired").
    # A still-valid open invitation keeps blocking (409): one valid link only.
    superseded = list(db.scalars(select(Invitation).where(
        Invitation.organization_id == organization_id, Invitation.email == email,
        Invitation.accepted_at.is_(None), Invitation.revoked_at.is_(None),
        Invitation.expires_at <= _now()).with_for_update()))
    for old in superseded:
        old.revoked_at = _now()
    raw, digest = _new_token()
    inv = Invitation(organization_id=organization_id, email=email, role=role, token_hash=digest,
                     invited_by_id=actor.id, full_name=(full_name or "").strip() or None,
                     expires_at=_now() + timedelta(hours=get_settings().invitation_ttl_hours))
    db.add(inv)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ConflictError("An open invitation for this email already exists") from None
    for project_id, project_role in grants:
        db.add(InvitationProjectGrant(invitation_id=inv.id, organization_id=organization_id,
                                      project_id=project_id, role=project_role))
    if grants:
        db.flush()
    link = _invite_link(raw)
    try:
        subject, body = _invite_message(org.name, role, link)
        delivery = _send(email, subject, body, link)
    except ConflictError:
        db.rollback()   # undelivered: the invitation must not exist
        raise
    audit_service.record(db, "invitation.created", outcome="success", detail=f"invitation created ({role.value})",
                         actor=actor, organization_id=organization_id,
                         metadata={"invitation_id": str(inv.id), "email": email, "role": role.value,
                                   "emailed": delivery.emailed, "project_count": len(grants),
                                   "superseded_invitation_ids": ",".join(str(o.id) for o in superseded)})
    if actor.role is UserRole.SUPER_ADMIN:
        _platform_event(db, actor, "platform.invitation_created", inv, {"emailed": delivery.emailed})
    db.commit()
    db.refresh(inv)
    return inv, delivery


def list_invitations(db: Session, organization_id: uuid.UUID) -> list[Invitation]:
    return list(db.scalars(select(Invitation).where(Invitation.organization_id == organization_id)
                           .order_by(Invitation.created_at.desc())))


def _managed_invitation(db: Session, actor: User, invitation_id: uuid.UUID) -> Invitation:
    """Lock and authorise. Organisation Admin: own organisation only (404
    otherwise). Super admin: Organisation Admin invitations of any
    organisation (the platform-level invitations); others are 404 to it."""
    inv = db.scalar(select(Invitation).where(Invitation.id == invitation_id).with_for_update())
    if actor.role is UserRole.SUPER_ADMIN:
        if inv is None or inv.role is not UserRole.ADMIN:
            raise NotFoundError("Invitation not found")
    elif actor.role is UserRole.ADMIN:
        if inv is None or inv.organization_id != actor.organization_id:
            raise NotFoundError("Invitation not found")
    else:
        raise PermissionDenied("Only administrators can manage invitations")
    return inv


def _platform_event(db: Session, actor: User, event: str, inv: Invitation, extra: dict) -> None:
    """Organisation-less copy for the platform audit trail (super admin actions)."""
    audit_service.record(db, event, outcome="success", detail=event.split(".", 1)[1].replace("_", " "), actor=actor,
                         metadata={"invitation_id": str(inv.id), "target_organization_id": str(inv.organization_id),
                                   "email": inv.email, "role": inv.role.value, **extra})


def revoke_invitation(db: Session, actor: User, invitation_id: uuid.UUID) -> Invitation:
    inv = _managed_invitation(db, actor, invitation_id)
    previous = invitation_state(inv)
    if inv.accepted_at is not None or inv.revoked_at is not None:
        raise ConflictError("The invitation is no longer open")
    inv.revoked_at = _now()
    audit_service.record(db, "invitation.revoked", outcome="success", detail="invitation revoked", actor=actor,
                         organization_id=inv.organization_id,
                         metadata={"invitation_id": str(inv.id), "email": inv.email, "previous_state": previous})
    if actor.role is UserRole.SUPER_ADMIN:
        _platform_event(db, actor, "platform.invitation_revoked", inv, {"previous_state": previous})
    db.commit()
    return inv


def resend_invitation(db: Session, actor: User, invitation_id: uuid.UUID) -> tuple[Invitation, Delivery]:
    """Re-issue an open or expired invitation (2026-11-25): a NEW token on the
    SAME row (the old token stops working at commit) and a fresh expiry from
    INVITATION_TTL_HOURS. The row is locked, so concurrent resends serialise
    and only the newest token is ever valid. Delivery happens before commit:
    if it fails, everything is rolled back and the previous link stays as it
    was. Accepted and revoked invitations cannot be resent."""
    inv = _managed_invitation(db, actor, invitation_id)
    previous = invitation_state(inv)
    if inv.accepted_at is not None:
        raise ConflictError("The invitation was already accepted")
    if inv.revoked_at is not None:
        raise ConflictError("The invitation was revoked or superseded; send a new invitation instead")
    org = db.get(Organization, inv.organization_id)
    if org is None or org.status is not OrganizationStatus.ACTIVE:
        raise ConflictError("The organisation is suspended")
    if auth_service.get_user_by_email(db, inv.email) is not None:
        raise ConflictError("An account with this email already exists")
    raw, digest = _new_token()
    previous_expiry = inv.expires_at
    inv.token_hash = digest
    inv.expires_at = _now() + timedelta(hours=get_settings().invitation_ttl_hours)
    db.flush()
    link = _invite_link(raw)
    try:
        subject, body = _invite_message(org.name, inv.role, link)
        delivery = _send(inv.email, subject, body, link)
    except ConflictError:
        db.rollback()   # undelivered: the previous token and expiry stay in force
        raise
    meta = {"invitation_id": str(inv.id), "email": inv.email, "role": inv.role.value, "previous_state": previous,
            "previous_expires_at": previous_expiry.isoformat(), "new_expires_at": inv.expires_at.isoformat(),
            "emailed": delivery.emailed}
    audit_service.record(db, "invitation.resent", outcome="success", detail=f"invitation resent ({inv.role.value})",
                         actor=actor, organization_id=inv.organization_id, metadata=meta)
    if actor.role is UserRole.SUPER_ADMIN:
        _platform_event(db, actor, "platform.invitation_resent", inv,
                        {"previous_state": previous, "new_expires_at": meta["new_expires_at"],
                         "emailed": delivery.emailed})
    db.commit()
    db.refresh(inv)
    return inv, delivery


def list_platform_invitations(db: Session, *, organization_id: uuid.UUID | None = None) -> list[Invitation]:
    """Organisation Admin invitations across organisations (super admin)."""
    stmt = select(Invitation).where(Invitation.role == UserRole.ADMIN)
    if organization_id is not None:
        stmt = stmt.where(Invitation.organization_id == organization_id)
    return list(db.scalars(stmt.order_by(Invitation.created_at.desc()).limit(500)))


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
    from app.db import rls
    from app.models.identity import InvitationProjectGrant
    from app.models.project import Project
    from app.models.project_member import ProjectMember

    inv = _open_invitation(db, raw_token)
    db.execute(select(Invitation.id).where(Invitation.id == inv.id).with_for_update())
    if auth_service.get_user_by_email(db, inv.email) is not None:
        raise ConflictError("An account with this email already exists")
    # The validated token authorises acting inside ITS organisation for the rest
    # of this transaction (2026-11-26): the account, its project access and the
    # audit events are written in that tenant's context, never another.
    rls.set_context(db, organization_id=inv.organization_id, scope="tenant")
    user = User(email=inv.email, full_name=full_name.strip(), password_hash=hash_password(password),
                role=inv.role, organization_id=inv.organization_id, is_active=True)
    db.add(user)
    db.flush()
    inv.accepted_at, inv.accepted_user_id = _now(), user.id
    audit_service.record(db, "user.created", outcome="success", detail=f"account created ({inv.role.value}) via invitation",
                         actor=user, organization_id=inv.organization_id,
                         metadata={"user_id": str(user.id), "role": inv.role.value, "created_via": "invitation",
                                   "invitation_id": str(inv.id),
                                   "invited_by_id": str(inv.invited_by_id) if inv.invited_by_id else None})
    audit_service.record(db, "invitation.accepted", outcome="success", detail=f"invitation accepted ({inv.role.value})",
                         actor=user, organization_id=inv.organization_id,
                         metadata={"invitation_id": str(inv.id), "role": inv.role.value})
    # Project access chosen at invitation time takes effect only now. A project
    # that was deleted or moved meanwhile is skipped (never another tenant's).
    granted = 0
    if inv.role is not UserRole.ADMIN:
        rows = db.execute(select(InvitationProjectGrant, Project).join(Project, Project.id == InvitationProjectGrant.project_id)
                          .where(InvitationProjectGrant.invitation_id == inv.id,
                                 Project.organization_id == inv.organization_id)).all()
        for grant, project in rows:
            db.add(ProjectMember(project_id=project.id, user_id=user.id, role=grant.role, origin="invitation",
                                 created_by_id=inv.invited_by_id))
            audit_service.record(db, "project.member_added", outcome="success",
                                 detail=f"project member added as {grant.role} (accepted invitation)",
                                 actor=user, project_id=project.id, organization_id=inv.organization_id,
                                 metadata={"user_id": str(user.id), "role": grant.role, "invitation_id": str(inv.id)})
            granted += 1
    db.commit()
    db.refresh(user)
    return user


# --------------------------------------------------------------------------- user administration (org admin)
LAST_ADMIN = "An organisation needs at least one active Organisation Admin"


def _other_active_admins(db: Session, user: User) -> int:
    return db.scalar(select(func.count()).select_from(User).where(
        User.organization_id == user.organization_id, User.role == UserRole.ADMIN,
        User.is_active.is_(True), User.id != user.id)) or 0


def update_user(db: Session, actor: User, user_id: uuid.UUID, *, role: UserRole | None = None,
                is_active: bool | None = None, confirm_admin: bool = False) -> User:
    """Organisation Admin changes a role or the account status in their OWN
    organisation (others: 404). Rules (2026-11-26): promotion to Organisation
    Admin needs `confirm_admin`; the last active Organisation Admin can never
    be demoted or deactivated; nobody can demote or deactivate themselves."""
    if actor.role is not UserRole.ADMIN:
        raise PermissionDenied("Only Organisation Admins can change roles or account status")
    user = db.get(User, user_id)
    if user is None or user.organization_id is None or user.organization_id != actor.organization_id:
        raise NotFoundError("User not found")
    if user.id == actor.id and (is_active is False or (role is not None and role is not UserRole.ADMIN)):
        raise ConflictError("You cannot deactivate or demote your own account")
    removes_admin = user.role is UserRole.ADMIN and user.is_active and (
        is_active is False or (role is not None and role is not UserRole.ADMIN))
    if removes_admin and _other_active_admins(db, user) == 0:
        raise ConflictError(LAST_ADMIN)
    if role is UserRole.ADMIN and user.role is not UserRole.ADMIN and not confirm_admin:
        raise ValidationFailed(ADMIN_CONFIRMATION)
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


# --------------------------------------------------------------------------- platform user status
def platform_set_user_status(db: Session, actor: User, user_id: uuid.UUID, *, is_active: bool,
                             client_ip: str | None = None) -> User:
    """Super admin activates or deactivates an ORGANISATION ADMIN account
    (2026-11-25). Analysts and viewers stay with their Organisation Admin;
    super admin accounts are managed with the operator CLI. The last active
    Organisation Admin of an active organisation cannot be deactivated
    (suspend the organisation instead). Deactivation ends every session of
    the user. Two audit events: one platform-level (visible in the platform
    audit trail) and one in the target organisation (visible to its admins)."""
    if actor.role is not UserRole.SUPER_ADMIN:
        raise PermissionDenied("Only a platform super admin can do this")
    user = db.get(User, user_id)
    if user is None:
        raise NotFoundError("User not found")
    if user.id == actor.id:
        raise ConflictError("You cannot change the status of your own account")
    if user.role is UserRole.SUPER_ADMIN or user.organization_id is None:
        raise PermissionDenied("Super Admin accounts are managed with the operator CLI")
    if user.role is not UserRole.ADMIN:
        raise PermissionDenied("Only Organisation Admin accounts can be managed here; "
                               "analysts and viewers are managed by their Organisation Admin")
    if user.is_active == is_active:
        return user                                          # no change, nothing to audit
    org = db.get(Organization, user.organization_id)
    if not is_active and org is not None and org.status is OrganizationStatus.ACTIVE:
        others = db.scalar(select(func.count()).select_from(User).where(
            User.organization_id == user.organization_id, User.role == UserRole.ADMIN,
            User.is_active.is_(True), User.id != user.id))
        if not others:
            raise ConflictError("This is the organisation's only active Organisation Admin; invite or reactivate "
                                "another admin first, or suspend the organisation instead")
    before = user.is_active
    user.is_active = is_active
    if not is_active:
        revoke_all_sessions(db, user)
    meta = {"target_user_id": str(user.id), "target_organization_id": str(user.organization_id),
            "target_role": user.role.value, "active_before": before, "active_after": is_active,
            "client_ip": client_ip or "unknown"}
    verb = "activated" if is_active else "deactivated"
    audit_service.record(db, "platform.user_status_changed", outcome="success",
                         detail=f"Organisation Admin account {verb} by a platform super admin",
                         actor=actor, metadata=meta)                     # organisation-less: platform trail
    audit_service.record(db, "user.updated", outcome="success",
                         detail=f"Organisation Admin account {verb} by a platform super admin",
                         actor=actor, organization_id=user.organization_id,
                         metadata={"user_id": str(user.id), "role_before": user.role.value, "role_after": user.role.value,
                                   "active_before": before, "active_after": is_active, "changed_by": "platform"})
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
        delivery = _send(user.email, "Reset your AutoInspect by SecureRoot password",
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
