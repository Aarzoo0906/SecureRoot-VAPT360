"""The caller's own organisation: profile, users and invitations (2026-11-23).

Organisation Admin for writes; any member may read the organisation profile.
Everything here is bound to `current_user.organization_id`; no id from the
request can point at another organisation.
"""
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_admin
from app.core import rate_limit
from app.api.routes.platform import invitation_response
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.organization import Organization
from app.models.user import User
from app.schemas.organization import (
    InvitationCreate, InvitationCreated, InvitationResponse, OrganizationResponse, OrganizationUpdate, OrgUser,
    InvitationProjectAccess, UserActivityEvent, UserAdminUpdate,
    UserProjectAccess, UserProjectAssignment,
)
from app.services import audit_service, identity_service
from app.services.exceptions import ConflictError, NotFoundError, PermissionDenied, ValidationFailed

router = APIRouter(prefix="/organization", tags=["organization"])


def _http(exc: Exception) -> HTTPException:
    code = {NotFoundError: 404, ConflictError: 409, PermissionDenied: 403, ValidationFailed: 422}.get(type(exc), 400)
    return HTTPException(code, getattr(exc, "detail", str(exc)))


def _own_org(db: Session, user: User) -> Organization:
    if user.organization_id is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "You do not belong to an organisation")
    return db.get(Organization, user.organization_id)


@router.get("", response_model=OrganizationResponse)
def my_organization(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _own_org(db, current_user)


@router.patch("", response_model=OrganizationResponse)
def update_my_organization(payload: OrganizationUpdate, current_user: User = Depends(require_admin),
                           db: Session = Depends(get_db)):
    if payload.status is not None:
        raise HTTPException(403, "Only a platform super admin can change an organisation's status")
    org = _own_org(db, current_user)
    changes = payload.model_dump(exclude_unset=True, exclude={"status"})
    for k, v in changes.items():
        setattr(org, k, v)
    audit_service.record(db, "organization.profile_updated", outcome="success", detail="organisation profile updated",
                         actor=current_user, metadata={"changed": ",".join(sorted(changes))})
    db.commit()
    db.refresh(org)
    return org


def _names(db: Session, ids) -> dict:
    ids = {i for i in ids if i is not None}
    return {u.id: u for u in db.scalars(select(User).where(User.id.in_(ids)))} if ids else {}


PLATFORM_INVITER = "SecureRoot platform"


def _inviter(by: User | None) -> dict:
    """Who invited, as a tenant may see it: a platform operator is shown as the
    platform team, never by personal name or e-mail (2026-11-26)."""
    if by is None:
        return {"invited_by_name": None, "invited_by_email": None}
    if by.role is UserRole.SUPER_ADMIN:
        return {"invited_by_name": PLATFORM_INVITER, "invited_by_email": None}
    return {"invited_by_name": by.full_name, "invited_by_email": by.email}


@router.get("/users", response_model=list[OrgUser])
def org_users(current_user: User = Depends(require_admin), db: Session = Depends(get_db),
              limit: int = Query(default=200, ge=1, le=500), offset: int = Query(default=0, ge=0)):
    """Team Members (2026-11-26): every account of THIS organisation, with how
    it joined (the accepted invitation and its inviter), last sign-in and the
    number of projects reachable through memberships (null for admins: all)."""
    from sqlalchemy import func as _func
    from app.models.identity import Invitation
    from app.models.project import Project
    from app.models.project_member import ProjectMember

    org_id = current_user.organization_id
    users = list(db.scalars(select(User).where(User.organization_id == org_id)
                            .order_by(User.created_at).limit(limit).offset(offset)))
    ids = [u.id for u in users]
    counts = dict(db.execute(select(ProjectMember.user_id, _func.count()).join(Project, Project.id == ProjectMember.project_id)
                             .where(ProjectMember.user_id.in_(ids), Project.organization_id == org_id)
                             .group_by(ProjectMember.user_id)).all()) if ids else {}
    accepted = {i.accepted_user_id: i for i in db.scalars(select(Invitation).where(
        Invitation.organization_id == org_id, Invitation.accepted_user_id.in_(ids)))} if ids else {}
    inviters = _names(db, (i.invited_by_id for i in accepted.values()))
    out = []
    for u in users:
        inv = accepted.get(u.id)
        by = inviters.get(inv.invited_by_id) if inv else None
        out.append(OrgUser.model_validate(u).model_copy(update={
            "invited_at": inv.created_at if inv else None, **_inviter(by),
            "project_count": None if u.role is UserRole.ADMIN else counts.get(u.id, 0)}))
    return out


@router.get("/users/{user_id}/activity", response_model=list[UserActivityEvent])
def org_user_activity(user_id: uuid.UUID, current_user: User = Depends(require_admin), db: Session = Depends(get_db),
                      limit: int = Query(default=30, ge=1, le=100)):
    """Recent audit events by or about one user of THIS organisation
    (2026-11-26). Another organisation's user (or an unknown id) is 404."""
    from app.models.audit_event import AuditEvent

    target = db.get(User, user_id)
    if target is None or target.organization_id is None or target.organization_id != current_user.organization_id:
        raise HTTPException(404, "User not found")
    events = list(db.scalars(select(AuditEvent).where(
        AuditEvent.organization_id == current_user.organization_id,
        (AuditEvent.actor_id == target.id) | (AuditEvent.metadata_["user_id"].astext == str(target.id)))
        .order_by(AuditEvent.occurred_at.desc()).limit(limit)))
    actors = _names(db, (e.actor_id for e in events))
    return [UserActivityEvent(occurred_at=e.occurred_at, event_type=e.event_type, detail=e.detail,
                              actor_name=actors[e.actor_id].full_name if e.actor_id in actors else None)
            for e in events]


@router.get("/users/{user_id}/projects", response_model=UserProjectAccess)
def org_user_projects(user_id: uuid.UUID, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Task 5 (2026-11-25): which projects a user of THIS organisation reaches,
    and how. Another organisation's user (or an unknown id) is 404."""
    target = db.get(User, user_id)
    if target is None or target.organization_id is None or target.organization_id != current_user.organization_id:
        raise HTTPException(404, "User not found")
    org = _own_org(db, current_user)
    from sqlalchemy import func as _func
    from app.models.project import Project
    from app.services import membership_service
    count = db.scalar(select(_func.count()).select_from(Project).where(Project.organization_id == org.id)) or 0
    rows = membership_service.user_project_assignments(db, target)
    return UserProjectAccess(
        user_id=target.id, email=target.email, full_name=target.full_name, account_role=target.role,
        is_active=target.is_active, organization_id=org.id, organization_name=org.name,
        organization_wide_access=target.role is UserRole.ADMIN, organization_project_count=count,
        assignments=[UserProjectAssignment(
            project_id=p.id, project_name=p.name, project_code=p.code, project_status=p.status.value,
            organization_id=org.id, organization_name=org.name, project_role=m.role,
            effective_role=membership_service.effective_role(target.role, m.role), origin=m.origin,
            assigned_at=m.created_at) for m, p in rows])


@router.patch("/users/{user_id}", response_model=OrgUser)
def update_org_user(user_id: uuid.UUID, payload: UserAdminUpdate, current_user: User = Depends(require_admin),
                    db: Session = Depends(get_db)):
    if payload.role is UserRole.SUPER_ADMIN:
        raise HTTPException(422, "role must be admin, analyst or viewer")
    try:
        return identity_service.update_user(db, current_user, user_id, role=payload.role, is_active=payload.is_active,
                                            confirm_admin=payload.confirm_admin)
    except (NotFoundError, ConflictError, ValidationFailed, PermissionDenied) as exc:
        raise _http(exc) from None


def _org_invitations(db: Session, org_id: uuid.UUID, invs: list) -> list[InvitationResponse]:
    """Invitations of THIS organisation with inviter and chosen project access."""
    from app.models.identity import InvitationProjectGrant
    from app.models.project import Project

    ids = [i.id for i in invs]
    grants: dict = {}
    if ids:
        for g, name in db.execute(select(InvitationProjectGrant, Project.name)
                                  .join(Project, Project.id == InvitationProjectGrant.project_id)
                                  .where(InvitationProjectGrant.invitation_id.in_(ids), Project.organization_id == org_id)
                                  .order_by(Project.name)):
            grants.setdefault(g.invitation_id, []).append(
                InvitationProjectAccess(project_id=g.project_id, project_name=name, role=g.role))
    inviters = _names(db, (i.invited_by_id for i in invs))
    out = []
    for i in invs:
        by = inviters.get(i.invited_by_id)
        out.append(invitation_response(i).model_copy(update={**_inviter(by), "project_access": grants.get(i.id, [])}))
    return out


@router.get("/invitations", response_model=list[InvitationResponse])
def org_invitations(current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    org_id = current_user.organization_id
    return _org_invitations(db, org_id, identity_service.list_invitations(db, org_id))


@router.post("/invitations", response_model=InvitationCreated, status_code=status.HTTP_201_CREATED)
def invite_user(payload: InvitationCreate, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        inv, delivery = identity_service.invite(
            db, current_user, organization_id=current_user.organization_id, email=payload.email, role=payload.role,
            full_name=payload.full_name, confirm_admin=payload.confirm_admin,
            project_grants=[(g.project_id, g.role) for g in payload.project_access])
    except (NotFoundError, ConflictError, PermissionDenied, ValidationFailed) as exc:
        raise _http(exc) from None
    [response] = _org_invitations(db, current_user.organization_id, [inv])
    return InvitationCreated(invitation=response, emailed=delivery.emailed, dev_invite_url=delivery.dev_link)


@router.post("/invitations/{invitation_id}/resend", response_model=InvitationCreated)
def resend_invitation(invitation_id: uuid.UUID, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    """New token + fresh expiry on an open or expired invitation of this
    organisation; the previous link stops working (2026-11-25)."""
    rate_limit.enforce(rate_limit.INVITE_RESEND, str(current_user.id))
    rate_limit.enforce(rate_limit.INVITE_RESEND_ONE, str(invitation_id))
    try:
        inv, delivery = identity_service.resend_invitation(db, current_user, invitation_id)
    except (NotFoundError, ConflictError, PermissionDenied, ValidationFailed) as exc:
        raise _http(exc) from None
    [response] = _org_invitations(db, current_user.organization_id, [inv])
    return InvitationCreated(invitation=response, emailed=delivery.emailed, dev_invite_url=delivery.dev_link)


@router.post("/invitations/{invitation_id}/revoke", response_model=InvitationResponse)
def revoke_invitation(invitation_id: uuid.UUID, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        inv = identity_service.revoke_invitation(db, current_user, invitation_id)
        return _org_invitations(db, current_user.organization_id, [inv])[0]
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None
