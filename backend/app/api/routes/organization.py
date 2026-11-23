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
from app.api.routes.platform import invitation_response
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.organization import Organization
from app.models.user import User
from app.schemas.organization import (
    InvitationCreate, InvitationCreated, InvitationResponse, OrganizationResponse, OrganizationUpdate, OrgUser,
    UserAdminUpdate,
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


@router.get("/users", response_model=list[OrgUser])
def org_users(current_user: User = Depends(require_admin), db: Session = Depends(get_db),
              limit: int = Query(default=200, ge=1, le=500), offset: int = Query(default=0, ge=0)):
    return list(db.scalars(select(User).where(User.organization_id == current_user.organization_id)
                           .order_by(User.created_at).limit(limit).offset(offset)))


@router.patch("/users/{user_id}", response_model=OrgUser)
def update_org_user(user_id: uuid.UUID, payload: UserAdminUpdate, current_user: User = Depends(require_admin),
                    db: Session = Depends(get_db)):
    if payload.role is UserRole.SUPER_ADMIN:
        raise HTTPException(422, "role must be admin, analyst or viewer")
    try:
        return identity_service.update_user(db, current_user, user_id, role=payload.role, is_active=payload.is_active)
    except (NotFoundError, ConflictError, ValidationFailed) as exc:
        raise _http(exc) from None


@router.get("/invitations", response_model=list[InvitationResponse])
def org_invitations(current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    return [invitation_response(i) for i in identity_service.list_invitations(db, current_user.organization_id)]


@router.post("/invitations", response_model=InvitationCreated, status_code=status.HTTP_201_CREATED)
def invite_user(payload: InvitationCreate, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        inv, delivery = identity_service.invite(db, current_user, organization_id=current_user.organization_id,
                                                email=payload.email, role=payload.role)
    except (NotFoundError, ConflictError, PermissionDenied, ValidationFailed) as exc:
        raise _http(exc) from None
    return InvitationCreated(invitation=invitation_response(inv), emailed=delivery.emailed, dev_invite_url=delivery.dev_link)


@router.post("/invitations/{invitation_id}/revoke", response_model=InvitationResponse)
def revoke_invitation(invitation_id: uuid.UUID, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        return invitation_response(identity_service.revoke_invitation(db, current_user, invitation_id))
    except (NotFoundError, ConflictError) as exc:
        raise _http(exc) from None
