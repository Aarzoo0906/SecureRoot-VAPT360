"""Platform administration: super admin only (2026-11-23).

A super admin manages organisations and their administrators and sees
platform health and aggregate COUNTS. There is no route here (or anywhere)
that returns another organisation's assessment data (projects, assets,
scans, findings, reports): the super admin role has no tenant data access.
"""
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import require_super_admin
from app.core import rate_limit
from app.core.config import get_settings
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.identity import Invitation
from app.models.organization import Organization, OrganizationStatus
from app.models.user import User
from app.schemas.audit import AuditEventResponse
from app.schemas.organization import (
    InvitationCreate, InvitationCreated, InvitationResponse, OrganizationCreate, OrganizationResponse,
    OrganizationStats, OrganizationUpdate, OrgUser, PlatformOrganization, PlatformOverview,
    PlatformInvitation, PlatformUser, PlatformUserDetail, PlatformUserStatusUpdate,
    UserProjectAccess, UserProjectAssignment,
)
from app.services import audit_service, identity_service, worker_registry_service
from app.services.exceptions import ConflictError, NotFoundError, PermissionDenied, ValidationFailed

router = APIRouter(prefix="/platform", tags=["platform"])


def _http(exc: Exception) -> HTTPException:
    code = {NotFoundError: 404, ConflictError: 409, PermissionDenied: 403, ValidationFailed: 422}.get(type(exc), 400)
    return HTTPException(code, getattr(exc, "detail", str(exc)))


def _stats(db: Session) -> dict[uuid.UUID, OrganizationStats]:
    from app.db import rls
    # platform_org_stats() answers only in the platform scope (migration
    # f1b3d5e7a9c2): re-assert the authenticated super admin's context.
    rls.apply_platform_scope(db)
    rows = db.execute(text("SELECT * FROM platform_org_stats()")).mappings()
    return {r["organization_id"]: OrganizationStats(**{k: v for k, v in r.items() if k != "organization_id"}) for r in rows}


def invitation_response(inv) -> InvitationResponse:
    """open | accepted | revoked | expired; never the token or its hash."""
    return InvitationResponse.model_validate(inv).model_copy(update={"status": identity_service.invitation_state(inv)})


@router.get("/overview", response_model=PlatformOverview)
def overview(_: User = Depends(require_super_admin), db: Session = Depends(get_db)):
    stats = _stats(db)
    counts = dict(db.execute(select(Organization.status, func.count()).group_by(Organization.status)).all())
    worker = worker_registry_service.status_summary(db, stale_seconds=get_settings().worker_stale_seconds)
    from datetime import UTC, datetime, timedelta
    from app.models.audit_event import AuditEvent
    from app.schemas.organization import (
        PlatformActivityDay, PlatformActivityItem, PlatformOrganizationUsers, PlatformRecentOrganization,
    )
    now = datetime.now(UTC)
    pending = db.scalar(select(func.count()).select_from(Invitation).where(
        Invitation.accepted_at.is_(None), Invitation.revoked_at.is_(None), Invitation.expires_at > now)) or 0
    orgs = list(db.scalars(select(Organization).order_by(Organization.created_at.desc())))
    # Administrative platform events only (organisation-less audit rows; the
    # worker's own lifecycle events are operational, not administration).
    admin_events = (AuditEvent.organization_id.is_(None), AuditEvent.event_type.notlike("worker.%"),
                    AuditEvent.event_type.notlike("scan_job.%"))
    recent = list(db.scalars(select(AuditEvent).where(*admin_events).order_by(AuditEvent.occurred_at.desc()).limit(8)))
    actor_ids = {e.actor_id for e in recent if e.actor_id}
    actors = {u.id: u.full_name for u in db.scalars(select(User).where(User.id.in_(actor_ids)))} if actor_ids else {}
    start = (now - timedelta(days=13)).replace(hour=0, minute=0, second=0, microsecond=0)
    day = func.date_trunc("day", AuditEvent.occurred_at)
    per_day = dict(db.execute(select(day, func.count()).where(*admin_events, AuditEvent.occurred_at >= start)
                              .group_by(day)).all())
    created_per_day: dict[str, int] = {}
    for o in orgs:
        if o.created_at >= start:
            key = o.created_at.astimezone(UTC).strftime("%Y-%m-%d")
            created_per_day[key] = created_per_day.get(key, 0) + 1
    events_per_day = {d.astimezone(UTC).strftime("%Y-%m-%d") if d.tzinfo else d.strftime("%Y-%m-%d"): n
                      for d, n in per_day.items()}
    days = [(start + timedelta(days=i)).strftime("%Y-%m-%d") for i in range(14)]
    by_org = sorted(((o.name, stats.get(o.id, OrganizationStats())) for o in orgs), key=lambda x: (-x[1].users, x[0]))
    return PlatformOverview(
        organizations=sum(counts.values()), active_organizations=counts.get(OrganizationStatus.ACTIVE, 0),
        suspended_organizations=counts.get(OrganizationStatus.SUSPENDED, 0),
        users=sum(s.users for s in stats.values()), projects=sum(s.projects for s in stats.values()),
        scan_jobs=sum(s.scan_jobs for s in stats.values()), open_findings=sum(s.open_findings for s in stats.values()),
        worker_status=worker.status, healthy_workers=worker.healthy_workers,
        active_users=sum(s.active_users for s in stats.values()), pending_invitations=pending,
        recent_organizations=[PlatformRecentOrganization(id=o.id, name=o.name, slug=o.slug, status=o.status,
                                                         created_at=o.created_at,
                                                         users=stats.get(o.id, OrganizationStats()).users)
                              for o in orgs[:5]],
        recent_activity=[PlatformActivityItem(occurred_at=e.occurred_at, event_type=e.event_type, detail=e.detail,
                                              actor_name=actors.get(e.actor_id)) for e in recent],
        daily_activity=[PlatformActivityDay(day=d, events=events_per_day.get(d, 0),
                                            organizations_created=created_per_day.get(d, 0)) for d in days],
        users_by_organization=[PlatformOrganizationUsers(name=n, users=s.users, active_users=s.active_users)
                               for n, s in by_org[:8]],
    )


@router.get("/organizations", response_model=list[PlatformOrganization])
def list_organizations(_: User = Depends(require_super_admin), db: Session = Depends(get_db)):
    stats = _stats(db)
    return [PlatformOrganization(**OrganizationResponse.model_validate(o).model_dump(), stats=stats.get(o.id, OrganizationStats()))
            for o in db.scalars(select(Organization).order_by(Organization.name))]


@router.post("/organizations", response_model=OrganizationResponse, status_code=status.HTTP_201_CREATED)
def create_organization(payload: OrganizationCreate, actor: User = Depends(require_super_admin), db: Session = Depends(get_db)):
    if db.scalar(select(Organization.id).where(Organization.slug == payload.slug)):
        raise HTTPException(409, "An organisation with this slug already exists")
    org = Organization(name=payload.name, slug=payload.slug, contact_email=payload.contact_email)
    db.add(org)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "An organisation with this slug already exists") from None
    audit_service.record(db, "organization.created", outcome="success", detail=f"organisation {org.slug} created",
                         actor=actor, metadata={"organization_id": str(org.id), "slug": org.slug})
    db.commit()
    db.refresh(org)
    return org


def _org(db: Session, org_id: uuid.UUID) -> Organization:
    org = db.get(Organization, org_id)
    if org is None:
        raise HTTPException(404, "Organisation not found")
    return org


@router.get("/organizations/{org_id}", response_model=PlatformOrganization)
def get_organization(org_id: uuid.UUID, _: User = Depends(require_super_admin), db: Session = Depends(get_db)):
    org = _org(db, org_id)
    return PlatformOrganization(**OrganizationResponse.model_validate(org).model_dump(),
                                stats=_stats(db).get(org.id, OrganizationStats()))


@router.patch("/organizations/{org_id}", response_model=OrganizationResponse)
def update_organization(org_id: uuid.UUID, payload: OrganizationUpdate, actor: User = Depends(require_super_admin),
                        db: Session = Depends(get_db)):
    org = _org(db, org_id)
    changes = payload.model_dump(exclude_unset=True)
    before = {k: (getattr(org, k).value if hasattr(getattr(org, k), "value") else getattr(org, k)) for k in changes}
    for k, v in changes.items():
        setattr(org, k, v)
    audit_service.record(db, "organization.updated", outcome="success", detail=f"organisation {org.slug} updated",
                         actor=actor, metadata={"organization_id": str(org.id), "changed": ",".join(sorted(changes)),
                                                **{f"{k}_before": v for k, v in before.items() if k != "contact_email"},
                                                **{f"{k}_after": (v.value if hasattr(v, "value") else v)
                                                   for k, v in changes.items() if k != "contact_email"}})
    if changes.get("status") is OrganizationStatus.SUSPENDED:
        # Suspension ends every session of the organisation's users at once.
        for u in db.scalars(select(User).where(User.organization_id == org.id)):
            identity_service.revoke_all_sessions(db, u)
    db.commit()
    db.refresh(org)
    return org


@router.get("/organizations/{org_id}/users", response_model=list[OrgUser])
def organization_users(org_id: uuid.UUID, _: User = Depends(require_super_admin), db: Session = Depends(get_db),
                       limit: int = Query(default=100, ge=1, le=500)):
    _org(db, org_id)
    return list(db.scalars(select(User).where(User.organization_id == org_id).order_by(User.created_at).limit(limit)))



# ------------------------------------------------------------------ platform user management (2026-11-25)
def _active_admin_counts(db: Session, org_ids: set[uuid.UUID]) -> dict[uuid.UUID, int]:
    if not org_ids:
        return {}
    rows = db.execute(select(User.organization_id, func.count()).where(
        User.organization_id.in_(org_ids), User.role == UserRole.ADMIN, User.is_active.is_(True))
        .group_by(User.organization_id)).all()
    return {org_id: n for org_id, n in rows}


def _platform_user(user: User, org: Organization, active_admins: dict[uuid.UUID, int], cls=PlatformUser, **extra):
    is_admin = user.role is UserRole.ADMIN
    last = (is_admin and user.is_active and org.status is OrganizationStatus.ACTIVE
            and active_admins.get(org.id, 0) <= 1)
    return cls(id=user.id, email=user.email, full_name=user.full_name, role=user.role, is_active=user.is_active,
               organization_id=user.organization_id, created_at=user.created_at, updated_at=user.updated_at,
               organization_name=org.name, organization_slug=org.slug, organization_status=org.status.value,
               manageable=is_admin, last_active_admin=last, **extra)


@router.get("/users", response_model=list[PlatformUser])
def platform_users(_: User = Depends(require_super_admin), db: Session = Depends(get_db),
                   organization_id: uuid.UUID | None = Query(default=None),
                   role: UserRole | None = Query(default=None),
                   is_active: bool | None = Query(default=None),
                   search: str | None = Query(default=None, min_length=1, max_length=100),
                   limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0)):
    """Organisation users across the platform (never super admin accounts),
    with their organisation. Account data only: no tenant assessment data."""
    if role is UserRole.SUPER_ADMIN:
        raise HTTPException(422, "Super Admin accounts are not listed here")
    stmt = (select(User, Organization).join(Organization, Organization.id == User.organization_id)
            .where(User.organization_id.is_not(None)))
    if organization_id is not None:
        stmt = stmt.where(User.organization_id == organization_id)
    if role is not None:
        stmt = stmt.where(User.role == role)
    if is_active is not None:
        stmt = stmt.where(User.is_active.is_(is_active))
    if search:
        like = f"%{search.lower()}%"
        stmt = stmt.where(func.lower(User.email).like(like) | func.lower(User.full_name).like(like))
    rows = db.execute(stmt.order_by(Organization.name, User.role, User.email).limit(limit).offset(offset)).all()
    counts = _active_admin_counts(db, {org.id for _, org in rows})
    return [_platform_user(u, org, counts) for u, org in rows]


def _tenant_user(db: Session, user_id: uuid.UUID) -> tuple[User, Organization]:
    user = db.get(User, user_id)
    org = db.get(Organization, user.organization_id) if user is not None and user.organization_id else None
    if user is None or org is None:
        raise HTTPException(404, "User not found")              # unknown id or a super admin account
    return user, org


@router.get("/users/{user_id}", response_model=PlatformUserDetail)
def platform_user_detail(user_id: uuid.UUID, _: User = Depends(require_super_admin), db: Session = Depends(get_db)):
    user, org = _tenant_user(db, user_id)
    inv = db.scalar(select(Invitation).where(Invitation.accepted_user_id == user.id).order_by(Invitation.accepted_at.desc()))
    inviter = db.get(User, inv.invited_by_id) if inv is not None and inv.invited_by_id else None
    return _platform_user(user, org, _active_admin_counts(db, {org.id}), cls=PlatformUserDetail,
                          password_changed_at=user.password_changed_at,
                          invited_by_email=inviter.email if inviter else None,
                          invitation_accepted_at=inv.accepted_at if inv else None)


@router.get("/users/{user_id}/projects", response_model=UserProjectAccess)
def platform_user_projects(user_id: uuid.UUID, _: User = Depends(require_super_admin), db: Session = Depends(get_db)):
    """Task 5 (2026-11-25): a tenant user's project memberships for the
    platform super admin. Read through platform_user_projects() (migrations
    c2e4a6b8d0f1, d5f7a9c1e3b2): minimum platform visibility, so project
    names and codes are NOT returned (null); never assessment data. The
    organisation's project total comes from platform_org_stats() (counts)."""
    user, org = _tenant_user(db, user_id)
    from app.db import rls
    from app.services import membership_service
    # The function answers only in the platform scope. Re-assert the context
    # that authentication recorded, in this transaction (owner mode too).
    rls.apply_platform_scope(db)
    rows = db.execute(text("SELECT * FROM platform_user_projects(:u)"), {"u": user.id}).mappings().all()
    count = _stats(db).get(org.id)
    return UserProjectAccess(
        user_id=user.id, email=user.email, full_name=user.full_name, account_role=user.role,
        is_active=user.is_active, organization_id=org.id, organization_name=org.name,
        organization_wide_access=user.role is UserRole.ADMIN,
        organization_project_count=count.projects if count else 0,
        assignments=[UserProjectAssignment(
            project_id=r["project_id"], project_name=None, project_code=None,   # tenant data: not at platform level
            project_status=r["project_status"], organization_id=r["organization_id"], organization_name=org.name,
            project_role=r["project_role"], effective_role=membership_service.effective_role(user.role, r["project_role"]),
            origin=r["origin"], assigned_at=r["assigned_at"]) for r in rows])


@router.patch("/users/{user_id}", response_model=PlatformUser)
def platform_set_user_status(user_id: uuid.UUID, payload: PlatformUserStatusUpdate, request: Request,
                             actor: User = Depends(require_super_admin), db: Session = Depends(get_db)):
    """Activate or deactivate an Organisation Admin account (only that role)."""
    try:
        user = identity_service.platform_set_user_status(db, actor, user_id, is_active=payload.is_active,
                                                         client_ip=rate_limit.client_ip(request))
    except (NotFoundError, ConflictError, PermissionDenied, ValidationFailed) as exc:
        raise _http(exc) from None
    _, org = _tenant_user(db, user.id)
    return _platform_user(user, org, _active_admin_counts(db, {org.id}))

@router.post("/organizations/{org_id}/invitations", response_model=InvitationCreated, status_code=201)
def invite_org_admin(org_id: uuid.UUID, payload: InvitationCreate, actor: User = Depends(require_super_admin),
                     db: Session = Depends(get_db)):
    """Bootstrap a tenant: invite its Organisation Admin (only that role)."""
    try:
        inv, delivery = identity_service.invite(db, actor, organization_id=org_id, email=payload.email, role=payload.role,
                                                full_name=payload.full_name,
                                                project_grants=[(g.project_id, g.role) for g in payload.project_access])
    except (NotFoundError, ConflictError, PermissionDenied, ValidationFailed) as exc:
        raise _http(exc) from None
    return InvitationCreated(invitation=invitation_response(inv), emailed=delivery.emailed, dev_invite_url=delivery.dev_link)



# ------------------------------------------------------------------ platform invitations (2026-11-25)
INVITATION_STATES = ("open", "accepted", "revoked", "expired")


@router.get("/invitations", response_model=list[PlatformInvitation])
def platform_invitations(_: User = Depends(require_super_admin), db: Session = Depends(get_db),
                         organization_id: uuid.UUID | None = Query(default=None),
                         status_: str | None = Query(default=None, alias="status")):
    """Organisation Admin invitations across organisations, newest first."""
    if status_ is not None and status_ not in INVITATION_STATES:
        raise HTTPException(422, f"status must be one of {', '.join(INVITATION_STATES)}")
    invitations = identity_service.list_platform_invitations(db, organization_id=organization_id)
    orgs = {o.id: o for o in db.scalars(select(Organization).where(
        Organization.id.in_({i.organization_id for i in invitations})))} if invitations else {}
    inviter_ids = {i.invited_by_id for i in invitations if i.invited_by_id}
    inviters = {u.id: u.email for u in db.scalars(select(User).where(User.id.in_(inviter_ids)))} if inviter_ids else {}
    out = []
    for inv in invitations:
        base = invitation_response(inv)
        if status_ is not None and base.status != status_:
            continue
        org = orgs[inv.organization_id]
        out.append(PlatformInvitation(**base.model_dump(exclude={"invited_by_email", "project_access"}),
                                      organization_name=org.name, organization_slug=org.slug,
                                      invited_by_email=inviters.get(inv.invited_by_id)))
    return out


@router.post("/invitations/{invitation_id}/resend", response_model=InvitationCreated)
def platform_resend_invitation(invitation_id: uuid.UUID, actor: User = Depends(require_super_admin),
                               db: Session = Depends(get_db)):
    rate_limit.enforce(rate_limit.INVITE_RESEND, str(actor.id))
    rate_limit.enforce(rate_limit.INVITE_RESEND_ONE, str(invitation_id))
    try:
        inv, delivery = identity_service.resend_invitation(db, actor, invitation_id)
    except (NotFoundError, ConflictError, PermissionDenied, ValidationFailed) as exc:
        raise _http(exc) from None
    return InvitationCreated(invitation=invitation_response(inv), emailed=delivery.emailed, dev_invite_url=delivery.dev_link)


@router.post("/invitations/{invitation_id}/revoke", response_model=InvitationResponse)
def platform_revoke_invitation(invitation_id: uuid.UUID, actor: User = Depends(require_super_admin),
                               db: Session = Depends(get_db)):
    try:
        return invitation_response(identity_service.revoke_invitation(db, actor, invitation_id))
    except (NotFoundError, ConflictError, PermissionDenied) as exc:
        raise _http(exc) from None

@router.get("/audit-events", response_model=list[AuditEventResponse])
def platform_audit_events(_: User = Depends(require_super_admin), db: Session = Depends(get_db),
                          limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0),
                          event_type: str | None = Query(default=None, min_length=1, max_length=64,
                                                         pattern=r"^[a-z_]+(\.[a-z_]+)*$")):
    """Platform-level events only (organisation lifecycle, worker lifecycle);
    never an organisation's own events. Optional exact `event_type` (2026-11-26)."""
    return [AuditEventResponse(id=e.id, occurred_at=e.occurred_at, event_type=e.event_type, actor_type=e.actor_type,
                               actor_id=e.actor_id, worker_id=e.worker_id, project_id=e.project_id,
                               scan_job_id=e.scan_job_id, asset_id=e.asset_id, outcome=e.outcome, detail=e.detail,
                               metadata=e.metadata_)
            for e in audit_service.list_events(db, platform=True, event_type=event_type, limit=limit, offset=offset)]
