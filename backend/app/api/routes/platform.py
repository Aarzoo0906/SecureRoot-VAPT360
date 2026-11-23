"""Platform administration: super admin only (2026-11-23).

A super admin manages organisations and their administrators and sees
platform health and aggregate COUNTS. There is no route here (or anywhere)
that returns another organisation's assessment data (projects, assets,
scans, findings, reports): the super admin role has no tenant data access.
"""
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import require_super_admin
from app.core.config import get_settings
from app.db.session import get_db
from app.models.organization import Organization, OrganizationStatus
from app.models.user import User
from app.schemas.audit import AuditEventResponse
from app.schemas.organization import (
    InvitationCreate, InvitationCreated, InvitationResponse, OrganizationCreate, OrganizationResponse,
    OrganizationStats, OrganizationUpdate, OrgUser, PlatformOrganization, PlatformOverview,
)
from app.services import audit_service, identity_service, worker_registry_service
from app.services.exceptions import ConflictError, NotFoundError, PermissionDenied, ValidationFailed

router = APIRouter(prefix="/platform", tags=["platform"])


def _http(exc: Exception) -> HTTPException:
    code = {NotFoundError: 404, ConflictError: 409, PermissionDenied: 403, ValidationFailed: 422}.get(type(exc), 400)
    return HTTPException(code, getattr(exc, "detail", str(exc)))


def _stats(db: Session) -> dict[uuid.UUID, OrganizationStats]:
    rows = db.execute(text("SELECT * FROM platform_org_stats()")).mappings()
    return {r["organization_id"]: OrganizationStats(**{k: v for k, v in r.items() if k != "organization_id"}) for r in rows}


def invitation_response(inv) -> InvitationResponse:
    from datetime import UTC, datetime
    state = ("accepted" if inv.accepted_at else "revoked" if inv.revoked_at
             else "expired" if inv.expires_at <= datetime.now(UTC) else "open")
    return InvitationResponse.model_validate(inv).model_copy(update={"status": state})


@router.get("/overview", response_model=PlatformOverview)
def overview(_: User = Depends(require_super_admin), db: Session = Depends(get_db)):
    stats = _stats(db)
    counts = dict(db.execute(select(Organization.status, func.count()).group_by(Organization.status)).all())
    worker = worker_registry_service.status_summary(db, stale_seconds=get_settings().worker_stale_seconds)
    return PlatformOverview(
        organizations=sum(counts.values()), active_organizations=counts.get(OrganizationStatus.ACTIVE, 0),
        suspended_organizations=counts.get(OrganizationStatus.SUSPENDED, 0),
        users=sum(s.users for s in stats.values()), projects=sum(s.projects for s in stats.values()),
        scan_jobs=sum(s.scan_jobs for s in stats.values()), open_findings=sum(s.open_findings for s in stats.values()),
        worker_status=worker.status, healthy_workers=worker.healthy_workers,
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


@router.post("/organizations/{org_id}/invitations", response_model=InvitationCreated, status_code=201)
def invite_org_admin(org_id: uuid.UUID, payload: InvitationCreate, actor: User = Depends(require_super_admin),
                     db: Session = Depends(get_db)):
    """Bootstrap a tenant: invite its Organisation Admin (only that role)."""
    try:
        inv, delivery = identity_service.invite(db, actor, organization_id=org_id, email=payload.email, role=payload.role)
    except (NotFoundError, ConflictError, PermissionDenied, ValidationFailed) as exc:
        raise _http(exc) from None
    return InvitationCreated(invitation=invitation_response(inv), emailed=delivery.emailed, dev_invite_url=delivery.dev_link)


@router.get("/audit-events", response_model=list[AuditEventResponse])
def platform_audit_events(_: User = Depends(require_super_admin), db: Session = Depends(get_db),
                          limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0)):
    """Platform-level events only (organisation lifecycle, worker lifecycle);
    never an organisation's own events."""
    return [AuditEventResponse(id=e.id, occurred_at=e.occurred_at, event_type=e.event_type, actor_type=e.actor_type,
                               actor_id=e.actor_id, worker_id=e.worker_id, project_id=e.project_id,
                               scan_job_id=e.scan_job_id, asset_id=e.asset_id, outcome=e.outcome, detail=e.detail,
                               metadata=e.metadata_)
            for e in audit_service.list_events(db, platform=True, limit=limit, offset=offset)]
