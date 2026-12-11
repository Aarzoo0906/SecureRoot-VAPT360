"""Authorization record use-cases.

An authorization belongs to the project in the URL and can never be moved.
Every change to it invalidates the current scope approval (if any), because
the approval was given against the previous wording/validity window.

Audit: every mutation records one `authorization.*` event through
`audit_service.record` *before* the commit, so the event and the change are
durable together and a failed operation leaves no success event. Metadata is
identifiers, dates and flags only - never the document reference text, the
revoke reason text or anything the redaction layer would have to catch.

Locking: project row first (`lock_project`), then - where the authorization
row itself is written or snapshotted - the authorization row. The same order
is used by `scope_service`, so the two code paths cannot deadlock.
"""
import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.authorization import Authorization
from app.models.enums import AuthorizationStatus
from app.models.user import User
from app.schemas.authorization import AuthorizationCreate, AuthorizationRevoke, AuthorizationUpdate
from app.services import audit_service
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed
from app.services.project_service import get_project, lock_project

_DUPLICATE = "An authorization with this reference already exists in this project"
_REVOKED = "Authorization is revoked and can no longer be modified"


def utcnow() -> datetime:
    return datetime.now(UTC)


def _reference_taken(
    db: Session, project_id: uuid.UUID, reference: str, exclude_id: uuid.UUID | None = None
) -> bool:
    stmt = select(Authorization.id).where(
        Authorization.project_id == project_id,
        func.lower(Authorization.reference) == reference.lower(),
    )
    if exclude_id is not None:
        stmt = stmt.where(Authorization.id != exclude_id)
    return db.scalar(stmt) is not None


def get_authorization(db: Session, authorization_id: uuid.UUID) -> Authorization:
    authorization = db.get(Authorization, authorization_id)
    if authorization is None:
        raise NotFoundError("Authorization not found")
    return authorization


EFFECTIVE_STATUSES = ("draft", "pending", "active", "expired", "revoked")


def effective_status_predicate(effective: str, now: datetime):
    """SQL form of `Authorization.effective_status` so the list endpoint can
    filter on the *derived* state (expiry is never stored). Mirrors the model
    property exactly: pending = active before valid_from; expired = active
    after valid_until."""
    if effective == "draft":
        return Authorization.status == AuthorizationStatus.DRAFT
    if effective == "revoked":
        return Authorization.status == AuthorizationStatus.REVOKED
    if effective == "pending":
        return (Authorization.status == AuthorizationStatus.ACTIVE) & (Authorization.valid_from > now)
    if effective == "expired":
        return (Authorization.status == AuthorizationStatus.ACTIVE) & (Authorization.valid_until < now)
    if effective == "active":
        return (
            (Authorization.status == AuthorizationStatus.ACTIVE)
            & (Authorization.valid_from <= now)
            & (Authorization.valid_until >= now)
        )
    raise ValidationFailed(f"unknown status filter '{effective}'")


def list_authorizations_for_project(
    db: Session, project_id: uuid.UUID, *, limit: int, offset: int, effective_status: str | None = None
) -> list[Authorization]:
    get_project(db, project_id)  # 404 if the parent does not exist
    stmt = select(Authorization).where(Authorization.project_id == project_id)
    if effective_status is not None:
        stmt = stmt.where(effective_status_predicate(effective_status, utcnow()))
    stmt = (
        stmt.order_by(Authorization.valid_from.desc(), Authorization.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(stmt))


def _audit_meta(authorization: Authorization, **extra) -> dict:
    """Identifiers and non-sensitive facts only."""
    return {
        "authorization_id": str(authorization.id),
        "reference": authorization.reference,
        "status": authorization.status.value,
        "valid_from": authorization.valid_from.isoformat(),
        "valid_until": authorization.valid_until.isoformat(),
        **extra,
    }


def create_authorization(
    db: Session, project_id: uuid.UUID, data: AuthorizationCreate, created_by: User
) -> Authorization:
    project = lock_project(db, project_id)
    if _reference_taken(db, project.id, data.reference):
        raise ConflictError(_DUPLICATE)

    authorization = Authorization(
        project_id=project.id,
        reference=data.reference,
        authorized_party=data.authorized_party,
        authorized_by_name=data.authorized_by_name,
        valid_from=data.valid_from,
        valid_until=data.valid_until,
        document_reference=data.document_reference,
        status=AuthorizationStatus(data.status),
        created_by_id=created_by.id,
    )
    db.add(authorization)
    try:
        db.flush()
        audit_service.record(
            db, "authorization.created", outcome="success",
            detail=f"authorization {authorization.reference} created as {authorization.status.value}",
            actor=created_by, project_id=project.id,
            metadata=_audit_meta(authorization, has_document_reference=authorization.document_reference is not None),
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError(_DUPLICATE) from exc
    db.refresh(authorization)
    return authorization


def update_authorization(
    db: Session, authorization_id: uuid.UUID, data: AuthorizationUpdate, updated_by: User | None = None
) -> Authorization:
    # Imported here to avoid a circular import (scope_service uses this module).
    from app.services import scope_service

    authorization = get_authorization(db, authorization_id)
    lock_project(db, authorization.project_id)
    if authorization.status is AuthorizationStatus.REVOKED:
        raise ConflictError(_REVOKED)

    changes = data.model_dump(exclude_unset=True)
    if "status" in changes:
        changes["status"] = AuthorizationStatus(changes["status"])

    if "reference" in changes and _reference_taken(
        db, authorization.project_id, changes["reference"], exclude_id=authorization.id
    ):
        raise ConflictError(_DUPLICATE)

    valid_from = changes.get("valid_from", authorization.valid_from)
    valid_until = changes.get("valid_until", authorization.valid_until)
    if valid_from > valid_until:
        raise ValidationFailed("valid_from must be on or before valid_until")

    for field, value in changes.items():
        setattr(authorization, field, value)
    # The approval was given against the previous record; it no longer applies.
    invalidated = scope_service.current_approval(db, authorization.id)
    scope_service.invalidate_current_approval(db, authorization, "authorization_updated")
    scope_service.sync_asset_scope_flags(db, authorization.project_id)
    # P1-4: if the edit means the authorization no longer permits testing right now (not active, or the
    # validity window no longer contains now), stop its queued and running jobs.
    now = utcnow()
    if authorization.status is not AuthorizationStatus.ACTIVE or not (
            authorization.valid_from <= now <= authorization.valid_until):
        from app.services import scan_job_service
        scan_job_service.stop_jobs_for_withdrawn_authorization(
            db, authorization.id, reason="authorization no longer active or outside its validity window",
            actor=updated_by)
    try:
        db.flush()
        audit_service.record(
            db, "authorization.updated", outcome="success",
            detail=f"authorization {authorization.reference} updated ({', '.join(sorted(changes))})",
            actor=updated_by, project_id=authorization.project_id,
            metadata=_audit_meta(
                authorization, changed_fields=",".join(sorted(changes)),  # flat metadata: scalars only
                invalidated_approval_id=str(invalidated.id) if invalidated else None,
                invalidated_approval_version=invalidated.version if invalidated else None,
            ),
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError(_DUPLICATE) from exc
    db.refresh(authorization)
    return authorization


def revoke_authorization(
    db: Session, authorization_id: uuid.UUID, data: AuthorizationRevoke, revoked_by: User
) -> Authorization:
    from app.services import scope_service

    authorization = get_authorization(db, authorization_id)
    lock_project(db, authorization.project_id)
    if authorization.status is AuthorizationStatus.REVOKED:
        raise ConflictError("Authorization is already revoked")

    authorization.status = AuthorizationStatus.REVOKED
    authorization.revoked_at = utcnow()
    authorization.revoked_by_id = revoked_by.id
    authorization.revoke_reason = data.reason
    invalidated = scope_service.current_approval(db, authorization.id)
    scope_service.invalidate_current_approval(db, authorization, "authorization_revoked")
    scope_service.sync_asset_scope_flags(db, authorization.project_id)
    # P1-4: withdrawal stops testing under this authorization (queued -> cancelled, running -> stop request),
    # in this same transaction. History is kept.
    from app.services import scan_job_service
    scan_job_service.stop_jobs_for_withdrawn_authorization(
        db, authorization.id, reason="authorization revoked", actor=revoked_by)
    db.flush()
    # The reason text stays on the authorization row (where it is access-
    # controlled); the audit event records that one was given and how long.
    audit_service.record(
        db, "authorization.revoked", outcome="success",
        detail=f"authorization {authorization.reference} revoked",
        actor=revoked_by, project_id=authorization.project_id,
        metadata=_audit_meta(
            authorization, revoked_at=authorization.revoked_at.isoformat(),
            reason_given=True, reason_length=len(data.reason),
            invalidated_approval_id=str(invalidated.id) if invalidated else None,
            invalidated_approval_version=invalidated.version if invalidated else None,
        ),
    )
    db.commit()
    db.refresh(authorization)
    return authorization
