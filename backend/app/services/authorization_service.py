"""Authorization record use-cases.

An authorization belongs to the project in the URL and can never be moved.
Every change to it invalidates the current scope approval (if any), because
the approval was given against the previous wording/validity window.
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


def list_authorizations_for_project(
    db: Session, project_id: uuid.UUID, *, limit: int, offset: int
) -> list[Authorization]:
    get_project(db, project_id)  # 404 if the parent does not exist
    stmt = (
        select(Authorization)
        .where(Authorization.project_id == project_id)
        .order_by(Authorization.valid_from.desc(), Authorization.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(stmt))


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
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError(_DUPLICATE) from exc
    db.refresh(authorization)
    return authorization


def update_authorization(
    db: Session, authorization_id: uuid.UUID, data: AuthorizationUpdate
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
    scope_service.invalidate_current_approval(db, authorization, "authorization_updated")
    scope_service.sync_asset_scope_flags(db, authorization.project_id)
    try:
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
    scope_service.invalidate_current_approval(db, authorization, "authorization_revoked")
    scope_service.sync_asset_scope_flags(db, authorization.project_id)
    db.commit()
    db.refresh(authorization)
    return authorization
