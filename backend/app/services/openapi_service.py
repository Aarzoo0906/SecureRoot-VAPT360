"""OpenAPI specification management (Day 23): validate, import as a new
version, read metadata / document / inventory, archive.

Guards (every function):
* the asset must exist and be of type `api` — a specification is meaningless
  for any other asset type;
* the specification's `project_id` is copied from the asset at import and
  re-checked on every read, so a specification can only be reached through
  its own asset and project;
* nothing here touches `assets.target`, `scope_entries`, `scope_approvals`
  or `is_in_scope`: an imported server or endpoint is documentation, never a
  grant. Server comparison is informational.

Writes are transactional with their audit event (flush inside, one commit at
the end) and append-only: a replacement import creates version n+1 and marks
version n superseded; archival sets `archived_at`; rows are never updated in
place otherwise and never physically deleted by the application.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.api_specification import ApiSpecification
from app.models.asset import Asset
from app.models.enums import AssetType
from app.models.user import User
from app.schemas.api_specification import SpecificationImportRequest, SpecificationValidateRequest
from app.services import audit_service
from app.services.exceptions import ConflictError, NotFoundError, ValidationFailed
from app.services.openapi_parser import ParsedSpecification, SpecificationError, parse_specification
from app.services.project_service import lock_project

INVENTORY_PREVIEW = 50


class SpecificationInvalid(ValidationFailed):
    """The document parsed but failed validation; carries the structured issues."""

    def __init__(self, detail: str, issues: list[dict[str, str]]) -> None:
        super().__init__(detail)
        self.issues = issues


def _api_asset(db: Session, asset_id: uuid.UUID) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise NotFoundError("Asset not found")
    if asset.asset_type is not AssetType.API:
        raise ValidationFailed(f"Specifications can only be attached to api assets (this asset is '{asset.asset_type.value}')")
    return asset


def _parse(payload: SpecificationValidateRequest, asset: Asset) -> ParsedSpecification:
    try:
        return parse_specification(payload.content, source_format=payload.format, asset_target=asset.target)
    except SpecificationError as exc:
        # Unparseable input: one structured error at the document root.
        raise SpecificationInvalid("Specification could not be parsed", [{"path": "", "message": str(exc)}]) from None


def validation_result(parsed: ParsedSpecification, asset: Asset) -> dict[str, Any]:
    return {
        "valid": parsed.is_valid, "status": parsed.validation_status, "spec_version": parsed.spec_version, "title": parsed.title,
        "source_format": parsed.source_format,
        "errors": [e.as_dict() for e in parsed.errors], "warnings": [w.as_dict() for w in parsed.warnings],
        "summary": parsed.summary(), "servers": [s.as_dict() for s in parsed.servers], "asset_target": asset.target,
        "inventory_preview": parsed.inventory[:INVENTORY_PREVIEW], "operation_count": parsed.operation_count, "path_count": parsed.path_count,
        "redaction_count": parsed.redaction_count, "content_sha256": parsed.content_sha256, "submitted_sha256": parsed.submitted_sha256,
        "size_bytes": parsed.size_bytes,
    }


def validate_specification(db: Session, asset_id: uuid.UUID, payload: SpecificationValidateRequest) -> dict[str, Any]:
    """Parse and validate without storing anything. Not audited: it is a pure
    read-only check and would flood the log during editing."""
    asset = _api_asset(db, asset_id)
    return validation_result(_parse(payload, asset), asset)


def import_specification(db: Session, asset_id: uuid.UUID, payload: SpecificationImportRequest, actor: User) -> ApiSpecification:
    asset = _api_asset(db, asset_id)
    if not payload.acknowledged:
        raise ValidationFailed("The import must be acknowledged after reviewing servers, inventory and warnings")
    # Lock the project so two imports for the same asset serialise on the version number.
    lock_project(db, asset.project_id)
    parsed = _parse(payload, asset)
    if not parsed.is_valid:
        raise SpecificationInvalid(f"Specification failed validation with {len(parsed.errors)} error(s)", [e.as_dict() for e in parsed.errors])

    current = db.scalar(select(ApiSpecification).where(
        ApiSpecification.asset_id == asset.id, ApiSpecification.superseded_at.is_(None), ApiSpecification.archived_at.is_(None)))
    if current is not None and current.content_sha256 == parsed.content_sha256:
        raise ConflictError(f"This document is already the current specification (version {current.version})")
    last_version = db.scalar(select(func.max(ApiSpecification.version)).where(ApiSpecification.asset_id == asset.id)) or 0
    now = datetime.now(UTC)
    if current is not None:
        current.superseded_at = now
        db.flush()  # releases the partial unique index slot before the insert

    spec = ApiSpecification(
        asset_id=asset.id, project_id=asset.project_id, version=last_version + 1,
        source_format=parsed.source_format, spec_version=parsed.spec_version, title=parsed.title, label=payload.label,
        content=parsed.canonical_text, content_sha256=parsed.content_sha256, submitted_sha256=parsed.submitted_sha256,
        size_bytes=parsed.size_bytes, validation_status=parsed.validation_status, validation_summary=parsed.summary(),
        servers=[s.as_dict() for s in parsed.servers], inventory=parsed.inventory,
        path_count=parsed.path_count, operation_count=parsed.operation_count, redaction_count=parsed.redaction_count,
        created_by_id=actor.id,
    )
    db.add(spec)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("A concurrent import created the same version; retry") from exc
    summary = parsed.summary()
    audit_service.record(
        db, "api_spec.imported" if current is None else "api_spec.replaced", outcome="success",
        detail=f"specification version {spec.version} imported for asset {asset.name}"
               + (f" (supersedes version {current.version})" if current is not None else ""),
        actor=actor, project_id=asset.project_id, asset_id=asset.id,
        metadata={
            "specification_id": str(spec.id), "version": spec.version, "previous_version": current.version if current else None,
            "content_sha256": spec.content_sha256, "source_format": spec.source_format, "spec_version": spec.spec_version,
            "validation_status": spec.validation_status, "path_count": spec.path_count, "operation_count": spec.operation_count,
            "servers_matching": summary["servers_matching"], "servers_mismatching": summary["servers_mismatching"],
            "warning_count": summary["warning_count"], "redaction_count": spec.redaction_count, "size_bytes": spec.size_bytes,
        },
    )
    db.commit()
    db.refresh(spec)
    return spec


def list_specifications(db: Session, asset_id: uuid.UUID, *, include_archived: bool = False) -> list[ApiSpecification]:
    _api_asset(db, asset_id)
    stmt = select(ApiSpecification).where(ApiSpecification.asset_id == asset_id)
    if not include_archived:
        stmt = stmt.where(ApiSpecification.archived_at.is_(None))
    return list(db.scalars(stmt.order_by(ApiSpecification.version.desc())))


def get_specification(db: Session, specification_id: uuid.UUID) -> ApiSpecification:
    spec = db.get(ApiSpecification, specification_id)
    if spec is None:
        raise NotFoundError("Specification not found")
    # Integrity check: the row must still belong to its asset's project.
    asset = db.get(Asset, spec.asset_id)
    if asset is None or asset.project_id != spec.project_id:
        raise NotFoundError("Specification not found")
    return spec


def current_specification(db: Session, asset_id: uuid.UUID) -> ApiSpecification | None:
    return db.scalar(select(ApiSpecification).where(
        ApiSpecification.asset_id == asset_id, ApiSpecification.superseded_at.is_(None), ApiSpecification.archived_at.is_(None)))


def inventory_page(spec: ApiSpecification, *, limit: int, offset: int) -> dict[str, Any]:
    rows = spec.inventory or []
    return {"items": rows[offset:offset + limit], "total": len(rows), "limit": limit, "offset": offset}


def archive_specification(db: Session, specification_id: uuid.UUID, actor: User, reason: str) -> ApiSpecification:
    """Logical deletion only. Earlier versions are not resurrected: after
    archiving the current version the asset simply has no current one."""
    spec = get_specification(db, specification_id)
    if spec.archived_at is not None:
        raise ConflictError("Specification is already archived")
    lock_project(db, spec.project_id)
    spec.archived_at = datetime.now(UTC)
    spec.archived_by_id = actor.id
    spec.archive_reason = reason
    db.flush()
    audit_service.record(
        db, "api_spec.archived", outcome="success", detail=f"specification version {spec.version} archived: {reason}",
        actor=actor, project_id=spec.project_id, asset_id=spec.asset_id,
        metadata={"specification_id": str(spec.id), "version": spec.version, "content_sha256": spec.content_sha256, "was_current": spec.superseded_at is None},
    )
    db.commit()
    db.refresh(spec)
    return spec
