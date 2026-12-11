"""Scope entries, scope approval and the scan-authorization check.

Source of truth
---------------
Whether an asset may be scanned is *derived* every time from the
authorization, scope-entry and scope-approval rows (`evaluate_asset`).
`Asset.is_in_scope` is only a cached projection of that derivation: it is
recomputed whenever any of those rows change, but it is never consulted to
grant permission. Time-based expiry therefore never leaves a target
effectively approved, even if the cached flag is stale until the next
mutation or status read.

Exclusion rule
--------------
Within one authorization an asset has at most one entry (DB unique
constraint), so include/exclude can never both exist. Across authorizations
of the same project an explicit exclusion in ANY non-revoked authorization
overrides every inclusion: exclusions are honoured eagerly (no approval or
validity window required), inclusions are honoured strictly (active,
in-window, approved and unchanged since approval).

Scanner contract
----------------
`validate_asset_for_scan` is the function scan-job creation (Day 8+) must
call; it raises `ScanNotAuthorized` unless every check passes. No network
activity of any kind happens here.
"""
import uuid
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.authorization import Authorization
from app.models.enums import AssetType, AuthorizationStatus, ScanModule, ScopeDecision
from app.models.scope import ScopeApproval, ScopeEntry
from app.models.user import User
from app.schemas.scope import ScopeEntryCreate
from app.services.asset_service import get_asset
from app.services.authorization_service import get_authorization, utcnow
from app.services import audit_service, scope_addresses
from app.services.exceptions import ConflictError, NotFoundError, ScanNotAuthorized, ValidationFailed
from app.services.project_service import lock_project

_REVOKED = "Authorization is revoked; its scope can no longer be changed"

# Which asset types each assessment workflow can act on. Used by check 10.
MODULE_ASSET_TYPES: dict[ScanModule, frozenset[AssetType]] = {
    ScanModule.WEB: frozenset({AssetType.DOMAIN, AssetType.WEB_APPLICATION}),
    ScanModule.API: frozenset({AssetType.API}),
    ScanModule.MOBILE: frozenset({AssetType.MOBILE_APPLICATION}),
    ScanModule.NETWORK: frozenset(
        {AssetType.DOMAIN, AssetType.IP_ADDRESS, AssetType.NETWORK_RANGE, AssetType.HOST}
    ),
    # Public/private cloud removed 2026-11-23: no asset type is assessable
    # under those (deprecated) modules.
    ScanModule.CONTAINER: frozenset({AssetType.CONTAINER_IMAGE}),          # Phase 3
    ScanModule.PUBLIC_CLOUD: frozenset(),
    ScanModule.PRIVATE_CLOUD: frozenset(),
}


# --------------------------------------------------------------------------
# Evaluation result
# --------------------------------------------------------------------------
@dataclass
class Evaluation:
    authorization_id: uuid.UUID
    reference: str
    status: AuthorizationStatus
    outcome: str
    detail: str


@dataclass
class Decision:
    asset_id: uuid.UUID
    project_id: uuid.UUID
    asset_type: AssetType
    target: str
    scan_module: ScanModule | None
    approved: bool
    reason: str
    detail: str
    evaluated_at: datetime
    authorization_id: uuid.UUID | None = None
    authorization_reference: str | None = None
    approval_id: uuid.UUID | None = None
    approval_version: int | None = None
    approved_by_id: uuid.UUID | None = None
    approved_at: datetime | None = None
    evaluations: list[Evaluation] = field(default_factory=list)


# --------------------------------------------------------------------------
# Approval bookkeeping
# --------------------------------------------------------------------------
def current_approval(db: Session, authorization_id: uuid.UUID) -> ScopeApproval | None:
    return db.scalar(
        select(ScopeApproval).where(
            ScopeApproval.authorization_id == authorization_id,
            ScopeApproval.invalidated_at.is_(None),
        )
    )


def invalidate_current_approval(db: Session, authorization: Authorization, reason: str) -> None:
    """Mark the current approval as no longer applicable. History is kept;
    nothing is deleted or overwritten. Flushes but does not commit."""
    approval = current_approval(db, authorization.id)
    if approval is not None:
        approval.invalidated_at = utcnow()
        approval.invalidation_reason = reason
        db.flush()


def list_approvals(db: Session, authorization_id: uuid.UUID) -> list[ScopeApproval]:
    get_authorization(db, authorization_id)
    stmt = (
        select(ScopeApproval)
        .where(ScopeApproval.authorization_id == authorization_id)
        .order_by(ScopeApproval.version.desc())
    )
    return list(db.scalars(stmt))


# --------------------------------------------------------------------------
# Scope entries
# --------------------------------------------------------------------------
def list_scope_entries(db: Session, authorization_id: uuid.UUID) -> list[ScopeEntry]:
    get_authorization(db, authorization_id)
    stmt = (
        select(ScopeEntry)
        .where(ScopeEntry.authorization_id == authorization_id)
        .order_by(ScopeEntry.created_at, ScopeEntry.id)
    )
    return list(db.scalars(stmt))


def add_scope_entry(
    db: Session, authorization_id: uuid.UUID, data: ScopeEntryCreate, created_by: User
) -> ScopeEntry:
    authorization = get_authorization(db, authorization_id)
    lock_project(db, authorization.project_id)
    if authorization.status is AuthorizationStatus.REVOKED:
        raise ConflictError(_REVOKED)

    asset = db.get(Asset, data.asset_id)
    if asset is None:
        raise NotFoundError("Asset not found")
    if asset.project_id != authorization.project_id:
        raise ValidationFailed("Asset belongs to a different project than the authorization")

    existing = db.scalar(
        select(ScopeEntry.id).where(
            ScopeEntry.authorization_id == authorization.id, ScopeEntry.asset_id == asset.id
        )
    )
    if existing is not None:
        raise ConflictError(
            "This asset already has a scope entry under this authorization; "
            "remove it first to change the decision"
        )

    entry = ScopeEntry(
        authorization_id=authorization.id,
        asset_id=asset.id,
        project_id=authorization.project_id,
        decision=data.decision,
        reason=data.reason,
        created_by_id=created_by.id,
    )
    db.add(entry)
    try:
        db.flush()
        invalidated = current_approval(db, authorization.id)
        invalidate_current_approval(db, authorization, "scope_entry_added")
        sync_asset_scope_flags(db, authorization.project_id)
        audit_service.record(
            db, "scope.entry_added", outcome="success",
            detail=f"asset {asset.target} {data.decision.value} under authorization {authorization.reference}",
            actor=created_by, project_id=authorization.project_id, asset_id=asset.id,
            metadata={
                "authorization_id": str(authorization.id), "reference": authorization.reference,
                "scope_entry_id": str(entry.id), "asset_id": str(asset.id), "asset_type": asset.asset_type.value,
                "decision": data.decision.value, "reason_given": data.reason is not None,
                "invalidated_approval_id": str(invalidated.id) if invalidated else None,
                "invalidated_approval_version": invalidated.version if invalidated else None,
            },
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("Scope entry conflicts with existing scope data") from exc
    db.refresh(entry)
    return entry


def remove_scope_entry(
    db: Session, authorization_id: uuid.UUID, entry_id: uuid.UUID, removed_by: User | None = None
) -> None:
    authorization = get_authorization(db, authorization_id)
    lock_project(db, authorization.project_id)
    entry = db.get(ScopeEntry, entry_id)
    if entry is None or entry.authorization_id != authorization.id:
        raise NotFoundError("Scope entry not found")
    if authorization.status is AuthorizationStatus.REVOKED:
        raise ConflictError(_REVOKED)

    removed = {
        "authorization_id": str(authorization.id), "reference": authorization.reference,
        "scope_entry_id": str(entry.id), "asset_id": str(entry.asset_id), "decision": entry.decision.value,
    }
    asset_id = entry.asset_id
    db.delete(entry)
    db.flush()
    invalidated = current_approval(db, authorization.id)
    invalidate_current_approval(db, authorization, "scope_entry_removed")
    sync_asset_scope_flags(db, authorization.project_id)
    from app.services import scan_job_service  # local: scan_job_service imports this module
    scan_job_service.stop_jobs_for_withdrawn_authorization(
        db, authorization.id, reason="asset removed from the authorization scope", actor=removed_by,
        asset_id=asset_id)
    audit_service.record(
        db, "scope.entry_removed", outcome="success",
        detail=f"scope entry ({removed['decision']}) removed from authorization {authorization.reference}",
        actor=removed_by, project_id=authorization.project_id, asset_id=asset_id,
        metadata={
            **removed,
            "invalidated_approval_id": str(invalidated.id) if invalidated else None,
            "invalidated_approval_version": invalidated.version if invalidated else None,
        },
    )
    db.commit()


# --------------------------------------------------------------------------
# Approval
# --------------------------------------------------------------------------
def _authorization_snapshot(authorization: Authorization) -> dict:
    return {
        "reference": authorization.reference,
        "authorized_party": authorization.authorized_party,
        "authorized_by_name": authorization.authorized_by_name,
        "valid_from": authorization.valid_from.isoformat(),
        "valid_until": authorization.valid_until.isoformat(),
        "document_reference": authorization.document_reference,
        "status": authorization.status.value,
    }


def _entries_snapshot(entries: list[ScopeEntry]) -> list[dict]:
    return [
        {
            "entry_id": str(e.id),
            "asset_id": str(e.asset_id),
            "asset_type": e.asset.asset_type.value,
            "target": e.asset.target,
            "decision": e.decision.value,
            "reason": e.reason,
        }
        for e in entries
    ]


def _snapshot_targets_changed(db: Session, approval: ScopeApproval) -> bool:
    """True if any included asset's current target differs from the approved one."""
    for entry in approval.entries_snapshot or []:
        if entry.get("decision") != ScopeDecision.INCLUDED.value:
            continue
        asset = db.get(Asset, uuid.UUID(entry["asset_id"]))
        if asset is not None and entry.get("target") is not None and asset.target != entry["target"]:
            return True
    return False


def approve_scope(db: Session, authorization_id: uuid.UUID, approver: User) -> ScopeApproval:
    """Record a new immutable approval revision for the authorization's
    current scope. The caller must already be an admin (route guard)."""
    # Lock order is project -> authorization everywhere (scope changes and
    # authorization updates take the project lock first and then write the
    # authorization row), so an approval can neither interleave with a scope
    # change nor deadlock against an update/revoke.
    authorization = get_authorization(db, authorization_id)
    lock_project(db, authorization.project_id)
    authorization = db.scalar(
        select(Authorization).where(Authorization.id == authorization_id).with_for_update()
    )
    if authorization is None:
        raise NotFoundError("Authorization not found")

    now = utcnow()
    if authorization.status is AuthorizationStatus.REVOKED:
        raise ConflictError("Authorization is revoked and cannot be approved")
    if authorization.status is not AuthorizationStatus.ACTIVE:
        raise ConflictError("Authorization must be active before its scope can be approved")
    if authorization.valid_until < now:
        raise ConflictError("Authorization has expired and cannot be approved")
    existing = current_approval(db, authorization.id)
    if existing is not None:
        # Day 26: an asset whose target was edited after approval is no longer
        # covered (see _evaluate_included); re-approving the unchanged entries
        # is how the new target gets approved. Anything else: nothing to do.
        if not _snapshot_targets_changed(db, existing):
            raise ConflictError("Scope is already approved and has not changed since")
        invalidate_current_approval(db, authorization, "asset target changed since approval")

    entries = list_scope_entries(db, authorization.id)
    if not entries:
        raise ConflictError("Scope has no entries; add at least one before approving")

    next_version = (
        db.scalar(
            select(func.coalesce(func.max(ScopeApproval.version), 0)).where(
                ScopeApproval.authorization_id == authorization.id
            )
        )
        + 1
    )
    approval = ScopeApproval(
        authorization_id=authorization.id,
        version=next_version,
        approved_by_id=approver.id,
        approved_by_name=approver.full_name,
        approved_by_email=approver.email,
        approved_at=now,
        authorization_snapshot=_authorization_snapshot(authorization),
        entries_snapshot=_entries_snapshot(entries),
    )
    db.add(approval)
    try:
        db.flush()
        sync_asset_scope_flags(db, authorization.project_id)
        audit_service.record(
            db, "authorization.approved", outcome="success",
            detail=f"scope of authorization {authorization.reference} approved as revision v{approval.version}",
            actor=approver, project_id=authorization.project_id,
            metadata={
                "authorization_id": str(authorization.id), "reference": authorization.reference,
                "approval_id": str(approval.id), "approval_version": approval.version,
                "entries": len(entries),
                "included": sum(1 for e in entries if e.decision is ScopeDecision.INCLUDED),
                "excluded": sum(1 for e in entries if e.decision is ScopeDecision.EXCLUDED),
                "valid_until": authorization.valid_until.isoformat(),
            },
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("A concurrent approval was recorded; reload and retry") from exc
    db.refresh(approval)
    return approval


# --------------------------------------------------------------------------
# Evaluation (the scanner safety contract)
# --------------------------------------------------------------------------
def _evaluate_included(
    db: Session, authorization: Authorization, asset: Asset, now: datetime
) -> tuple[str, str, ScopeApproval | None]:
    """Checks 3-7 and 9 for one included entry. Returns (outcome, detail, approval)."""
    if authorization.status is AuthorizationStatus.REVOKED:
        return "revoked", "authorization has been revoked", None
    if authorization.status is AuthorizationStatus.DRAFT:
        return "not_active", "authorization is still a draft", None
    if now < authorization.valid_from:
        return "not_yet_valid", f"authorization becomes valid at {authorization.valid_from.isoformat()}", None
    if now > authorization.valid_until:
        return "expired", f"authorization expired at {authorization.valid_until.isoformat()}", None

    approval = current_approval(db, authorization.id)
    if approval is None:
        last = db.scalar(
            select(ScopeApproval)
            .where(ScopeApproval.authorization_id == authorization.id)
            .order_by(ScopeApproval.version.desc())
            .limit(1)
        )
        if last is None:
            return "not_approved", "scope has never been approved", None
        return (
            "approval_invalidated",
            f"approval v{last.version} was invalidated ({last.invalidation_reason}); "
            "scope must be re-approved",
            None,
        )

    # Defence in depth: the approval snapshot must itself list this asset as
    # included. Adding an entry always invalidates the approval, so this only
    # trips if rows were changed outside the service layer.
    approved_ids = {
        e["asset_id"] for e in approval.entries_snapshot if e["decision"] == ScopeDecision.INCLUDED.value
    }
    if str(asset.id) not in approved_ids:
        return "not_in_approved_snapshot", "asset is not part of the approved scope revision", None
    # The approval covers the target as it was approved, not whatever the
    # asset row says now (Day 26 fix): an edited target needs a new approval.
    approved_target = next((e.get("target") for e in approval.entries_snapshot
                            if e["asset_id"] == str(asset.id) and e["decision"] == ScopeDecision.INCLUDED.value), None)
    if approved_target is not None and approved_target != asset.target:
        return ("target_changed_since_approval",
                f"the asset's target changed after approval v{approval.version}; scope must be re-approved", None)
    return "approved", f"approved in revision v{approval.version}", approval


def evaluate_asset(
    db: Session, asset: Asset, *, module: ScanModule | None = None, now: datetime | None = None
) -> Decision:
    """Derive whether `asset` may be assessed right now. Never raises for a
    negative answer; the Decision explains it."""
    now = now or utcnow()
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")

    decision = Decision(
        asset_id=asset.id,
        project_id=asset.project_id,
        asset_type=asset.asset_type,
        target=asset.target,
        scan_module=module,
        approved=False,
        reason="no_authorization",
        detail="project has no authorization records",
        evaluated_at=now,
    )

    # Every authorization in the asset's project (check 2 and 9 by construction:
    # the composite FKs guarantee entries never cross projects).
    authorizations = list(
        db.scalars(
            select(Authorization)
            .where(Authorization.project_id == asset.project_id)
            .order_by(Authorization.valid_from, Authorization.created_at)
        )
    )
    if not authorizations:
        return decision

    excluded_by: Evaluation | None = None
    granted: tuple[Evaluation, ScopeApproval] | None = None
    first_failure: Evaluation | None = None

    for authorization in authorizations:
        entry = db.scalar(
            select(ScopeEntry).where(
                ScopeEntry.authorization_id == authorization.id, ScopeEntry.asset_id == asset.id
            )
        )
        if entry is None:
            decision.evaluations.append(
                Evaluation(authorization.id, authorization.reference, authorization.status,
                           "not_listed", "asset has no scope entry under this authorization")
            )
            continue

        if entry.decision is ScopeDecision.EXCLUDED:
            if authorization.status is AuthorizationStatus.REVOKED:
                ev = Evaluation(authorization.id, authorization.reference, authorization.status,
                                "exclusion_revoked", "exclusion belongs to a revoked authorization")
            else:
                ev = Evaluation(authorization.id, authorization.reference, authorization.status,
                                "excluded", f"explicitly excluded: {entry.reason}")
                excluded_by = excluded_by or ev
            decision.evaluations.append(ev)
            continue

        outcome, detail, approval = _evaluate_included(db, authorization, asset, now)
        ev = Evaluation(authorization.id, authorization.reference, authorization.status, outcome, detail)
        decision.evaluations.append(ev)
        if approval is not None:
            granted = granted or (ev, approval)
        else:
            first_failure = first_failure or ev

    # Exclusions win over everything (check 8).
    if excluded_by is not None:
        decision.reason = "asset_excluded"
        decision.detail = (
            f"asset is explicitly excluded by authorization {excluded_by.reference}: "
            f"{excluded_by.detail}"
        )
        decision.authorization_id = excluded_by.authorization_id
        decision.authorization_reference = excluded_by.reference
        return decision

    # Address-based exclusions (Day 2): an excluded IP / CIDR / IP-literal URL
    # blocks every target whose address overlaps it, whichever asset carries
    # it. Static only (no DNS here); host names are checked against resolved
    # addresses by the worker right before execution. A broad range that
    # overlaps an exclusion is refused as a whole, never narrowed.
    overlap = scope_addresses.first_overlap(
        scope_addresses.static_networks(asset.asset_type, asset.target),
        scope_addresses.excluded_networks(db, asset.project_id, skip_asset_id=asset.id),
    )
    if overlap is not None:
        decision.reason = "target_overlaps_exclusion"
        decision.detail = (
            f"the asset's target address overlaps an address range excluded by authorization "
            f"{overlap.authorization_reference}; exclusions take precedence over inclusions"
        )
        decision.authorization_id = overlap.authorization_id
        decision.authorization_reference = overlap.authorization_reference
        return decision

    if granted is None:
        if first_failure is None:
            decision.reason = "not_in_scope"
            decision.detail = "asset is not listed in any authorization's scope"
        else:
            decision.reason = first_failure.outcome
            decision.detail = f"authorization {first_failure.reference}: {first_failure.detail}"
            decision.authorization_id = first_failure.authorization_id
            decision.authorization_reference = first_failure.reference
        return decision

    ev, approval = granted
    decision.authorization_id = ev.authorization_id
    decision.authorization_reference = ev.reference
    decision.approval_id = approval.id
    decision.approval_version = approval.version
    decision.approved_by_id = approval.approved_by_id
    decision.approved_at = approval.approved_at

    # Check 10: the workflow must be able to act on this asset type.
    if module is not None and asset.asset_type not in MODULE_ASSET_TYPES[module]:
        decision.reason = "asset_type_unsupported"
        decision.detail = (
            f"asset type '{asset.asset_type.value}' is not supported by the "
            f"'{module.value}' assessment workflow"
        )
        return decision

    decision.approved = True
    decision.reason = "approved"
    decision.detail = (
        f"approved by authorization {ev.reference} in revision v{approval.version} "
        f"({ev.detail})"
    )
    return decision


def get_asset_authorization_status(
    db: Session, asset_id: uuid.UUID, *, module: ScanModule | None = None
) -> Decision:
    asset = get_asset(db, asset_id)
    decision = evaluate_asset(db, asset, module=module)
    # Opportunistic refresh of the cached flag (e.g. after expiry).
    flag = evaluate_asset(db, asset).approved if module is not None else decision.approved
    if asset.is_in_scope != flag:
        asset.is_in_scope = flag
        db.commit()
    return decision


def validate_asset_for_scan(
    db: Session, asset_id: uuid.UUID, module: ScanModule
) -> Decision:
    """Scanner safety contract. Scan-job creation and any worker MUST call
    this and MUST NOT proceed unless it returns. Raises ScanNotAuthorized
    with the reason code otherwise; raises NotFoundError for unknown assets."""
    asset = get_asset(db, asset_id)
    decision = evaluate_asset(db, asset, module=module)
    if not decision.approved:
        raise ScanNotAuthorized(decision.reason, decision.detail)
    return decision


def validate_resolved_target(db: Session, asset: Asset, resolver=None) -> list[str] | None:
    """Worker-time DNS check, run immediately before execution (after
    `validate_asset_for_scan`). Only for targets that depend on a host name and
    only when the project has address exclusions; otherwise nothing is
    resolved (no new DNS traffic) and None is returned.

    Returns the validated addresses (the caller may pin them for the scanner).
    Raises ScanNotAuthorized when any answer overlaps an exclusion, or when the
    name cannot be resolved from the worker (fail closed)."""
    host = scope_addresses.hostname(asset.asset_type, asset.target)
    if host is None:
        return None
    exclusions = scope_addresses.excluded_networks(db, asset.project_id, skip_asset_id=asset.id)
    if not exclusions:
        return None
    try:
        addresses, overlap = scope_addresses.resolve_checked(host, exclusions, resolver)
    except LookupError:
        raise ScanNotAuthorized(
            "exclusion_check_unresolved",
            "the target's host name could not be resolved from the worker, so it cannot be confirmed to be "
            "outside the excluded address ranges; nothing was scanned",
        ) from None
    if overlap is not None:
        raise ScanNotAuthorized(
            "target_overlaps_exclusion",
            f"the target's host name currently resolves to an address inside a range excluded by authorization "
            f"{overlap.authorization_reference}; exclusions take precedence over inclusions; nothing was scanned",
        )
    return addresses


# --------------------------------------------------------------------------
# Cached flag projection
# --------------------------------------------------------------------------
def sync_asset_scope_flags(db: Session, project_id: uuid.UUID) -> None:
    """Recompute Asset.is_in_scope for every asset in the project from the
    authorization records. Flushes but does not commit; call inside the
    mutating transaction so the flag and the records change together."""
    assets = list(db.scalars(select(Asset).where(Asset.project_id == project_id)))
    now = utcnow()
    for asset in assets:
        approved = evaluate_asset(db, asset, now=now).approved
        if asset.is_in_scope != approved:
            asset.is_in_scope = approved
    db.flush()
