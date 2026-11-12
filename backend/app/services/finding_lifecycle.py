"""Finding lifecycle: validated, recorded status transitions.

Statuses (stored values; the UI shows `open` as "New"):

    open -> confirmed | in_progress | resolved | accepted_risk | false_positive
    confirmed -> in_progress | resolved | accepted_risk | false_positive
    in_progress -> confirmed | resolved | accepted_risk | false_positive
    resolved | accepted_risk | false_positive -> open   (reopen)

Every real transition writes one `FindingStatusChange` row (insert-only) and
updates the finding's status columns in the same transaction. The caller
commits. A request for the status the finding already has is a no-op: no row,
no change.

Nothing in here is called by a timer. A scan that does not report a finding
changes nothing; a resolved finding reported again is reopened by ingestion
through `reopen_by_system`; expired risk acceptances are found and reopened
only when `expire_risk_acceptances` is called deliberately.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.enums import FindingStatus
from app.models.finding import Finding
from app.models.finding_status_change import FindingStatusChange
from app.models.user import User
from app.services.exceptions import NotFoundError, ValidationFailed

S = FindingStatus
ALLOWED_TRANSITIONS: dict[FindingStatus, frozenset[FindingStatus]] = {
    S.OPEN: frozenset({S.CONFIRMED, S.IN_PROGRESS, S.RESOLVED, S.ACCEPTED_RISK, S.FALSE_POSITIVE}),
    S.CONFIRMED: frozenset({S.IN_PROGRESS, S.RESOLVED, S.ACCEPTED_RISK, S.FALSE_POSITIVE}),
    S.IN_PROGRESS: frozenset({S.CONFIRMED, S.RESOLVED, S.ACCEPTED_RISK, S.FALSE_POSITIVE}),
    S.RESOLVED: frozenset({S.OPEN}),
    S.ACCEPTED_RISK: frozenset({S.OPEN}),
    S.FALSE_POSITIVE: frozenset({S.OPEN}),
}
# Verdicts that close a finding need a written justification.
REASON_REQUIRED: frozenset[FindingStatus] = frozenset({S.RESOLVED, S.ACCEPTED_RISK, S.FALSE_POSITIVE})
MIN_REASON_LENGTH = 3
MAX_REASON_LENGTH = 1000


def _clean_reason(reason: str | None, *, required: bool) -> str | None:
    text = " ".join((reason or "").split())
    if not text:
        if required:
            raise ValidationFailed("a reason is required for this status")
        return None
    if len(text) < MIN_REASON_LENGTH:
        raise ValidationFailed(f"reason must be at least {MIN_REASON_LENGTH} characters")
    return text[:MAX_REASON_LENGTH]


def _apply(db: Session, finding: Finding, to_status: FindingStatus, *, actor: User | None, reason: str | None,
           risk_accepted_until: datetime | None, now: datetime) -> FindingStatusChange:
    """Write the history row and the finding columns. Validation is done."""
    from_status = finding.status
    change = FindingStatusChange(
        finding_id=finding.id, from_status=from_status, to_status=to_status,
        changed_by_id=actor.id if actor is not None else None, reason=reason, changed_at=now,
    )
    db.add(change)
    finding.status = to_status
    finding.status_changed_at = now
    finding.status_changed_by_id = actor.id if actor is not None else None
    finding.resolved_at = now if to_status is S.RESOLVED else None
    finding.risk_accepted_until = risk_accepted_until if to_status is S.ACCEPTED_RISK else None
    if to_status is S.OPEN and from_status is not S.OPEN:
        finding.reopened_count += 1
    db.flush()
    return change


def change_status(db: Session, finding: Finding, to_status: FindingStatus, *, actor: User,
                  reason: str | None = None, risk_accepted_until: datetime | None = None,
                  now: datetime | None = None) -> FindingStatusChange | None:
    """An analyst moves a finding to `to_status`. Returns the history row, or
    None when the finding was already in that status (nothing written)."""
    now = now or datetime.now(UTC)
    if finding.status is to_status:
        return None
    if to_status not in ALLOWED_TRANSITIONS[finding.status]:
        raise ValidationFailed(f"cannot move a finding from {finding.status.value} to {to_status.value}")
    cleaned = _clean_reason(reason, required=to_status in REASON_REQUIRED)
    if risk_accepted_until is not None:
        if to_status is not S.ACCEPTED_RISK:
            raise ValidationFailed("risk_accepted_until applies only to accepted_risk")
        if risk_accepted_until.tzinfo is None:
            raise ValidationFailed("risk_accepted_until must be timezone-aware")
        if risk_accepted_until <= now:
            raise ValidationFailed("risk_accepted_until must be in the future")
    return _apply(db, finding, to_status, actor=actor, reason=cleaned, risk_accepted_until=risk_accepted_until, now=now)


def reopen_by_system(db: Session, finding: Finding, *, reason: str, now: datetime | None = None) -> FindingStatusChange | None:
    """A *resolved* finding was reported again by a scan: back to open, with
    no actor. Findings an analyst has judged (accepted risk, false positive)
    or is working on are left alone; only `resolved` is a claim a new
    observation contradicts."""
    if finding.status is not S.RESOLVED:
        return None
    return _apply(db, finding, S.OPEN, actor=None, reason=_clean_reason(reason, required=True),
                  risk_accepted_until=None, now=now or datetime.now(UTC))


def find_expired_risk_acceptances(db: Session, *, now: datetime | None = None, project_id: uuid.UUID | None = None,
                                  for_update: bool = False) -> list[Finding]:
    now = now or datetime.now(UTC)
    stmt = select(Finding).where(Finding.status == S.ACCEPTED_RISK, Finding.risk_accepted_until.is_not(None),
                                 Finding.risk_accepted_until <= now).order_by(Finding.risk_accepted_until)
    if project_id is not None:
        stmt = stmt.where(Finding.project_id == project_id)
    if for_update:
        stmt = stmt.with_for_update()
    return list(db.scalars(stmt))


def expire_risk_acceptances(db: Session, *, actor: User | None = None, now: datetime | None = None,
                            project_id: uuid.UUID | None = None) -> list[FindingStatusChange]:
    """Deliberate operation (CLI or admin action, never a timer): every
    acceptance whose expiry has passed goes back to open for re-assessment.
    Expiry never means resolved."""
    now = now or datetime.now(UTC)
    changes = []
    for finding in find_expired_risk_acceptances(db, now=now, project_id=project_id, for_update=True):
        until = finding.risk_accepted_until.isoformat()
        changes.append(_apply(db, finding, S.OPEN, actor=actor, reason=f"risk acceptance expired on {until}",
                              risk_accepted_until=None, now=now))
    return changes


def get_finding(db: Session, finding_id: uuid.UUID, *, for_update: bool = False) -> Finding:
    """Load a finding, optionally with a row lock. Callers that are about to
    change status must lock: `change_status` validates against the status it
    is given, so without the lock two concurrent requests could both pass
    validation from the same stale status and write two history rows."""
    if for_update:
        finding = db.scalar(select(Finding).where(Finding.id == finding_id).with_for_update())
    else:
        finding = db.get(Finding, finding_id)
    if finding is None:
        raise NotFoundError("Finding not found")
    return finding
