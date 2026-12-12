"""Audit event -> notification mapping.

Notifications are derived from the append-only audit log, so core code needs no hooks and never imports this
module. One audit event produces at most one note per channel. A note carries counts, titles, severities, project
and asset names and a link; never evidence, locations' contents, hashes or credentials.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.audit_event import AuditEvent
from app.models.finding import Finding
from app.models.project import Project
from app.modules.notifications.channels import Note

# Notification event key -> (label, audit event types that can raise it)
EVENTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "findings.new": ("New findings at or above the channel's minimum severity", ("findings.ingested",)),
    "findings.reopened": ("Resolved findings reported again", ("findings.ingested",)),
    "scan.failed": ("A scan job failed, timed out or was interrupted",
                    ("scan_job.failed", "execution.failed", "execution.timed_out", "execution.interrupted")),
    "report.ready": ("A report was generated", ("report.generated",)),
    "authorization.changed": ("An authorisation was approved, revoked or invalidated",
                              ("authorization.approved", "authorization.revoked", "authorization.approval_invalidated")),
    "finding.status_changed": ("A finding's status was changed", ("finding.status_changed",)),
}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")
MAX_TITLES = 10
_ROUTES = {"findings.new": "/#/vulnerabilities", "findings.reopened": "/#/vulnerabilities", "scan.failed": "/#/scan-history",
           "report.ready": "/#/reports", "authorization.changed": "/#/authorizations",
           "finding.status_changed": "/#/vulnerabilities"}


def audit_types_for(keys: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted({t for k in keys if k in EVENTS for t in EVENTS[k][1]}))


def _rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)


def _value(severity: object) -> str:
    return str(getattr(severity, "value", severity))


def _count(meta: dict, key: str) -> int:
    value = meta.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _context(db: Session, event: AuditEvent) -> list[str]:
    lines = []
    if event.project_id is not None:
        name = db.scalar(select(Project.name).where(Project.id == event.project_id))
        if name:
            lines.append(f"Project: {name}")
    if event.asset_id is not None:
        name = db.scalar(select(Asset.name).where(Asset.id == event.asset_id))
        if name:
            lines.append(f"Asset: {name}")
    return lines


def build_note(db: Session, event: AuditEvent, *, subscribed: list[str] | tuple[str, ...], min_severity: str,
               public_url: str) -> tuple[Note | None, str, str | None]:
    """(note, event key, skip code). ``note`` is None when the channel should not be told about this event."""
    base = public_url.rstrip("/")
    meta = event.metadata_ or {}

    def note(key: str, subject: str, lines: list[str]) -> tuple[Note, str, None]:
        return Note(event_key=key, subject=subject, lines=tuple(lines), link=f"{base}{_ROUTES[key]}"), key, None

    if event.event_type == "findings.ingested":
        if "findings.new" in subscribed and _count(meta, "created_count") and event.scan_job_id is not None:
            rows = db.execute(select(Finding.severity, Finding.title).where(Finding.first_scan_job_id == event.scan_job_id)).all()
            kept = sorted(((_value(sev), title) for sev, title in rows if _rank(_value(sev)) <= _rank(min_severity)),
                          key=lambda r: (_rank(r[0]), r[1]))
            if kept:
                counts = ", ".join(f"{n} {s}" for s in SEVERITY_ORDER if (n := sum(1 for sev, _ in kept if sev == s)))
                lines = [counts, *_context(db, event), *(f"[{sev.upper()}] {title}" for sev, title in kept[:MAX_TITLES])]
                if len(kept) > MAX_TITLES:
                    lines.append(f"and {len(kept) - MAX_TITLES} more")
                return note("findings.new", f"{len(kept)} new finding{'' if len(kept) == 1 else 's'}", lines)
        reopened = _count(meta, "reopened_count")
        if "findings.reopened" in subscribed and reopened:
            return note("findings.reopened", f"{reopened} resolved finding{'' if reopened == 1 else 's'} reported again",
                        _context(db, event))
        if "findings.new" in subscribed and _count(meta, "created_count"):
            return None, "findings.new", "below_min_severity"
        return None, "findings.new", "nothing_to_report"

    for key, (_, types) in EVENTS.items():
        if event.event_type in types and key in subscribed:
            subject = {"scan.failed": "Scan job failed", "report.ready": "Report generated",
                       "authorization.changed": f"Authorisation {event.event_type.split('.', 1)[1].replace('_', ' ')}",
                       "finding.status_changed": "Finding status changed"}[key]
            # `detail` passed the audit redaction and is bounded to 500 characters.
            return note(key, subject, [event.detail, *_context(db, event)])
    return None, "unknown", "not_subscribed"
