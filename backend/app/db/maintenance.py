"""Planner-statistics maintenance after large SBOM writes (2026-12-04, migration d3f5b7c9e1a2).

PostgreSQL's auto-analyse waits for 50 + 10 % of a table to change. In the shared multi-tenant tables a new
project's import (e.g. 5,000 rows into 100,000) never reaches that, and the project's prioritised list ran ~13.7 s
on stale statistics instead of ~0.55 s (disposable-database benchmark, docs/phase2-completion.md).

`refresh_after_commit` is called by the vulnerability-analysis and VEX-import executors AFTER their data transaction
has committed. It:

* does nothing unless FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED is true;
* refuses to run if the caller's session is still inside a transaction (the data must be committed first);
* opens its OWN session (tenant context, so the API's `SET LOCAL ROLE vapt360_app` applies) and calls the
  restricted SECURITY DEFINER function `public.sbom_refresh_planner_statistics(scope, primary, secondary)` in one
  short transaction - the application role never needs, and never gets, the right to ANALYZE;
* logs the actual per-table outcome ('analysed', 'not_needed', 'skipped_locked', 'denied');
* never raises an Exception to the caller: a maintenance failure is logged (type and SQLSTATE only) and the
  already-committed business data is untouched.
"""
from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.orm import Session

log = logging.getLogger("vapt360.db.maintenance")

SCOPES = ("analysis", "vex")
MAX_ROWS = 1_000_000_000
OUTCOMES = ("analysed", "not_needed", "skipped_locked", "denied")
_REFRESH = text("SELECT table_name, outcome, reltuples_before, changed_rows, threshold "
                "FROM public.sbom_refresh_planner_statistics(:scope, :primary_rows, :secondary_rows)")


@dataclass(frozen=True)
class TableOutcome:
    table: str
    outcome: str
    reltuples_before: float
    changed_rows: int
    threshold: int


def enabled() -> bool:
    from app.core.config import get_settings
    return bool(get_settings().feature_sbom_statistics_maintenance_enabled)


def _sqlstate(exc: BaseException) -> str | None:
    orig = getattr(exc, "orig", None)
    return getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)


def refresh_after_commit(scope: str, *, organization_id: uuid.UUID, primary_rows: int, secondary_rows: int,
                         committed_session: Session | None = None, session_factory=None) -> list[TableOutcome] | None:
    """Returns None when disabled, [] when skipped or failed (logged), else the per-table outcomes."""
    if not enabled():
        return None
    if scope not in SCOPES or not (0 <= int(primary_rows) <= MAX_ROWS) or not (0 <= int(secondary_rows) <= MAX_ROWS):
        log.error("statistics maintenance refused: invalid arguments (scope %r)", scope)
        return []
    if committed_session is not None and committed_session.in_transaction():
        # Never inside (or before the end of) the caller's data transaction.
        log.error("statistics maintenance (%s) refused: the caller's transaction is still open", scope)
        return []
    db: Session | None = None
    try:
        from app.db import rls
        if session_factory is None:
            from app.db.session import SessionLocal
            session_factory = SessionLocal
        db = rls.preset_context(session_factory(), organization_id=organization_id, scope="tenant")
        rows = db.execute(_REFRESH, {"scope": scope, "primary_rows": int(primary_rows),
                                     "secondary_rows": int(secondary_rows)}).all()
        db.commit()
    except Exception as exc:                    # noqa: BLE001 - never fail the committed import; always logged
        if db is not None:
            try:
                db.rollback()
            except Exception:                   # noqa: BLE001 - the connection itself may be gone
                pass
        log.warning("statistics maintenance (%s) failed: %s (SQLSTATE %s); committed data unaffected",
                    scope, type(exc).__name__, _sqlstate(exc))
        return []
    finally:
        if db is not None:
            db.close()
    outcomes = [TableOutcome(r.table_name, r.outcome, float(r.reltuples_before), int(r.changed_rows), int(r.threshold))
                for r in rows]
    summary = ", ".join(f"{o.table}={o.outcome} ({o.changed_rows}/{o.threshold})" for o in outcomes)
    if any(o.outcome == "denied" for o in outcomes):
        log.warning("statistics maintenance (%s): %s", scope, summary)
    else:
        log.info("statistics maintenance (%s): %s", scope, summary)
    return outcomes
