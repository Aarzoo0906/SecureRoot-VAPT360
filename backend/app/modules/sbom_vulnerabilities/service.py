"""Analysis lifecycle (Phase 2A, checkpoint 2A.4).

Request side (`request_analysis`, in the API request's session):
  rate limit -> reserve an executor slot (503 when full) -> mark this project's
  abandoned analyses failed -> refuse when there is no active SBOM component or
  no active catalogue record -> insert the analysis as `queued` (the partial
  unique index turns a concurrent duplicate into 409) -> audit "requested" ->
  commit -> hand the ids (never the session) to the executor.

Worker side (`run_analysis`, in the executor thread, with its OWN session in
tenant scope for the analysis' organisation):
  1. claim: queued -> running (one short transaction);
  2. one REPEATABLE READ transaction: snapshot the inventory and catalogue
     state, walk the inventory CHUNK identities at a time, fetch candidates for
     each chunk, evaluate with the pure engine, bulk-insert results and
     matches, store the counts, mark completed, audit "completed", commit;
  3. on any error: roll back everything of step 2 (no partial results), then
     mark failed with a bounded code and audit "failed" in a new transaction.
"""
from __future__ import annotations

import logging
import uuid

from sqlalchemy import func, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import rate_limit
from app.db import maintenance
from app.models.project import Project
from app.models.sbom_vulnerability import ACTIVE_STATUSES, SbomVulnerabilityAnalysis as A
from app.models.user import User
from app.modules.sbom_vulnerabilities import repository as repo
from app.modules.sbom_vulnerabilities.evaluation import Summary, evaluate_component, identities_for_lookup
from app.modules.sbom_vulnerabilities.executor import AnalysisExecutor
from app.services import audit_service

log = logging.getLogger("vapt360.sbom.vulnerabilities")


class AnalysisRefused(Exception):
    """A request the platform refuses with a fixed code (mapped to 409 / 422 by the routes)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class AnalysisError(Exception):
    """A run that failed with a known, bounded code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def request_analysis(db: Session, user: User, project: Project, *, executor: AnalysisExecutor | None = None,
                     session_factory=None) -> A:
    from app.modules.sbom_vulnerabilities import executor as executor_module
    executor = executor or executor_module.executor          # resolved per call (replaceable in tests)
    rate_limit.enforce(rate_limit.SBOM_VULN_ANALYSIS, str(user.id))
    reservation = executor.reserve()            # AnalysisCapacityExceeded -> 503 (routes)
    try:
        for abandoned_id in repo.mark_abandoned(db, project.id):
            # The one terminal event of an abandoned analysis (its worker, if still alive, records none).
            audit_service.record(db, "sbom.vulnerability_analysis_failed", outcome="failure", actor=user, project_id=project.id,
                                 detail="SBOM vulnerability analysis abandoned",
                                 metadata={"analysis_id": str(abandoned_id), "error_code": "abandoned"})
        docs, latest_import, identities = repo.inventory_state(db, project.id)
        if identities == 0:
            raise AnalysisRefused("no_active_sbom_components")
        catalogue_at, catalogue_records = repo.catalogue_state(db)
        if catalogue_records == 0:
            raise AnalysisRefused("catalogue_empty")
        analysis = A(organization_id=project.organization_id, project_id=project.id, requested_by_id=user.id,
                     status="queued", active_document_count=docs, latest_document_imported_at=latest_import,
                     catalogue_snapshot_at=catalogue_at, catalogue_record_count=catalogue_records)
        db.add(analysis)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            raise AnalysisRefused("analysis_already_running") from None
        audit_service.record(db, "sbom.vulnerability_analysis_requested", outcome="success", actor=user,
                             project_id=project.id, detail="SBOM vulnerability analysis requested",
                             metadata={"analysis_id": str(analysis.id), "component_identities": identities,
                                       "active_documents": docs})
        analysis_id = analysis.id
        db.commit()
    except BaseException:
        db.rollback()
        reservation.release()
        raise
    # Committed: from here the queued row must either reach the executor or be failed, never left queued (it would
    # block the project until abandonment). The committed transaction itself is never rolled back.
    try:
        db.refresh(analysis)                    # load server defaults (requested_at, counters): sessions keep attributes on commit
        executor.submit(reservation, run_analysis, analysis_id, project.organization_id, project.id, session_factory)
    except BaseException as exc:
        reservation.release()                   # idempotent: submit may already have released it
        _fail_unsubmitted(db, analysis_id, project, user, exc)
        raise                                   # the original error, never one from the recovery
    return analysis


def _fail_unsubmitted(db: Session, analysis_id: uuid.UUID, project: Project, user: User, original: BaseException) -> None:
    """The committed request could not be handed to the executor: fail the row if it is still queued (one
    failure event). Recovery errors are logged, never raised, so the caller re-raises the original error."""
    try:
        db.rollback()                           # a new transaction (the request's own one has committed)
        failed = db.execute(update(A).where(A.id == analysis_id, A.project_id == project.id, A.status == "queued")
                            .values(status="failed", failed_at=func.clock_timestamp(), error_code="submission_failed",
                                    updated_at=func.now())).rowcount
        if failed != 1:                         # already picked up or terminal: nothing to record
            db.rollback()
            return
        audit_service.record(db, "sbom.vulnerability_analysis_failed", outcome="failure", actor=user, project_id=project.id,
                             detail="SBOM vulnerability analysis could not be started",
                             metadata={"analysis_id": str(analysis_id), "error_code": "submission_failed"})
        db.commit()
    except Exception as recovery:               # the row stays queued and is abandoned after 30 minutes
        try:
            db.rollback()
        except Exception:                       # noqa: BLE001 - nothing more can be done here
            pass
        log.error("could not fail unsubmitted analysis %s (%s) after %s", analysis_id, type(recovery).__name__,
                  type(original).__name__)


def _session(session_factory, organization_id: uuid.UUID) -> Session:
    from app.db import rls
    if session_factory is None:
        from app.db.session import SessionLocal
        session_factory = SessionLocal
    return rls.preset_context(session_factory(), organization_id=organization_id, scope="tenant")


def run_analysis(analysis_id: uuid.UUID, organization_id: uuid.UUID, project_id: uuid.UUID, session_factory=None) -> str:
    """Runs in the executor thread. Returns the final status (for tests); never raises."""
    db = _session(session_factory, organization_id)
    try:
        try:
            claimed = db.execute(update(A).where(A.id == analysis_id, A.project_id == project_id, A.status == "queued")
                                 .values(status="running", started_at=func.now(), updated_at=func.now())).rowcount
            db.commit()
        except Exception as exc:                # a failed claim is never treated as claimed: no work runs
            db.rollback()
            log.warning("SBOM vulnerability analysis %s could not be claimed: %s", analysis_id, type(exc).__name__)
            # fail the row while it is still active (one event); if that fails too it is abandoned after 30 minutes
            return "failed" if _fail(db, analysis_id, organization_id, project_id, "claim_failed") else "error"
        if claimed != 1:
            return "skipped"                    # no longer queued (e.g. marked abandoned)
        try:
            summary = _analyse(db, analysis_id, organization_id, project_id)
            # clock_timestamp(), not now(): this UPDATE runs at the end of the long analysis transaction, and now()
            # is that transaction's START time (found in the 2026-12-01 PostgreSQL validation).
            # Only a run that is still "running" may complete: if the analysis was abandoned meanwhile, nothing is
            # committed (results roll back) and no event is recorded; abandonment already recorded the terminal one.
            # An abandonment committed during this REPEATABLE READ run raises a serialization failure instead (except).
            done = db.execute(update(A).where(A.id == analysis_id, A.project_id == project_id, A.status == "running").values(
                status="completed", completed_at=func.clock_timestamp(), updated_at=func.now(), **summary)).rowcount
            if done != 1:
                db.rollback()
                log.warning("SBOM vulnerability analysis %s was no longer running; results discarded", analysis_id)
                return "abandoned"
            audit_service.record(db, "sbom.vulnerability_analysis_completed", outcome="success", project_id=project_id,
                                 organization_id=organization_id, detail="SBOM vulnerability analysis completed",
                                 metadata={"analysis_id": str(analysis_id), **{k: v for k, v in summary.items()
                                                                               if k.endswith("_count")}})
            db.commit()
            # After the commit, in its own transaction; never raises (app/db/maintenance.py).
            maintenance.refresh_after_commit(
                "analysis", organization_id=organization_id, primary_rows=summary["component_count"],
                secondary_rows=summary["confirmed_match_count"] + summary["probable_match_count"]
                + summary["insufficient_match_count"], committed_session=db, session_factory=session_factory)
            return "completed"
        except Exception as exc:                # roll back every result of this run, then record the failure
            db.rollback()
            code = exc.code if isinstance(exc, AnalysisError) else "analysis_failed"
            log.warning("SBOM vulnerability analysis %s failed: %s", analysis_id, type(exc).__name__)
            return "failed" if _fail(db, analysis_id, organization_id, project_id, code) else "abandoned"
    finally:
        db.close()


def _analyse(db: Session, analysis_id: uuid.UUID, organization_id: uuid.UUID, project_id: uuid.UUID) -> dict:
    db.connection(execution_options={"isolation_level": "REPEATABLE READ"})   # one consistent snapshot for the run
    docs, latest_import, _ = repo.inventory_state(db, project_id)
    catalogue_at, catalogue_records = repo.catalogue_state(db)
    summary = Summary()
    after: str | None = None
    while True:
        rows = repo.component_chunk(db, project_id, after)
        if not rows:
            break
        packages, cpe_pairs, idents = identities_for_lookup(rows)
        osv = repo.osv_candidates(db, packages)
        nvd = repo.nvd_candidates(db, cpe_pairs)
        results, matches = [], []
        for row in rows:
            ident = idents[row.identity_key]
            pkg_keys = ([(ident.package.ecosystem, n) for n in (ident.package.name, *ident.package.alt_names)]
                        if ident.package else [])
            cpe_key = ((ident.cpe.vendor.folded()[:500], ident.cpe.product.folded()[:500])
                       if ident.cpe_usable and ident.cpe is not None else None)
            outcome = evaluate_component(row, osv.for_keys(pkg_keys), nvd.for_key(cpe_key), analysis_id=analysis_id,
                                         organization_id=organization_id, project_id=project_id,
                                         canonical_ids=osv.canonical | nvd.canonical, ident=ident)
            summary.add(outcome)
            results.append(outcome.result)
            matches.extend(outcome.matches)
        repo.insert_results(db, results, matches)
        after = rows[-1].identity_key
        if len(rows) < repo.CHUNK:
            break
    return {"active_document_count": docs, "latest_document_imported_at": latest_import,
            "catalogue_snapshot_at": catalogue_at, "catalogue_record_count": catalogue_records, **summary.as_dict()}


def _fail(db: Session, analysis_id: uuid.UUID, organization_id: uuid.UUID, project_id: uuid.UUID, code: str) -> bool:
    """Marks the run failed and records the failure event; False (no event) when it is no longer active."""
    try:
        failed = db.execute(update(A).where(A.id == analysis_id, A.project_id == project_id, A.status.in_(ACTIVE_STATUSES))
                            .values(status="failed", failed_at=func.clock_timestamp(), error_code=code[:60],
                                    updated_at=func.now())).rowcount
        if failed != 1:                         # already terminal (e.g. abandoned): its event exists; record nothing
            db.rollback()
            return False
        audit_service.record(db, "sbom.vulnerability_analysis_failed", outcome="failure", project_id=project_id,
                             organization_id=organization_id, detail="SBOM vulnerability analysis failed",
                             metadata={"analysis_id": str(analysis_id), "error_code": code[:60]})
        db.commit()
        return True
    except Exception as exc:                    # the row stays queued/running and is marked abandoned after 30 minutes
        db.rollback()
        log.error("could not record the failure of analysis %s: %s", analysis_id, type(exc).__name__)
        return False
