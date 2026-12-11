"""P1-4 (2026-12-11): scan lifecycle races and authorization withdrawal (PostgreSQL-backed).

* cancel vs claim: the cancel path re-reads the job under a row lock, so a claim that committed after the
  cancel's first read is seen (RUNNING) and turned into a cancellation REQUEST, never overwritten with CANCELLED;
* revoking an authorization, making it invalid, removing an asset from scope or changing a scoped asset's
  target requests cancellation of RUNNING jobs in the same transaction, audited, without deleting anything;
  QUEUED jobs stay untouched and are refused by the worker at claim time (existing design, tests in
  test_worker.py: revoked/expired/approval_invalidated); adding a scope entry does not stop anything.
"""
from datetime import UTC, datetime, timedelta

from sqlalchemy import update

from app.models.enums import ScanStatus, ScopeDecision
from app.models.scan_job import ScanJob
from app.models.scope import ScopeEntry
from app.schemas.authorization import AuthorizationRevoke, AuthorizationUpdate
from app.schemas.scope import ScopeEntryCreate
from app.services import authorization_service, scan_job_service, scope_service
from tests.test_worker import (  # noqa: F401  (fixtures)
    approved_asset, events, mock_job, mock_profile, worker,
)


def _simulate_committed_claim(db, job_id, worker_id="worker-race"):
    """What a concurrent worker's claim leaves behind, written past the ORM identity map (as another
    connection's committed UPDATE would be): the in-memory object still says QUEUED."""
    now = datetime.now(UTC)
    db.execute(update(ScanJob).where(ScanJob.id == job_id)
               .values(status=ScanStatus.RUNNING, worker_id=worker_id, started_at=now,
                       lease_expires_at=now + timedelta(seconds=600), heartbeat_at=now)
               .execution_options(synchronize_session=False))


def test_cancel_after_a_concurrent_claim_becomes_a_request_not_an_overwrite(db, mock_job, admin):
    assert mock_job.status is ScanStatus.QUEUED          # stale view held by the cancelling request
    _simulate_committed_claim(db, mock_job.id)
    job = scan_job_service.cancel_scan_job(db, mock_job.id, admin, reason="race")
    assert job.status is ScanStatus.RUNNING              # the running scan and the record agree
    assert job.cancel_requested_at is not None and job.cancelled_at is None
    assert len(events(db, mock_job.id, "scan_job.cancel_requested")) == 1
    assert events(db, mock_job.id, "scan_job.cancelled") == []


def test_cancel_of_a_still_queued_job_cancels_it(db, mock_job, admin):
    job = scan_job_service.cancel_scan_job(db, mock_job.id, admin)
    assert (job.status, job.outcome) == (ScanStatus.CANCELLED, "cancelled")
    # the claim can no longer take it
    assert scan_job_service.claim_next_job(db, "worker-late", lease_seconds=60) is None


def _second_queued(db, mock_job, admin):
    """A second QUEUED job under the same authorization (copied from the first: same asset, approval)."""
    clone = ScanJob(project_id=mock_job.project_id, asset_id=mock_job.asset_id, profile_id=mock_job.profile_id,
                    module=mock_job.module, scanner=mock_job.scanner, config=dict(mock_job.config),
                    authorization_id=mock_job.authorization_id, scope_approval_id=mock_job.scope_approval_id,
                    requested_by_id=admin.id, status=ScanStatus.QUEUED)
    db.add(clone)
    db.flush()
    return clone


def _running(db, job):
    claimed = scan_job_service.claim_next_job(db, "worker-p14", lease_seconds=600)
    assert claimed is not None
    db.refresh(job)
    return claimed


def test_revoking_the_authorization_stops_running_jobs_and_leaves_queued_ones_to_the_claim_check(
        db, mock_job, authorization, admin, worker):
    running = _running(db, mock_job)
    queued = _second_queued(db, mock_job, admin)
    authorization_service.revoke_authorization(db, authorization.id, AuthorizationRevoke(reason="client withdrew"),
                                               admin)
    db.refresh(running)
    db.refresh(queued)
    assert running.status is ScanStatus.RUNNING and running.cancel_requested_at is not None
    assert scan_job_service.cancel_requested(db, running.id) is True      # seen at the next lease renewal
    request = events(db, running.id, "scan_job.cancel_requested")
    assert len(request) == 1 and "authorization revoked" in request[0].detail
    assert queued.status is ScanStatus.QUEUED and queued.cancel_requested_at is None
    # the worker refuses the queued one before any network activity
    refused = worker.run_once(db)
    db.refresh(queued)
    assert refused.id == queued.id and queued.status is ScanStatus.FAILED and queued.outcome == "scope_rejected"
    assert db.get(ScanJob, running.id) is not None                        # history kept


def test_making_the_authorization_invalid_stops_running_jobs(db, mock_job, authorization, admin):
    running = _running(db, mock_job)
    authorization_service.update_authorization(
        db, authorization.id, AuthorizationUpdate(valid_until=datetime.now(UTC) - timedelta(minutes=1),
                                                  valid_from=datetime.now(UTC) - timedelta(days=2)), admin)
    db.refresh(running)
    assert running.cancel_requested_at is not None


def test_a_harmless_edit_of_a_valid_authorization_does_not_stop_jobs(db, mock_job, authorization, admin):
    running = _running(db, mock_job)
    authorization_service.update_authorization(db, authorization.id,
                                               AuthorizationUpdate(document_reference="SOW-renamed-p14"), admin)
    db.refresh(running)
    assert running.cancel_requested_at is None


def test_removing_the_asset_from_scope_stops_its_jobs(db, mock_job, authorization, admin, approved_asset):
    running = _running(db, mock_job)
    entry = db.query(ScopeEntry).filter_by(authorization_id=authorization.id, asset_id=approved_asset.id).one()
    scope_service.remove_scope_entry(db, authorization.id, entry.id, admin)
    db.refresh(running)
    assert running.cancel_requested_at is not None


def test_adding_a_scope_entry_does_not_stop_jobs(db, mock_job, authorization, admin, asset_a2):
    running = _running(db, mock_job)
    scope_service.add_scope_entry(db, authorization.id,
                                  ScopeEntryCreate(asset_id=asset_a2.id, decision=ScopeDecision.INCLUDED), admin)
    db.refresh(running)
    assert running.cancel_requested_at is None and running.status is ScanStatus.RUNNING


def test_stop_helper_limits_to_one_asset(db, mock_job, authorization, admin, asset_a2):
    counts = scan_job_service.stop_jobs_for_withdrawn_authorization(
        db, authorization.id, reason="test", actor=admin, asset_id=asset_a2.id)
    assert counts == {"cancel_requested": 0, "already_requested": 0}
    db.refresh(mock_job)
    assert mock_job.status is ScanStatus.QUEUED
