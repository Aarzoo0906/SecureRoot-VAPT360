"""Final sprint Day 1: accurate job outcomes, partial results, user
cancellation of running jobs (process tree stopped), session-safe tests.

Nothing here starts a real scanner: the "scanner" is the Python interpreter
running a sleeping process tree, and adapters are the synthetic mock or the
Nmap adapter with a fake runner."""
import os
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.models.enums import ScanStatus
from app.scanners.registry import AdapterRegistry
from app.services import scan_job_service
from tests.test_worker import (  # noqa: F401  (fixtures)
    SESSION_LOCK, _alive, approved_asset, events, make_mock_profile, make_worker, mock_job, mock_profile, queue_job,
)
from tests.test_worker_operational import SLEEPER, SleeperAdapter, live_worker

API = "/api/v1"


# --------------------------------------------------------------------------
# Outcomes
# --------------------------------------------------------------------------
@pytest.mark.parametrize("scenario,status,outcome", [
    ("success", ScanStatus.COMPLETED, "succeeded"),
    ("no_findings", ScanStatus.COMPLETED, "succeeded"),
    ("scanner_failure", ScanStatus.FAILED, "execution_failed"),
    ("timeout", ScanStatus.FAILED, "timed_out"),
    ("parse_failure", ScanStatus.FAILED, "parsing_failed"),
    ("invalid_output", ScanStatus.FAILED, "invalid_output"),
])
def test_every_terminal_job_records_what_happened(db, project_a, approved_asset, admin, scenario, status, outcome):
    job = queue_job(db, project_a, approved_asset, make_mock_profile(db, scenario), admin)
    make_worker(db).run_once(db)
    db.refresh(job)
    assert (job.status, job.outcome) == (status, outcome)


def test_zero_findings_success_and_failure_never_look_alike(db, project_a, approved_asset, admin):
    clean = queue_job(db, project_a, approved_asset, make_mock_profile(db, "no_findings"), admin)
    broken = queue_job(db, project_a, approved_asset, make_mock_profile(db, "scanner_failure"), admin)
    w = make_worker(db)
    w.run_once(db); w.run_once(db)
    db.refresh(clean); db.refresh(broken)
    assert clean.outcome == "succeeded" and clean.status is ScanStatus.COMPLETED
    assert broken.outcome == "execution_failed" and broken.status is ScanStatus.FAILED


def test_truncated_result_is_completed_as_partial(db, mock_job, monkeypatch):
    from app.scanners.mock import MockAdapter
    original = MockAdapter.run

    def truncated(self, job_id, target, config):
        r = original(self, job_id, target, config)
        r.metadata["results_truncated"] = True
        return r
    monkeypatch.setattr(MockAdapter, "run", truncated)
    make_worker(db).run_once(db)
    db.refresh(mock_job)
    assert mock_job.status is ScanStatus.COMPLETED and mock_job.outcome == "partial"
    done = events(db, mock_job.id, "execution.completed")[0]
    assert done.metadata_["partial_reasons"] == "results_truncated" and "PARTIAL" in done.detail


def test_partial_reasons_cover_every_cap():
    from app.workers.scan_worker import partial_result_reasons
    assert partial_result_reasons({}, {}) == []
    assert partial_result_reasons({"output_truncated": True, "alerts_truncated": True}, {"over_cap": 3}) == [
        "output_truncated", "alerts_truncated", "ingestion_cap_reached"]


def test_scope_rejection_is_its_own_outcome(client, db, mock_job, authorization, admin_headers):
    assert client.post(f"{API}/authorizations/{authorization.id}/revoke", json={"reason": "client withdrew consent"},
                       headers=admin_headers).status_code == 200
    make_worker(db).run_once(db)
    db.refresh(mock_job)
    assert (mock_job.status, mock_job.outcome) == (ScanStatus.FAILED, "scope_rejected")


def test_unreachable_target_is_not_a_clean_result(db, project_a, approved_asset, admin, monkeypatch):
    from sqlalchemy import select as sel
    from app.models.scan_profile import ScanProfile
    from app.scanners import registry
    from tests.test_nmap_adapter import FakeRunner
    no_host = ('<nmaprun version="7.95"><runstats><hosts up="0" down="0" total="0"/></runstats></nmaprun>')
    monkeypatch.setattr(registry.get("nmap-discovery"), "_runner", FakeRunner(stdout=no_host))
    profile = db.scalar(sel(ScanProfile).where(ScanProfile.key == "network-discovery"))
    job = queue_job(db, project_a, approved_asset, profile, admin)
    make_worker(db).run_once(db)
    db.refresh(job)
    assert (job.status, job.outcome) == (ScanStatus.FAILED, "target_unreachable")
    assert "Not recorded as a clean result" in job.error_message


def test_recovered_and_restarted_jobs_have_outcomes(db, mock_job):
    scan_job_service.claim_next_job(db, "worker-dead", lease_seconds=60)
    mock_job.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1); db.commit()
    recovered = scan_job_service.recover_expired_jobs(db); db.commit()
    assert recovered[0][0].outcome == "lease_expired"


def test_database_rejects_unknown_outcomes(db, mock_job):
    with pytest.raises(IntegrityError):
        db.execute(text("UPDATE scan_jobs SET outcome = 'great_success' WHERE id = :id"), {"id": mock_job.id})
        db.flush()
    db.rollback()


def test_api_exposes_outcome(client, db, mock_job, admin_headers):
    make_worker(db).run_once(db)
    body = client.get(f"{API}/scan-jobs/{mock_job.id}", headers=admin_headers).json()
    assert body["outcome"] == "succeeded" and body["status"] == "completed" and body["cancel_requested_at"] is None


# --------------------------------------------------------------------------
# Cancellation
# --------------------------------------------------------------------------
def test_cancelling_a_queued_job_records_the_outcome(client, mock_job, admin_headers):
    body = client.post(f"{API}/scan-jobs/{mock_job.id}/cancel", headers=admin_headers).json()
    assert body["status"] == "cancelled" and body["outcome"] == "cancelled"


def test_cancel_of_a_running_job_is_a_request(client, db, mock_job, admin, admin_headers, analyst_headers):
    scan_job_service.claim_next_job(db, "worker-x", lease_seconds=600)
    assert client.post(f"{API}/scan-jobs/{mock_job.id}/cancel", headers=analyst_headers).status_code in (403, 404)
    body = client.post(f"{API}/scan-jobs/{mock_job.id}/cancel", json={"reason": "wrong window"}, headers=admin_headers).json()
    assert body["status"] == "running" and body["cancel_requested_at"] is not None
    again = client.post(f"{API}/scan-jobs/{mock_job.id}/cancel", headers=admin_headers).json()
    assert again["cancel_requested_at"] == body["cancel_requested_at"]                 # idempotent
    assert len(events(db, mock_job.id, "scan_job.cancel_requested")) == 1
    assert scan_job_service.cancel_requested(db, mock_job.id) is True


def test_finished_jobs_cannot_be_cancelled(client, db, mock_job, admin_headers):
    make_worker(db).run_once(db)
    r = client.post(f"{API}/scan-jobs/{mock_job.id}/cancel", headers=admin_headers)
    assert r.status_code == 409


def test_cancel_requested_before_the_scanner_starts(db, mock_job, admin):
    w = make_worker(db, cancel_checker=lambda job_id: True)
    w.run_once(db)
    db.refresh(mock_job)
    assert (mock_job.status, mock_job.outcome) == (ScanStatus.CANCELLED, "cancelled")
    assert events(db, mock_job.id, "execution.started") == []                          # nothing executed
    assert "before the scanner started" in events(db, mock_job.id, "scan_job.cancelled")[0].detail


def test_cancel_while_running_stops_the_process_tree(db, mock_job, admin, tmp_path):
    """The user's request is seen at the next lease renewal; the scanner's
    whole process tree is stopped; the job ends CANCELLED with no results."""
    script, pidfile = tmp_path / "s.py", tmp_path / "g.pid"
    script.write_text(SLEEPER)
    reg = AdapterRegistry(); reg.register(SleeperAdapter(script, pidfile))
    mock_job.cancel_requested_by_id = admin.id; db.commit()
    asked = threading.Event()

    def checker(job_id):
        return asked.is_set()

    # D-12 (2026-12-07): the harness renewer shares the test Session with the worker's main thread, which uses it
    # without SESSION_LOCK (e.g. _record_result while the keeper is still alive). Two threads in one Session raised
    # IllegalStateChangeError about 1 run in 4 (known-limitations R1); the mechanism is reproduced deterministically
    # in test_d12_* below. Same pattern as tests/test_worker.py (lease renewal during a slow adapter): the renewer
    # touches the Session only while the main thread is provably idle inside adapter.run() (the scanner's process is
    # up and no cancel has been requested yet); otherwise it answers without the Session. The keeper renews and then
    # checks for cancellation in ONE thread, so the main thread cannot leave adapter.run() during a renewal.
    def renewer(job_id):
        def renew() -> bool:
            if not pidfile.exists() or asked.is_set():
                return True
            with SESSION_LOCK:
                return scan_job_service.renew_lease(db, job_id, "worker-test", lease_seconds=120)
        return renew

    w = make_worker(db, registry=reg, heartbeat_seconds=0.2, lease_seconds=120, cancel_checker=checker,
                    lease_renewer=renewer)

    def request_when_running():
        deadline = time.monotonic() + 20
        while not pidfile.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        asked.set()                                                                     # the user clicks Cancel
    threading.Thread(target=request_when_running, daemon=True).start()
    t0 = time.monotonic()
    job = w.run_once(db)
    elapsed = time.monotonic() - t0
    db.refresh(job)
    grandchild = int(pidfile.read_text())
    try:
        assert elapsed < 30
        assert (job.status, job.outcome) == (ScanStatus.CANCELLED, "cancelled")
        assert job.cancelled_by_id == admin.id and job.lease_expires_at is None
        assert "Cancelled by user while running" in job.error_message
        ev = events(db, job.id, "scan_job.cancelled")
        assert len(ev) == 1 and ev[0].outcome == "success"
        assert events(db, job.id, "execution.completed") == []
        deadline = time.monotonic() + 5
        while _alive(grandchild) and time.monotonic() < deadline:
            time.sleep(0.2)
        assert not _alive(grandchild), "the scanner's child survived the cancellation"
    finally:
        if _alive(grandchild):
            os.kill(grandchild, 9)


def test_d12_a_second_thread_in_the_shared_session_during_commit_fails_deterministically(db, mock_job):
    """D-12 root cause, reproduced deterministically: the old harness renewer used the test Session from the keeper
    thread while the worker's main thread was inside a Session operation (commit). SQLAlchemy refuses the overlapping
    state change; this is the IllegalStateChangeError seen in the flaky runs. Not an application path: the
    production renewer and cancel checker open their own sessions."""
    from sqlalchemy import event
    from sqlalchemy.exc import IllegalStateChangeError, InvalidRequestError
    errors: list[BaseException] = []

    def keeper_renews_now(session):
        def go():
            try:
                with SESSION_LOCK:                                  # the old renewer's lock; the main thread holds none
                    scan_job_service.renew_lease(db, mock_job.id, "worker-test", lease_seconds=60)
            except BaseException as exc:  # noqa: BLE001 - recorded for the assertion
                errors.append(exc)
        t = threading.Thread(target=go)
        t.start()
        t.join(10)

    event.listen(db, "before_commit", keeper_renews_now, once=True)
    db.commit()                                                     # main thread, as in _record_result
    assert errors, "the overlapping use of one Session was not detected"
    assert isinstance(errors[0], (IllegalStateChangeError, InvalidRequestError)), repr(errors[0])


def test_d12_the_production_renewer_never_shares_the_worker_session():
    """The production defaults open a session per renewal and per cancel check (no shared Session)."""
    import inspect
    from app.workers import scan_worker
    src = inspect.getsource(scan_worker)
    for name in ("_default_lease_renewer", "_default_cancel_checker"):
        body = inspect.getsource(getattr(scan_worker.ScanWorker, name))
        assert "rls.worker_session(SessionLocal)" in body, name             # a new session per call
    assert "with keeper:" in src


def test_shutdown_interrupt_is_not_reported_as_user_cancel(db, mock_job, started_workers, tmp_path):
    script, pidfile = tmp_path / "s.py", tmp_path / "g.pid"
    script.write_text(SLEEPER)
    reg = AdapterRegistry(); reg.register(SleeperAdapter(script, pidfile))
    w = live_worker(db, registry=reg); started_workers.append(w)
    w.start()

    def sigterm():
        deadline = time.monotonic() + 20
        while not pidfile.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        w.request_shutdown("SIGTERM")
    threading.Thread(target=sigterm, daemon=True).start()
    job = w.run_once(db)
    w.finish()
    db.refresh(job)
    grandchild = int(pidfile.read_text())
    try:
        assert (job.status, job.outcome) == (ScanStatus.FAILED, "interrupted")
    finally:
        if _alive(grandchild):
            os.kill(grandchild, 9)


@pytest.fixture
def started_workers():
    workers = []
    yield workers
    for w in workers:
        if w._heartbeat is not None:
            w._heartbeat.stop(timeout=1)
