"""Operational readiness: worker liveness, graceful shutdown, strict job
ownership, bounded recovery and the offline OpenAPI lifecycle.

Everything runs against the guarded test database. Nothing starts a real
scanner: the shutdown tests use the Python interpreter as an allowlisted
"scanner" that sleeps, and the end-to-end test uses the offline
openapi-checks adapter with sockets disabled.
"""
from __future__ import annotations

import json
import os
import signal
import socket
import sys
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.orm import Session

from app.models.audit_event import AuditEvent
from app.models.enums import AssetType, ScanModule, ScanStatus, ScopeDecision, UserRole
from app.models.finding import Finding
from app.models.scan_job import ScanJob
from app.models.worker_instance import WorkerInstance
from app.scanners.base import AdapterCapabilities, ScannerAdapter
from app.scanners.registry import AdapterRegistry
from app.scanners.schemas import ExecutionMode, RawOutput
from app.schemas.scope import ScopeEntryCreate
from app.services import scan_job_service, scope_service, worker_registry_service as registry_service
from app.services.worker_registry_service import WorkerIdInUse
from app.workers import cancellation, healthcheck
from app.workers.execution import ExecutableAllowlist, ExecutionLimits, ProcessRunner
from app.workers.scan_worker import ScanWorker, install_signal_handlers, new_worker_id
from tests.test_worker import (  # noqa: F401  (fixtures)
    PY, _alive, approved_asset, events, make_mock_profile, make_worker, mock_job, mock_profile, queue_job,
)

API = "/api/v1"
STATUS = f"{API}/workers/status"


def live_worker(db, worker_id="worker-live", **kw) -> ScanWorker:
    """A worker bound to the test transaction for jobs *and* liveness."""
    w = make_worker(db, worker_id, **kw)
    w._shared_session = db
    w._liveness_factory = lambda: db
    w.session_factory = lambda: db
    return w


def row(db, worker_id) -> WorkerInstance:
    return db.scalar(select(WorkerInstance).where(WorkerInstance.worker_id == worker_id)
                     .execution_options(populate_existing=True))


def age(db, worker_id, seconds):
    """Move a worker's last heartbeat `seconds` into the past (DB clock)."""
    db.execute(update(WorkerInstance).where(WorkerInstance.worker_id == worker_id)
               .values(last_heartbeat_at=text(f"now() - interval '{int(seconds)} seconds'")))
    db.commit()


@pytest.fixture
def started():
    workers = []
    yield workers
    for w in workers:  # never leave a heartbeat thread behind
        if w._heartbeat is not None:
            w._heartbeat.stop(timeout=1)


# ==========================================================================
# Registration and heartbeat
# ==========================================================================
def test_registration_creates_a_healthy_row_without_host_data(db, started, tmp_path):
    w = live_worker(db, health_file=str(tmp_path / "w.health")); started.append(w)
    w.start()
    r = row(db, "worker-live")
    assert r.state == "healthy" and r.instance_id == w.instance_id and r.stopped_at is None
    assert r.version and r.jobs_processed == 0
    reg = [e for e in db.scalars(select(AuditEvent).where(AuditEvent.event_type == "worker.registered"))]
    assert reg and reg[-1].worker_id == "worker-live" and reg[-1].metadata_["took_over"] is False
    # No hostname, address or path is recorded anywhere in the row.
    values = " ".join(str(getattr(r, c.key)) for c in WorkerInstance.__table__.columns)
    assert socket.gethostname() not in values and str(tmp_path) not in values
    assert json.loads((tmp_path / "w.health").read_text())["state"] == "healthy"


def test_default_worker_id_is_random_and_host_independent():
    ids = {new_worker_id() for _ in range(50)}
    assert len(ids) == 50 and all(i.startswith("worker-") and socket.gethostname() not in i for i in ids)
    with pytest.raises(ValueError):
        ScanWorker("bad id; rm -rf /", session_factory=lambda: None, lease_seconds=120, heartbeat_seconds=30)


def test_heartbeat_updates_timestamp_state_and_current_job(db, started, mock_job, tmp_path):
    w = live_worker(db, health_file=str(tmp_path / "h")); started.append(w)
    w.start()
    age(db, w.worker_id, 60)
    before = row(db, w.worker_id).last_heartbeat_at
    w._current_job_id = mock_job.id
    w.beat()
    after = row(db, w.worker_id)
    assert after.last_heartbeat_at > before and after.current_job_id == mock_job.id and after.state == "healthy"


def test_heartbeat_thread_beats_on_its_own(db):
    calls = []
    from app.workers.heartbeat import WorkerHeartbeat
    hb = WorkerHeartbeat(lambda: calls.append(1), interval_seconds=0.05).start()
    time.sleep(0.4)
    hb.stop()
    assert len(calls) >= 3 and not hb.running

    def broken():
        raise RuntimeError("db down")
    hb = WorkerHeartbeat(broken, interval_seconds=0.05).start()
    time.sleep(0.3)
    assert hb.running and hb.failures >= 2   # survives errors
    hb.stop()


def test_stale_threshold_must_exceed_two_heartbeats(db):
    w = live_worker(db, heartbeat_seconds=30, stale_seconds=60)
    with pytest.raises(ValueError):
        w.start()


# ==========================================================================
# Healthy / stale / unavailable detection
# ==========================================================================
def test_status_is_unavailable_without_workers(db):
    s = registry_service.status_summary(db, stale_seconds=90)
    assert s.status == "unavailable" and s.healthy_workers == 0 and s.last_heartbeat_at is None


def test_healthy_then_stale_then_stopped(db, started):
    w = live_worker(db); started.append(w)
    w.start()
    assert registry_service.status_summary(db, stale_seconds=90).status == "operational"
    age(db, w.worker_id, 120)       # abrupt termination: no more beats
    s = registry_service.status_summary(db, stale_seconds=90)
    assert s.status == "stale" and s.stale_workers == 1 and s.healthy_workers == 0
    w.beat()                        # it was only frozen: a beat repairs it
    assert registry_service.status_summary(db, stale_seconds=90).status == "operational"
    w.request_shutdown("test"); w.finish()
    s = registry_service.status_summary(db, stale_seconds=90)
    assert s.status == "unavailable" and s.stale_workers == 0   # clean stop is not "stale"


def test_another_worker_persists_stale_with_audit(db, started):
    dead, alive = live_worker(db, "worker-dead"), live_worker(db, "worker-alive")
    started += [dead, alive]
    dead.start(); alive.start()
    age(db, "worker-dead", 300)
    assert alive.detect_stale_workers() == ["worker-dead"]
    assert row(db, "worker-dead").state == "stale" and row(db, "worker-alive").state == "healthy"
    ev = db.scalars(select(AuditEvent).where(AuditEvent.event_type == "worker.stale_detected")).all()
    assert ev[-1].metadata_["stale_worker_id"] == "worker-dead" and ev[-1].worker_id == "worker-alive"
    assert alive.detect_stale_workers() == []   # bounded: nothing to do twice


def test_old_stopped_rows_are_pruned_at_registration(db, started):
    old = WorkerInstance(worker_id="worker-ancient", instance_id=uuid.uuid4(), state="stopped")
    db.add(old); db.commit()
    age(db, "worker-ancient", 30 * 86400)
    w = live_worker(db); started.append(w)
    w.start()
    assert row(db, "worker-ancient") is None


# ==========================================================================
# Duplicate registration
# ==========================================================================
def test_duplicate_live_id_is_refused_without_touching_the_row(db, started):
    first = live_worker(db, "worker-dup"); started.append(first)
    first.start()
    second = live_worker(db, "worker-dup")
    with pytest.raises(WorkerIdInUse):
        second.start()
    assert row(db, "worker-dup").instance_id == first.instance_id
    assert row(db, "worker-dup").state == "healthy"


def test_takeover_of_a_stale_id_fails_its_orphaned_jobs(db, started, mock_job):
    first = live_worker(db, "worker-same"); started.append(first)
    first.start()
    scan_job_service.claim_next_job(db, "worker-same", lease_seconds=600)   # then the process dies
    age(db, "worker-same", 300)
    second = live_worker(db, "worker-same"); started.append(second)
    second.start()
    db.refresh(mock_job)
    assert mock_job.status is ScanStatus.FAILED and "worker restarted" in mock_job.error_message
    assert events(db, mock_job.id, "worker.recovery")[-1].metadata_["reason"] == "worker_restarted"
    assert row(db, "worker-same").instance_id == second.instance_id
    first.beat()                    # the old process (if it ever wakes) is locked out
    assert first.registration_lost and first.stopping


# ==========================================================================
# Graceful shutdown and signals
# ==========================================================================
def test_idle_shutdown_goes_stopped_and_removes_health_file(db, started, tmp_path):
    hf = tmp_path / "w.health"
    w = live_worker(db, health_file=str(hf)); started.append(w)
    w.start()
    assert hf.exists()
    w.request_shutdown("SIGTERM")
    assert w.run_once(db) is None          # no new claims once shutting down
    w.finish()
    r = row(db, w.worker_id)
    assert r.state == "stopped" and r.stopped_at is not None and not hf.exists()
    stop = db.scalars(select(AuditEvent).where(AuditEvent.event_type == "worker.stopped")).all()[-1]
    assert stop.metadata_["reason"] == "SIGTERM"


def test_shutdown_requested_does_not_claim_queued_jobs(db, mock_job, started):
    w = live_worker(db); started.append(w)
    w.start(); w.request_shutdown("SIGINT")
    assert w.run_once(db) is None
    db.refresh(mock_job)
    assert mock_job.status is ScanStatus.QUEUED


@pytest.mark.parametrize("signame", ["SIGINT", "SIGTERM"])
def test_signal_handlers_request_graceful_shutdown(db, signame):
    w = live_worker(db)
    sig = getattr(signal, signame)
    previous = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        assert sig in install_signal_handlers(w)
        signal.raise_signal(sig)
        deadline = time.monotonic() + 2
        while not w.stopping and time.monotonic() < deadline:
            time.sleep(0.01)
        assert w.stopping and w.shutdown_reason == signame and w.state == "shutting_down"
    finally:
        for s, h in previous.items():
            signal.signal(s, h)


SLEEPER = """import pathlib, subprocess, sys, time
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
pathlib.Path(sys.argv[1]).write_text(str(child.pid))
time.sleep(120)
"""


class SleeperAdapter(ScannerAdapter):
    """A real subprocess tree that never finishes on its own: the only way
    out is the worker's shutdown path (or the 60 s runner timeout)."""
    capabilities = AdapterCapabilities(
        scanner_id="mock", display_name="Sleeper (test)", module=ScanModule.WEB,
        asset_types=frozenset(AssetType), execution_mode=ExecutionMode.SUBPROCESS, implemented=True,
    )

    def __init__(self, script, pidfile):
        self.script, self.pidfile = str(script), str(pidfile)
        self.runner = ProcessRunner(ExecutableAllowlist({PY: sys.executable}))

    def validate_config(self, config):
        return dict(config)

    def check_target(self, target):
        return None

    def execute(self, request):
        res = self.runner.run(PY, [self.script, self.pidfile], limits=ExecutionLimits(
            timeout_seconds=60, stdout_limit_bytes=4096, stderr_limit_bytes=4096, grace_seconds=2))
        return RawOutput(format="text", content=res.stdout)

    def parse(self, raw, request):
        return []


def test_shutdown_during_execution_stops_tree_and_fails_job_safely(db, mock_job, started, tmp_path):
    script, pidfile = tmp_path / "sleeper.py", tmp_path / "grandchild.pid"
    script.write_text(SLEEPER)
    reg = AdapterRegistry(); reg.register(SleeperAdapter(script, pidfile))
    w = live_worker(db, registry=reg); started.append(w)
    w.start()

    def sigterm_when_running():
        deadline = time.monotonic() + 20
        while not pidfile.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        w.request_shutdown("SIGTERM")      # exactly what the signal handler does
    threading.Thread(target=sigterm_when_running, daemon=True).start()

    t0 = time.monotonic()
    job = w.run_once(db)
    elapsed = time.monotonic() - t0
    w.finish()
    db.refresh(job)
    grandchild = int(pidfile.read_text())
    try:
        assert elapsed < 30, "shutdown did not interrupt the scanner"
        assert job.status is ScanStatus.FAILED and job.lease_expires_at is None
        assert job.error_message.startswith("execution interrupted: worker shutdown (SIGTERM)")
        ev = events(db, job.id, "execution.interrupted")
        assert len(ev) == 1 and ev[0].metadata_["error_category"] == "execution_interrupted"
        assert events(db, job.id, "execution.completed") == []
        deadline = time.monotonic() + 5
        while _alive(grandchild) and time.monotonic() < deadline:
            time.sleep(0.2)
        assert not _alive(grandchild), "the scanner's child survived the shutdown"
        assert row(db, w.worker_id).state == "stopped"
    finally:
        if _alive(grandchild):
            os.kill(grandchild, 9)


def test_runner_cancellation_raises_and_kills_tree(tmp_path):
    script, pidfile = tmp_path / "s.py", tmp_path / "g.pid"
    script.write_text(SLEEPER)
    runner = ProcessRunner(ExecutableAllowlist({PY: sys.executable}))
    token = cancellation.CancelToken()
    threading.Timer(1.5, token.cancel, args=("worker shutdown (SIGINT)",)).start()
    from app.scanners.errors import ExecutionInterrupted
    with cancellation.active(token), pytest.raises(ExecutionInterrupted) as exc:
        runner.run(PY, [str(script), str(pidfile)], limits=ExecutionLimits(
            timeout_seconds=60, stdout_limit_bytes=4096, stderr_limit_bytes=4096, grace_seconds=2))
    assert "SIGINT" in exc.value.detail
    pid = int(pidfile.read_text())
    deadline = time.monotonic() + 5
    while _alive(pid) and time.monotonic() < deadline:
        time.sleep(0.2)
    try:
        assert not _alive(pid)
    finally:
        if _alive(pid):
            os.kill(pid, 9)


def test_tokens_are_per_context():
    a = cancellation.CancelToken()
    with cancellation.active(a):
        assert cancellation.current_token() is a
        seen = []
        t = threading.Thread(target=lambda: seen.append(cancellation.current_token()))
        t.start(); t.join()
        assert seen == [None]     # another thread never sees this job's token
    assert cancellation.current_token() is None


def test_healthcheck_file_contract(tmp_path):
    f = tmp_path / "h"
    assert healthcheck.check(str(f), 90) == (False, "missing")
    f.write_text(json.dumps({"state": "healthy", "ts": time.time()}))
    assert healthcheck.check(str(f), 90) == (True, "ok")
    assert healthcheck.check(str(f), 90, now=time.time() + 200) == (False, "stale")
    f.write_text(json.dumps({"state": "stopped", "ts": time.time()}))
    assert healthcheck.check(str(f), 90) == (False, "not-running")
    f.write_text("{garbage")
    assert healthcheck.check(str(f), 90) == (False, "missing")


# ==========================================================================
# Strict ownership
# ==========================================================================
def test_expired_lease_is_rejected_everywhere(db, mock_job):
    scan_job_service.claim_next_job(db, "worker-x", lease_seconds=600)
    mock_job.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1); db.commit()
    assert scan_job_service.renew_lease(db, mock_job.id, "worker-x") is False
    assert scan_job_service.lock_owned_job(db, mock_job.id, "worker-x") is None
    assert scan_job_service.finish_owned_job(db, mock_job.id, "worker-x", ScanStatus.COMPLETED) is False
    db.refresh(mock_job)
    assert mock_job.status is ScanStatus.RUNNING    # left for recovery, not completed by the loser


def test_wrong_worker_cancelled_or_reassigned_job_is_rejected(db, mock_job, admin):
    scan_job_service.claim_next_job(db, "worker-x", lease_seconds=600)
    assert scan_job_service.finish_owned_job(db, mock_job.id, "worker-y", ScanStatus.FAILED, error_message="x") is False
    mock_job.worker_id = "worker-y"; db.commit()           # reassigned
    assert scan_job_service.finish_owned_job(db, mock_job.id, "worker-x", ScanStatus.COMPLETED) is False
    scan_job_service.transition(db, mock_job, ScanStatus.CANCELLED, actor=admin)
    assert scan_job_service.finish_owned_job(db, mock_job.id, "worker-y", ScanStatus.COMPLETED) is False
    db.refresh(mock_job)
    assert mock_job.status is ScanStatus.CANCELLED
    with pytest.raises(ValueError):                    # a worker never moves a job back to queued
        scan_job_service.finish_owned_job(db, mock_job.id, "worker-y", ScanStatus.QUEUED)


def test_owner_finishes_and_releases_its_lease(db, mock_job):
    scan_job_service.claim_next_job(db, "worker-x", lease_seconds=600)
    assert scan_job_service.finish_owned_job(db, mock_job.id, "worker-x", ScanStatus.FAILED, error_message="boom")
    db.commit(); db.refresh(mock_job)
    assert mock_job.status is ScanStatus.FAILED and mock_job.lease_expires_at is None and mock_job.error_message == "boom"
    assert scan_job_service.renew_lease(db, mock_job.id, "worker-x") is False


def test_lease_expiring_during_ingestion_discards_everything(db, mock_job, monkeypatch):
    from app.services import finding_service
    original = finding_service.ingest_result

    def ingest_then_expire(session, job, result):
        stats = original(session, job, result)
        session.execute(update(ScanJob).where(ScanJob.id == job.id)
                        .values(lease_expires_at=datetime.now(UTC) - timedelta(seconds=1)))
        return stats
    monkeypatch.setattr(finding_service, "ingest_result", ingest_then_expire)
    w = make_worker(db)
    job = w.run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.RUNNING                 # not completed by a worker without a lease
    assert events(db, job.id, "execution.completed") == [] and events(db, job.id, "findings.ingested") == []
    assert "ownership lost before completion" in events(db, job.id, "worker.lease_lost")[-1].detail


def test_lost_worker_cannot_fail_the_job_either(db, mock_job, monkeypatch):
    w = make_worker(db)
    job = scan_job_service.claim_next_job(db, w.worker_id, lease_seconds=120)
    job.worker_id = "worker-other"; db.commit()
    with pytest.raises(RuntimeError):
        w.process_job(db, job)        # not ours: refuses to start
    job.worker_id = w.worker_id; db.commit()
    db.execute(update(ScanJob).where(ScanJob.id == job.id).values(worker_id="worker-other")); db.commit()
    assert w._fail(db, job, "scan_job.failed", "would overwrite", "failure") is False
    db.refresh(job)
    assert job.status is ScanStatus.RUNNING and job.worker_id == "worker-other"


# ==========================================================================
# Recovery
# ==========================================================================
def test_recovery_only_touches_expired_leases_and_is_bounded(db, project_a, approved_asset, mock_profile, admin):
    jobs = [queue_job(db, project_a, approved_asset, mock_profile, admin) for _ in range(3)]
    for _ in jobs:
        scan_job_service.claim_next_job(db, "worker-dead", lease_seconds=600)
    for j in jobs[:2]:
        j.lease_expires_at = datetime.now(UTC) - timedelta(seconds=5)
    db.commit()
    first = scan_job_service.recover_expired_jobs(db, limit=1); db.commit()
    second = scan_job_service.recover_expired_jobs(db, limit=1); db.commit()
    third = scan_job_service.recover_expired_jobs(db, limit=1); db.commit()
    assert len(first) == 1 and len(second) == 1 and third == []
    for j in jobs:
        db.refresh(j)
    assert [j.status for j in jobs] == [ScanStatus.FAILED, ScanStatus.FAILED, ScanStatus.RUNNING]
    assert all(prev == "worker-dead" for _, prev in first + second)


def test_worker_recovers_after_previous_unexpected_termination(db, mock_job, started):
    scan_job_service.claim_next_job(db, "worker-crashed", lease_seconds=600)
    mock_job.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1); db.commit()
    w = live_worker(db, "worker-new"); started.append(w)
    w.start()                       # startup recovery
    db.refresh(mock_job)
    assert mock_job.status is ScanStatus.FAILED
    ev = events(db, mock_job.id, "worker.recovery")[-1]
    assert ev.metadata_ == {"dead_worker_id": "worker-crashed", "reason": "lease_expired"}
    assert w.run_once(db) is None   # never retried automatically


# ==========================================================================
# Concurrency: real connections, committed rows
# ==========================================================================
@pytest.fixture
def committed_jobs(test_engine):
    """Three queued jobs committed for real, so separate connections (one
    per simulated worker) see them. Removed afterwards."""
    from app.models.client import Client
    from app.models.project import Project
    from app.models.asset import Asset
    from app.models.scan_profile import ScanProfile
    from app.models.user import User
    from app.schemas.authorization import AuthorizationCreate
    from app.schemas.scan_job import ScanJobCreate
    from app.services import auth_service, authorization_service, scan_profile_service
    from tests.conftest import STRONG_PASSWORD, authorization_body

    tag = uuid.uuid4().hex[:8]
    s = Session(bind=test_engine, expire_on_commit=False)
    ids = {}
    try:
        # ids are recorded as soon as each row exists, so a failure part-way
        # through setup is still cleaned up (2026-11-19: a setup error left
        # committed rows behind in the test database).
        admin = auth_service.register_user(s, organization_id=auth_service.default_organization_id(s), email=f"conc-{tag}@example.com", full_name="Conc Admin",
                                           password=STRONG_PASSWORD, role=UserRole.ADMIN)
        ids = {"user": admin.id, "client": None, "project": None, "profile": None, "jobs": []}
        c = Client(name=f"Concurrency {tag}", created_by_id=admin.id); s.add(c); s.flush()
        p = Project(client_id=c.id, name=f"Concurrency {tag}", created_by_id=admin.id); s.add(p); s.commit()
        ids.update(client=c.id, project=p.id)
        a = Asset(project_id=p.id, name="conc", asset_type=AssetType.DOMAIN, target=f"conc-{tag}.example.com")
        s.add(a); s.commit()
        auth = authorization_service.create_authorization(s, p.id, AuthorizationCreate(**authorization_body()), admin)
        scope_service.add_scope_entry(s, auth.id, ScopeEntryCreate(asset_id=a.id, decision=ScopeDecision.INCLUDED), admin)
        scope_service.approve_scope(s, auth.id, admin)
        prof = scan_profile_service.create_profile(s, key=f"mock-conc-{tag}", name="conc", module=ScanModule.WEB,
                                                   scanner_adapter="mock", config={"scenario": "success"}, allow_synthetic=True)
        ids["profile"] = prof.id
        for _ in range(3):
            ids["jobs"].append(scan_job_service.create_scan_job(s, p.id, ScanJobCreate(asset_id=a.id, profile_id=prof.id), admin).id)
        yield ids
    finally:
        s.rollback()
        if ids:
            # Test-only cleanup of committed rows: audit_events is append-only
            # (trigger); the superuser maintenance escape is the only way out.
            s.execute(text("SET LOCAL app.audit_maintenance = 'on'"))
            s.execute(delete(AuditEvent).where((AuditEvent.project_id == ids["project"]) | (AuditEvent.actor_id == ids["user"])
                                               | AuditEvent.scan_job_id.in_(ids["jobs"])))
            if ids["client"]:
                s.execute(delete(Client).where(Client.id == ids["client"]))   # cascades project, assets, jobs
            if ids["profile"]:
                s.execute(delete(ScanProfile).where(ScanProfile.id == ids["profile"]))
            s.execute(delete(AuditEvent).where(AuditEvent.actor_id == ids["user"]))
            s.execute(delete(User).where(User.id == ids["user"]))
            s.commit()
        s.close()


def test_concurrent_claims_never_hand_out_a_job_twice(test_engine, committed_jobs):
    claimed: dict[str, list] = {}
    barrier = threading.Barrier(4)
    errors = []

    def worker(name):
        try:
            with Session(bind=test_engine, expire_on_commit=False) as s:
                barrier.wait()
                mine = []
                while (job := scan_job_service.claim_next_job(s, name, lease_seconds=60)) is not None:
                    if job.id in committed_jobs["jobs"]:
                        mine.append(job.id)
                claimed[name] = mine
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
    threads = [threading.Thread(target=worker, args=(f"worker-c{i}",)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors
    all_claims = [j for js in claimed.values() for j in js]
    assert sorted(all_claims) == sorted(committed_jobs["jobs"]) and len(set(all_claims)) == 3


def test_recovery_cannot_take_a_job_its_owner_has_locked(test_engine, committed_jobs):
    job_id = committed_jobs["jobs"][0]
    with Session(bind=test_engine, expire_on_commit=False) as owner, Session(bind=test_engine) as other:
        owner.execute(update(ScanJob).where(ScanJob.id == job_id).values(
            status=ScanStatus.RUNNING, worker_id="worker-owner", started_at=datetime.now(UTC),
            lease_expires_at=datetime.now(UTC) + timedelta(seconds=2)))
        owner.commit()
        assert scan_job_service.lock_owned_job(owner, job_id, "worker-owner") is not None   # finalising...
        time.sleep(2.5)                                                 # the committed lease lapses under the lock
        assert scan_job_service.recover_expired_jobs(other) == []       # SKIP LOCKED: not stolen
        other.rollback()
        owner.rollback()                                                # owner gives up (lease gone)
        recovered = scan_job_service.recover_expired_jobs(other); other.commit()
        assert [j.id for j, _ in recovered] == [job_id]


def test_two_workers_finishing_the_same_job_only_one_wins(test_engine, committed_jobs):
    job_id = committed_jobs["jobs"][1]
    with Session(bind=test_engine) as setup:
        setup.execute(update(ScanJob).where(ScanJob.id == job_id).values(
            status=ScanStatus.RUNNING, worker_id="worker-a", started_at=datetime.now(UTC),
            lease_expires_at=datetime.now(UTC) + timedelta(seconds=600)))
        setup.commit()
    results = []
    barrier = threading.Barrier(2)

    def finish(status):
        with Session(bind=test_engine) as s:
            barrier.wait()
            results.append((status, scan_job_service.finish_owned_job(s, job_id, "worker-a", status, error_message="x")))
            s.commit()
    # Same owner, two racing finalisations (e.g. a duplicate thread): the
    # conditional UPDATE lets exactly one through.
    ts = [threading.Thread(target=finish, args=(st,)) for st in (ScanStatus.COMPLETED, ScanStatus.FAILED)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    winners = [st for st, ok in results if ok]
    assert len(results) == 2 and len(winners) == 1
    with Session(bind=test_engine) as s:
        assert s.get(ScanJob, job_id).status is winners[0]
        assert scan_job_service.finish_owned_job(s, job_id, "worker-b", ScanStatus.FAILED) is False


# ==========================================================================
# API: permissions and safe content
# ==========================================================================
SUMMARY_KEYS = {"status", "any_healthy", "healthy_workers", "starting_workers", "shutting_down_workers",
                "stale_workers", "any_stale", "last_heartbeat_at", "stale_after_seconds", "checked_at",
                "message", "workers"}


def test_status_requires_authentication(client):
    assert client.get(STATUS).status_code == 401


def test_status_for_each_role_and_only_super_admins_see_workers(db, client, started, admin_headers, analyst_headers,
                                                                viewer_headers, super_admin_headers):
    body = client.get(STATUS, headers=viewer_headers).json()
    assert body["status"] == "unavailable" and body["message"].startswith("No background worker is currently available")
    w = live_worker(db, "worker-api"); started.append(w)
    w.start()
    # Organisation admins, analysts and viewers see the aggregate only; per-worker
    # detail is shared platform infrastructure (super admin, 2026-11-23).
    for headers in (admin_headers, analyst_headers, viewer_headers):
        body = client.get(STATUS, headers=headers).json()
        assert set(body) == SUMMARY_KEYS and body["workers"] is None
        assert body["status"] == "operational" and body["any_healthy"] and body["message"] == "Background worker operational."
    admin_body = client.get(STATUS, headers=super_admin_headers).json()
    assert [x["worker_id"] for x in admin_body["workers"]] == ["worker-api"]
    assert set(admin_body["workers"][0]) == {"worker_id", "state", "started_at", "last_heartbeat_at", "stopped_at",
                                             "current_job_id", "jobs_processed"}
    raw = json.dumps(admin_body)
    for forbidden in (socket.gethostname(), "postgresql", "instance_id", "password", "/tmp", "\\\\"):
        assert forbidden not in raw
    age(db, "worker-api", 400)
    stale = client.get(STATUS, headers=analyst_headers).json()
    assert stale["status"] == "stale" and stale["any_stale"] and stale["message"].startswith("Worker heartbeat is stale")


def test_status_is_read_only(client, admin_headers):
    for method in ("post", "put", "patch", "delete"):
        assert getattr(client, method)(STATUS, headers=admin_headers).status_code == 405


# ==========================================================================
# Offline OpenAPI job: the complete lifecycle on the real worker path
# ==========================================================================
OFFLINE_SPEC = """openapi: 3.0.3
info: {title: Lab Billing, version: "1"}
servers: [{url: "http://api.lab.example"}]
paths:
  /invoices:
    get:
      responses: {"200": {description: ok}}
    delete:
      deprecated: true
      responses: {"204": {description: gone}}
"""


def test_offline_openapi_job_full_lifecycle(client, db, admin_headers, analyst_headers, started, monkeypatch, tmp_path):
    from tests.test_e2e_workflow import _ok
    from tests.conftest import authorization_body
    c = _ok(client.post(f"{API}/clients", json={"name": f"Offline {uuid.uuid4().hex[:6]}"}, headers=admin_headers), 201)
    p = _ok(client.post(f"{API}/clients/{c['id']}/projects", json={"name": "Offline API"}, headers=admin_headers), 201)
    for u in _ok(client.get(f"{API}/users", headers=admin_headers)):
        if u["role"] != "admin":
            _ok(client.post(f"{API}/projects/{p['id']}/members", json={"user_id": u["id"], "role": u["role"]}, headers=admin_headers), 201)
    api = _ok(client.post(f"{API}/projects/{p['id']}/assets", json={"name": "Lab API", "asset_type": "api",
                                                                     "target": "https://api.lab.example"}, headers=admin_headers), 201)
    _ok(client.post(f"{API}/assets/{api['id']}/specifications",
                    json={"content": OFFLINE_SPEC, "format": "yaml", "acknowledged": True}, headers=analyst_headers), 201)
    auth = _ok(client.post(f"{API}/projects/{p['id']}/authorizations", json=authorization_body(), headers=admin_headers), 201)
    _ok(client.post(f"{API}/authorizations/{auth['id']}/scope", json={"asset_id": api["id"], "decision": "included"}, headers=admin_headers), 201)
    _ok(client.post(f"{API}/authorizations/{auth['id']}/approve", headers=admin_headers), 201)
    profile = next(x for x in _ok(client.get(f"{API}/scan-profiles", headers=admin_headers)) if x["key"] == "api-openapi-checks")
    job = _ok(client.post(f"{API}/projects/{p['id']}/scan-jobs", json={"asset_id": api["id"], "profile_id": profile["id"]},
                          headers=analyst_headers), 201)
    assert job["status"] == "queued"

    def no_network(*a, **k):
        raise AssertionError("network access attempted")
    for target, name in ((socket.socket, "connect"), (socket, "create_connection"), (socket, "getaddrinfo")):
        monkeypatch.setattr(target, name, no_network)

    # The real adapter and the real worker path. Only the document loader is
    # bound to the test transaction: the default one opens its own session,
    # which cannot see rows of this (rolled-back) transaction.
    from app.scanners.api.openapi_checks import OpenApiChecksAdapter
    from app.services.openapi_service import current_specification

    def loader(asset_id):
        spec = current_specification(db, asset_id)
        return None if spec is None else {"version": spec.version, "content_sha256": spec.content_sha256, "content": spec.content}
    reg = AdapterRegistry(); reg.register(OpenApiChecksAdapter(loader=loader))
    w = live_worker(db, "worker-offline", registry=reg, health_file=str(tmp_path / "health")); started.append(w)
    outcome = w.run_lifecycle_once()          # register -> recover -> claim -> run -> ingest -> stop
    assert outcome == (uuid.UUID(job["id"]), "completed")

    done = _ok(client.get(f"{API}/scan-jobs/{job['id']}", headers=analyst_headers))
    assert done["status"] == "completed" and done["worker_id"] == "worker-offline"
    row_job = db.get(ScanJob, uuid.UUID(job["id"]))
    assert row_job.lease_expires_at is None and row_job.finished_at is not None
    findings = db.scalars(select(Finding).where(Finding.asset_id == uuid.UUID(api["id"]))).all()
    assert findings and all(f.scanner == "openapi-checks" for f in findings)
    chain = [e.event_type for e in events(db, row_job.id)]
    for expected in ("scan_job.queued", "scan_job.claimed", "authorization.revalidated", "execution.started",
                     "findings.ingested", "execution.completed"):
        assert expected in chain, expected
    assert chain.index("execution.started") < chain.index("findings.ingested") < chain.index("execution.completed")
    reg = row(db, "worker-offline")
    assert reg.state == "stopped" and reg.jobs_processed == 1 and reg.current_job_id is None
    assert not (tmp_path / "health").exists()
    listed = _ok(client.get(f"{API}/findings", params={"project_id": p["id"]}, headers=analyst_headers))
    assert len(listed["items"] if isinstance(listed, dict) else listed) == len(findings)
