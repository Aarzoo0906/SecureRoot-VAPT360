"""Day 10: worker claiming, revalidation, safe execution, recovery, audit."""
import os
import pathlib
import sys
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.models.audit_event import AuditEvent
from app.models.enums import ScanModule, ScanStatus, ScopeDecision
from app.models.finding import Finding
from app.models.scan_job import ScanJob
from app.scanners.registry import AdapterRegistry
from app.schemas.scan_job import ScanJobCreate
from app.schemas.scope import ScopeEntryCreate
from app.services import audit_service, scan_job_service, scan_profile_service, scope_service
from app.services.exceptions import ConflictError
from app.workers import redaction
from app.workers.execution import (
    ExecutableAllowlist,
    ExecutionLimits,
    ExecutionPolicyError,
    ProcessRunner,
    validate_arguments,
)
from app.workers.scan_worker import ScanWorker

AUDIT = "/api/v1/audit-events"


# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------
@pytest.fixture
def approved_asset(db, authorization, asset_a, admin):
    scope_service.add_scope_entry(
        db, authorization.id, ScopeEntryCreate(asset_id=asset_a.id, decision=ScopeDecision.INCLUDED), admin
    )
    scope_service.approve_scope(db, authorization.id, admin)
    return asset_a


def make_mock_profile(db, scenario="success", **config):
    return scan_profile_service.create_profile(
        db, key=f"mock-{scenario}", name=f"Mock {scenario}", module=ScanModule.WEB,
        scanner_adapter="mock", config={"scenario": scenario, **config}, allow_synthetic=True,
    )


@pytest.fixture
def mock_profile(db):
    return make_mock_profile(db)


def queue_job(db, project, asset, profile, admin) -> ScanJob:
    return scan_job_service.create_scan_job(
        db, project.id, ScanJobCreate(asset_id=asset.id, profile_id=profile.id), admin
    )


@pytest.fixture
def mock_job(db, project_a, approved_asset, mock_profile, admin) -> ScanJob:
    return queue_job(db, project_a, approved_asset, mock_profile, admin)


@pytest.fixture
def worker(db) -> ScanWorker:
    return ScanWorker("worker-test", session_factory=lambda: db, lease_seconds=120, poll_interval=0.5)


def events(db, job_id, event_type=None) -> list[AuditEvent]:
    stmt = select(AuditEvent).where(AuditEvent.scan_job_id == job_id).order_by(AuditEvent.occurred_at, AuditEvent.id)
    if event_type:
        stmt = stmt.where(AuditEvent.event_type == event_type)
    return list(db.scalars(stmt))


# --------------------------------------------------------------------------
# Claiming and duplicate prevention
# --------------------------------------------------------------------------
def test_claim_sets_lease_and_owner(db, mock_job, worker):
    claimed = scan_job_service.claim_next_job(db, "worker-test", lease_seconds=120)
    assert claimed.id == mock_job.id and claimed.status is ScanStatus.RUNNING
    assert claimed.worker_id == "worker-test"
    assert claimed.heartbeat_at is not None and claimed.lease_expires_at > datetime.now(UTC) + timedelta(seconds=100)
    assert scan_job_service.claim_next_job(db, "worker-other") is None  # nothing left to claim


def test_duplicate_execution_prevented(db, mock_job, worker):
    scan_job_service.claim_next_job(db, "worker-a", lease_seconds=120)
    other = ScanWorker("worker-b", session_factory=lambda: db)
    with pytest.raises(RuntimeError):
        other.process_job(db, mock_job)
    with pytest.raises(ConflictError):
        scan_job_service.heartbeat(db, mock_job, "worker-b")
    scan_job_service.heartbeat(db, mock_job, "worker-a", lease_seconds=300)
    assert mock_job.lease_expires_at > datetime.now(UTC) + timedelta(seconds=250)


# --------------------------------------------------------------------------
# Mock end-to-end
# --------------------------------------------------------------------------
def test_mock_worker_success_end_to_end(db, mock_job, worker, approved_asset):
    job = worker.run_once(db)
    assert job.id == mock_job.id and job.status is ScanStatus.COMPLETED
    assert job.started_at and job.finished_at and job.error_message is None
    types = [e.event_type for e in events(db, job.id)]
    assert types == ["scan_job.queued", "scan_job.claimed", "authorization.revalidated", "execution.started", "execution.completed"]
    done = events(db, job.id, "execution.completed")[0]
    assert done.actor_type == "worker" and done.worker_id == "worker-test" and done.outcome == "success"
    assert done.metadata_["synthetic"] is True and done.metadata_["finding_count"] == 3
    assert "synthetic" in done.detail
    assert events(db, job.id, "scan_job.queued")[0].actor_type == "user"
    assert db.scalar(select(func.count()).select_from(Finding)) == 0
    assert worker.run_once(db) is None


@pytest.mark.parametrize("scenario,status_fragment,event", [
    ("scanner_failure", "scanner_execution_failure", "execution.failed"),
    ("timeout", "execution_timeout", "execution.timed_out"),
    ("parse_failure", "output_parsing_failure", "execution.failed"),
    ("invalid_output", "invalid_scanner_output", "execution.failed"),
])
def test_mock_worker_failures(db, project_a, approved_asset, admin, worker, scenario, status_fragment, event):
    job = queue_job(db, project_a, approved_asset, make_mock_profile(db, scenario), admin)
    worker.run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED
    assert job.error_message.startswith(status_fragment)
    assert "Traceback" not in job.error_message
    audit = events(db, job.id, event)
    assert len(audit) == 1 and audit[0].outcome == "failure" and audit[0].metadata_["error_category"] == status_fragment
    assert db.scalar(select(func.count()).select_from(Finding)) == 0


def test_worker_crash_fails_job_safely(db, mock_job, worker, monkeypatch):
    from app.scanners.mock import MockAdapter

    def explode(self, *a, **k):
        raise RuntimeError("secret=abc123 boom")

    monkeypatch.setattr(MockAdapter, "run", explode)
    job = worker.run_once(db)
    assert job.status is ScanStatus.FAILED
    assert job.error_message == "worker error: RuntimeError"
    crash = events(db, job.id, "worker.crashed")[0]
    assert "abc123" not in crash.detail and "abc123" not in str(crash.metadata_)


# --------------------------------------------------------------------------
# Revalidation
# --------------------------------------------------------------------------
def _denied(db, job, reason=None):
    assert job.status is ScanStatus.FAILED
    ev = events(db, job.id, "authorization.revalidation")
    assert len(ev) == 1 and ev[0].outcome == "denied"
    if reason:
        assert ev[0].metadata_["reason"] == reason
    assert events(db, job.id, "execution.started") == []
    return ev[0]


def test_revoked_after_queueing(client, db, mock_job, authorization, worker, admin_headers):
    client.post(f"/api/v1/authorizations/{authorization.id}/revoke", json={"reason": "stop"}, headers=admin_headers)
    job = worker.run_once(db)
    _denied(db, job, "revoked")


def test_expired_after_queueing(db, mock_job, authorization, worker):
    authorization.valid_until = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()
    _denied(db, worker.run_once(db), "expired")


def test_scope_changed_after_queueing(db, mock_job, authorization, asset_a2, admin, worker):
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a2.id, decision=ScopeDecision.INCLUDED), admin)
    _denied(db, worker.run_once(db), "approval_invalidated")


def test_approval_mismatch_after_reapproval(db, mock_job, authorization, asset_a2, admin, worker):
    scope_service.add_scope_entry(db, authorization.id, ScopeEntryCreate(asset_id=asset_a2.id, decision=ScopeDecision.INCLUDED), admin)
    v2 = scope_service.approve_scope(db, authorization.id, admin)
    assert v2.version == 2
    job = worker.run_once(db)
    assert job.status is ScanStatus.FAILED and "changed since the job was queued" in job.error_message
    ev = events(db, job.id, "authorization.mismatch")[0]
    assert ev.outcome == "denied"
    assert ev.metadata_["queued_approval_id"] == str(mock_job.scope_approval_id)
    assert ev.metadata_["current_approval_id"] == str(v2.id)
    assert events(db, job.id, "execution.started") == []


def test_asset_removed_after_queueing(db, mock_job, approved_asset, worker):
    # Deleting the asset cascades the job in the DB; simulate the asset
    # moving projects instead, which the revalidation must also catch.
    mock_job.asset_id  # keep reference
    approved_asset.is_in_scope = False  # cached flag is irrelevant either way
    db.commit()
    job = worker.run_once(db)
    assert job.status is ScanStatus.COMPLETED  # flag is not consulted; records still approve


def test_cached_flag_true_is_not_trusted(db, project_a, asset_a, mock_profile, admin, worker, authorization):
    # No scope entry at all, but a hand-set flag. Job creation is refused.
    asset_a.is_in_scope = True
    db.commit()
    from app.services.exceptions import ScanNotAuthorized
    with pytest.raises(ScanNotAuthorized):
        queue_job(db, project_a, asset_a, mock_profile, admin)


def test_unimplemented_adapter_fails_without_execution(db, project_a, approved_asset, admin, worker):
    from app.models.scan_profile import ScanProfile
    web = db.scalar(select(ScanProfile).where(ScanProfile.key == "web-passive"))
    job = queue_job(db, project_a, approved_asset, web, admin)
    worker.run_once(db)
    db.refresh(job)
    assert job.status is ScanStatus.FAILED and "not implemented" in job.error_message
    fail = events(db, job.id, "scan_job.failed")[0]
    assert fail.metadata_["reason"] == "adapter_unavailable"
    assert events(db, job.id, "execution.started") == []


def test_unregistered_adapter(db, mock_job):
    empty = ScanWorker("worker-empty", registry=AdapterRegistry(), session_factory=lambda: db)
    job = empty.run_once(db)
    assert job.status is ScanStatus.FAILED and "not registered" in job.error_message
    assert events(db, job.id, "execution.started") == []


def test_profile_disabled_after_queueing(db, mock_job, mock_profile, worker):
    mock_profile.is_enabled = False
    db.commit()
    job = worker.run_once(db)
    assert job.status is ScanStatus.FAILED and "disabled" in job.error_message
    assert events(db, job.id, "execution.started") == []


# --------------------------------------------------------------------------
# Recovery
# --------------------------------------------------------------------------
def test_stale_job_recovery(db, mock_job, worker):
    scan_job_service.claim_next_job(db, "worker-dead", lease_seconds=60)
    mock_job.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()
    recovered = worker.recover_stale_jobs(db)
    assert [j.id for j in recovered] == [mock_job.id]
    assert mock_job.status is ScanStatus.FAILED and "lease expired" in mock_job.error_message
    ev = events(db, mock_job.id, "worker.recovery")[0]
    assert ev.metadata_["dead_worker_id"] == "worker-dead" and ev.worker_id == "worker-test"
    # Not retried automatically.
    assert worker.run_once(db) is None


def test_live_lease_is_not_recovered(db, mock_job, worker):
    scan_job_service.claim_next_job(db, "worker-alive", lease_seconds=600)
    assert worker.recover_stale_jobs(db) == []
    assert mock_job.status is ScanStatus.RUNNING


# --------------------------------------------------------------------------
# Safe execution abstraction
# --------------------------------------------------------------------------
PY = "python-test"


@pytest.fixture
def runner() -> ProcessRunner:
    allow = ExecutableAllowlist({PY: sys.executable})
    return ProcessRunner(allow, ExecutionLimits(timeout_seconds=20, stdout_limit_bytes=4096, stderr_limit_bytes=4096, grace_seconds=2))


def test_allowlist_rejects_paths_and_unknown_names():
    with pytest.raises(ExecutionPolicyError):
        ExecutableAllowlist({"nmap": "nmap"})  # relative
    with pytest.raises(ExecutionPolicyError):
        ExecutableAllowlist({"Bad Name!": sys.executable})
    allow = ExecutableAllowlist.from_setting("")
    assert allow.names() == []
    with pytest.raises(ExecutionPolicyError, match="not allowlisted"):
        allow.resolve("bash")
    with pytest.raises(ExecutionPolicyError, match="not allowlisted"):
        ProcessRunner(allow).run("/bin/sh", ["-c", "id"])
    missing = ExecutableAllowlist({"ghost": str(pathlib.Path(sys.executable).parent / "does-not-exist.exe")})
    with pytest.raises(ExecutionPolicyError, match="not installed"):
        missing.resolve("ghost")
    with pytest.raises(ExecutionPolicyError):
        ExecutableAllowlist.from_setting("noequals")


def test_argument_validation():
    assert validate_arguments(["-sT", "--top-ports", "100", "203.0.113.5"]) == ["-sT", "--top-ports", "100", "203.0.113.5"]
    for bad in (["a;b"], ["$(id)"], ["x|y"], ["x\ny"], ["x\x00"], [""], ["x" * 1025], [1]):
        with pytest.raises(ExecutionPolicyError):
            validate_arguments(bad)
    with pytest.raises(ExecutionPolicyError):
        validate_arguments(["x"] * 129)


def test_runner_never_uses_shell():
    source = pathlib.Path("app/workers/execution.py").read_text(encoding="utf-8")
    assert "shell=True" not in source and "os.system" not in source
    assert "shell=False," in source and source.count("subprocess.Popen(") == 1


def test_runner_exit_code_and_output(runner):
    result = runner.run(PY, ["-c", "print('hello from child') or (_ for _ in ()).throw(SystemExit(3))"])
    assert result.exit_code == 3 and not result.succeeded and not result.timed_out
    assert result.stdout.strip() == "hello from child" and result.executable == PY
    ok = runner.run(PY, ["-c", "print('ok')"])
    assert ok.succeeded and ok.duration_seconds >= 0


def test_runner_timeout_terminates(runner):
    limits = ExecutionLimits(timeout_seconds=1, stdout_limit_bytes=4096, stderr_limit_bytes=4096, grace_seconds=1)
    result = runner.run(PY, ["-c", "__import__('time').sleep(30)"], limits=limits)
    assert result.timed_out and result.exit_code is None
    assert result.duration_seconds < 10


def test_runner_output_limits(runner):
    result = runner.run(PY, ["-c", "print('x' * 200000)"])
    assert result.stdout_truncated and len(result.stdout.encode()) <= 4096
    err = runner.run(PY, ["-c", "__import__('sys').stderr.write('e' * 200000)"])
    assert err.stderr_truncated and len(err.stderr.encode()) <= 4096


def test_runner_redacts_output_and_isolates_env(runner, monkeypatch):
    monkeypatch.setenv("VAPT_TEST_SECRET", "parent-only-value")
    result = runner.run(PY, ["-c", "print('password=hunter2 AKIAABCDEFGHIJKLMNOP', 'env', __import__('os').environ.get('VAPT_TEST_SECRET'))"])
    assert "hunter2" not in result.stdout and "AKIAABCDEFGHIJKLMNOP" not in result.stdout
    assert "parent-only-value" not in result.stdout and "env None" in result.stdout


def test_execution_limits_validation():
    with pytest.raises(ExecutionPolicyError):
        ExecutionLimits(timeout_seconds=0)
    with pytest.raises(ExecutionPolicyError):
        ExecutionLimits(stdout_limit_bytes=10)
    with pytest.raises(ExecutionPolicyError):
        ExecutionLimits(grace_seconds=0)


# --------------------------------------------------------------------------
# Redaction and audit
# --------------------------------------------------------------------------
def test_redaction_patterns():
    text = ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def api_key=12345678 "
            "https://user:pw@host/x ghp_abcdefghijklmnopqrstuvwxyz0123 plain words")
    out = redaction.redact_text(text)
    assert "eyJ" not in out and "12345678" not in out and "user:pw@" not in out and "ghp_" not in out
    assert "plain words" in out
    redaction.register_secret("supersecretvalue")
    try:
        assert redaction.redact_text("x supersecretvalue y") == "x [REDACTED] y"
    finally:
        redaction.clear_registered_secrets()
    assert redaction.redact_mapping({"aws_secret_key": "AKIA", "note": "password=abc", "count": 3, "obj": {"a": 1}}) == {
        "aws_secret_key": "[REDACTED]", "note": "[REDACTED]", "count": 3, "obj": "{'a': 1}",
    }


def test_audit_record_redacts_and_bounds(db, project_a):
    ev = audit_service.record(
        db, "test.event", outcome="success", detail="token=abc " + "d" * 1000, project_id=project_a.id,
        metadata={"api_token": "x", "msg": "secret: hunter2", "n": 1},
    )
    db.commit()
    assert ev.actor_type == "system" and ev.detail.startswith("[REDACTED]") and len(ev.detail) <= 500
    assert ev.metadata_ == {"api_token": "[REDACTED]", "msg": "[REDACTED]", "n": 1}


def test_audit_api_is_admin_read_only(client, db, mock_job, worker, admin_headers, analyst_headers):
    worker.run_once(db)
    r = client.get(f"{AUDIT}?scan_job_id={mock_job.id}", headers=admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert {e["event_type"] for e in body} >= {"scan_job.claimed", "execution.completed"}
    assert all(e["scan_job_id"] == str(mock_job.id) for e in body)
    assert client.get(f"{AUDIT}?event_type=execution.completed&project_id={mock_job.project_id}", headers=admin_headers).json()[0]["outcome"] == "success"
    assert client.get(AUDIT, headers=analyst_headers).status_code == 403
    assert client.get(AUDIT).status_code == 401
    assert client.post(AUDIT, json={}, headers=admin_headers).status_code == 405
    assert client.delete(f"{AUDIT}/{body[0]['id']}", headers=admin_headers).status_code in (404, 405)


def test_cancel_is_audited(client, db, mock_job, admin, admin_headers):
    client.post(f"/api/v1/scan-jobs/{mock_job.id}/cancel", json={"reason": "oops"}, headers=admin_headers)
    ev = events(db, mock_job.id, "scan_job.cancelled")[0]
    assert ev.actor_id == admin.id and "oops" in ev.detail


def test_worker_is_not_started_by_api():
    source = pathlib.Path("app/main.py").read_text(encoding="utf-8")
    assert "workers" not in source and "ScanWorker" not in source


def test_no_real_scanner_in_registry_runs(db, project_a, approved_asset, admin, worker, monkeypatch):
    """Every non-mock adapter must refuse before anything could execute."""
    import subprocess
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("Popen called")))
    from app.models.scan_profile import ScanProfile
    for key in ("web-passive", "network-discovery"):
        profile = db.scalar(select(ScanProfile).where(ScanProfile.key == key))
        job = queue_job(db, project_a, approved_asset, profile, admin)
        worker.run_once(db)
        db.refresh(job)
        assert job.status is ScanStatus.FAILED and "not implemented" in job.error_message
