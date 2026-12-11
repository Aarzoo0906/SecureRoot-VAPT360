"""C-01 (2026-12-10): capability-filtered claim and worker-loop resilience. Database-free (run with --noconftest).

The SQL is compiled for PostgreSQL and inspected; the worker loop runs with stubbed session, claim and lifecycle, so
nothing connects anywhere. The PostgreSQL behaviour (a web job queued after a container job is still claimed by a
worker without the container module) is covered by tests/test_worker.py and must be run on a disposable database.
"""
from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from sqlalchemy.dialects import postgresql

from app.models.enums import AssetType, ScanModule
from app.scanners.base import AdapterCapabilities, PlannedAdapter
from app.scanners.registry import AdapterRegistry, registry as default_registry
from app.scanners.schemas import ExecutionMode
from app.services import scan_job_service
from app.workers import scan_worker
from app.workers.scan_worker import ScanWorker, iteration_backoff


class _CaptureSession:
    def __init__(self):
        self.statements = []

    def scalar(self, statement):
        self.statements.append(statement)
        return None                                   # empty queue: nothing claimed, no transition


def _sql(statement) -> str:
    return str(statement.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))


# ---------------------------------------------------------------- claim_next_job

def test_without_modules_the_claim_is_unchanged():
    db = _CaptureSession()
    assert scan_job_service.claim_next_job(db, "w") is None
    sql = _sql(db.statements[0])
    assert "scan_jobs.module IN" not in sql
    assert "FOR UPDATE SKIP LOCKED" in sql and "LIMIT 1" in sql


def test_modules_are_filtered_in_the_sql_before_any_row_is_locked():
    db = _CaptureSession()
    scan_job_service.claim_next_job(db, "w", modules={ScanModule.WEB, ScanModule.API})
    sql = _sql(db.statements[0])
    assert "scan_jobs.module IN ('API', 'WEB')" in sql or "scan_jobs.module IN ('api', 'web')" in sql
    assert "container" not in sql.lower()
    assert "FOR UPDATE SKIP LOCKED" in sql


def test_an_empty_module_set_claims_nothing_and_never_queries():
    db = _CaptureSession()
    assert scan_job_service.claim_next_job(db, "w", modules=frozenset()) is None
    assert db.statements == []


def test_module_values_are_validated():
    with pytest.raises(ValueError):
        scan_job_service.claim_next_job(_CaptureSession(), "w", modules={"not-a-module"})


# ---------------------------------------------------------------- the worker passes its modules

def _worker(registry: AdapterRegistry | None = None) -> ScanWorker:
    session = SimpleNamespace()
    return ScanWorker("worker-c01", registry=registry, session_factory=lambda: session,
                      liveness_session_factory=lambda: session, lease_renewer=lambda *a, **k: None,
                      cancel_checker=lambda *a, **k: False, health_file="")


def _web_only() -> AdapterRegistry:
    reg = AdapterRegistry()
    reg.register(PlannedAdapter(AdapterCapabilities(
        scanner_id="web-only", display_name="Web only", module=ScanModule.WEB, asset_types=frozenset({AssetType.DOMAIN}),
        execution_mode=ExecutionMode.SUBPROCESS)))
    return reg


def test_the_default_worker_claims_every_module_it_has_adapters_for():
    assert _worker().claim_modules == frozenset(default_registry.supported_modules())
    assert ScanModule.CONTAINER in _worker().claim_modules


def test_a_worker_without_the_container_adapter_never_asks_for_container_jobs(monkeypatch):
    seen = {}

    def claim(db, worker_id, *, lease_seconds, modules=None):
        seen["modules"] = modules
        return None

    monkeypatch.setattr(scan_job_service, "claim_next_job", claim)
    worker = _worker(_web_only())
    assert worker.run_once(SimpleNamespace()) is None
    assert seen["modules"] == frozenset({ScanModule.WEB})


# ---------------------------------------------------------------- loop resilience

class _Stop:
    """threading.Event stand-in that records waits and stops after `limit` iterations."""

    def __init__(self, limit):
        self.limit, self.waits, self._set = limit, [], False

    def is_set(self):
        return self._set

    def set(self):
        self._set = True

    def wait(self, seconds):
        self.waits.append(seconds)
        if len(self.waits) >= self.limit:
            self._set = True
        return self._set


def test_a_failing_iteration_is_logged_with_fixed_text_backs_off_and_the_loop_continues(monkeypatch, caplog):
    worker = _worker()
    worker.poll_interval = 2.0
    worker._stop = _Stop(limit=4)
    calls = {"run": 0}

    def run_once(db):
        calls["run"] += 1
        if calls["run"] <= 2:
            raise LookupError("'container' is not among the defined enum values; row data SECRET-ROW")
        return None

    monkeypatch.setattr(worker, "start", lambda: None)
    monkeypatch.setattr(worker, "finish", lambda: None)
    monkeypatch.setattr(worker, "recover_stale_jobs", lambda db: None)
    monkeypatch.setattr(worker, "detect_stale_workers", lambda: None)
    monkeypatch.setattr(worker, "run_once", run_once)
    monkeypatch.setattr(worker, "_session", lambda: nullcontext(SimpleNamespace()))
    with caplog.at_level("ERROR", logger="vapt360.worker"):
        worker.run_forever()                        # returns instead of raising
    assert calls["run"] == 4
    assert worker._stop.waits == [2.0, 4.0, 2.0, 2.0]   # back-off 2 s, 4 s; then normal polling after a success
    text = caplog.text
    assert "worker iteration failed (LookupError)" in text
    assert "SECRET-ROW" not in text and "enum values" not in text


def test_finish_runs_even_when_every_iteration_fails(monkeypatch):
    worker = _worker()
    worker._stop = _Stop(limit=3)
    finished = []
    monkeypatch.setattr(worker, "start", lambda: None)
    monkeypatch.setattr(worker, "finish", lambda: finished.append(True))
    monkeypatch.setattr(worker, "recover_stale_jobs", lambda db: (_ for _ in ()).throw(RuntimeError("db down")))
    monkeypatch.setattr(worker, "_session", lambda: nullcontext(SimpleNamespace()))
    worker.run_forever()
    assert finished == [True]
    assert len(worker._stop.waits) == 3


@pytest.mark.parametrize("poll,failures,expected", [
    (2.0, 1, 2.0), (2.0, 2, 4.0), (2.0, 3, 8.0), (2.0, 6, 60.0), (2.0, 10_000, 60.0),
    (0.0, 1, 0.5), (5.0, 0, 5.0),
])
def test_iteration_backoff_is_bounded(poll, failures, expected):
    assert iteration_backoff(poll, failures) == expected
    assert iteration_backoff(poll, failures) <= scan_worker.MAX_ITERATION_BACKOFF_SECONDS
