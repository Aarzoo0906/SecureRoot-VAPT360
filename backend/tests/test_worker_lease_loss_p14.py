"""P1-4 (2026-12-11), DB-free: a worker that loses its lease stops; stale image work dirs are swept; the
container adapter re-checks its feature flags at execution time."""
import os
import time
from types import SimpleNamespace

import pytest

from app.scanners.container.syft_image import WORK_DIR_PREFIX, SyftImageAdapter, sweep_stale_work_dirs
from app.scanners.errors import AdapterUnavailable
from app.workers.heartbeat import LeaseKeeper


def _wait(predicate, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def test_refused_renewal_calls_on_lost_once_and_stops():
    calls = []
    keeper = LeaseKeeper(lambda: False, interval_seconds=0.02, on_lost=calls.append)
    with keeper:
        assert _wait(lambda: keeper.lost)
        assert _wait(lambda: not keeper.running)
    assert len(calls) == 1 and "no longer owned" in calls[0]


def test_renewal_failing_longer_than_the_lease_counts_as_lost():
    calls = []

    def broken():
        raise ConnectionError("database unreachable")

    keeper = LeaseKeeper(broken, interval_seconds=0.02, on_lost=calls.append, max_silence_seconds=0.15)
    with keeper:
        assert _wait(lambda: keeper.lost)
    assert keeper.unhealthy and len(calls) == 1 and "longer than the lease" in calls[0]


def test_short_outage_within_the_lease_is_tolerated():
    state = {"n": 0}

    def flaky():
        state["n"] += 1
        if state["n"] in (2, 3):
            raise ConnectionError("blip")
        return True

    keeper = LeaseKeeper(flaky, interval_seconds=0.02, on_lost=lambda r: None, max_silence_seconds=30)
    with keeper:
        assert _wait(lambda: keeper.renewals >= 4)
    assert not keeper.lost


def test_on_lost_failure_does_not_keep_the_keeper_alive():
    def explode(_reason):
        raise RuntimeError("callback bug")

    keeper = LeaseKeeper(lambda: False, interval_seconds=0.02, on_lost=explode)
    with keeper:
        assert _wait(lambda: keeper.lost and not keeper.running)


def test_lost_lease_cancels_the_running_scanner_token():
    """The worker wires on_lost to the active token; a cancelled token stops the process tree."""
    from app.workers import cancellation
    from app.workers.scan_worker import LEASE_LOST_REASON

    token = cancellation.CancelToken()
    keeper = LeaseKeeper(lambda: False, interval_seconds=0.02, on_lost=lambda r: token.cancel(LEASE_LOST_REASON))
    with keeper:
        assert _wait(lambda: token.cancelled)
    assert token.reason == LEASE_LOST_REASON


def test_scan_worker_passes_on_lost_and_lease_length_to_the_keeper():
    import inspect

    from app.workers import scan_worker
    source = inspect.getsource(scan_worker.ScanWorker)
    assert "on_lost=lambda reason: token.cancel(LEASE_LOST_REASON)" in source
    assert "max_silence_seconds=self.lease_seconds" in source


# ------------------------------------------------------------------ scratch sweep
def _mk(base, name, age, now):
    path = base / name
    path.mkdir()
    (path / "layer.tar").write_bytes(b"x" * 16)
    os.utime(path, (now - age, now - age))
    return path


def test_sweep_removes_only_old_prefixed_directories(tmp_path):
    now = time.time()
    old = _mk(tmp_path, f"{WORK_DIR_PREFIX}old", 10_000, now)
    young = _mk(tmp_path, f"{WORK_DIR_PREFIX}young", 10, now)
    other = _mk(tmp_path, "unrelated-old", 10_000, now)
    file_ = tmp_path / f"{WORK_DIR_PREFIX}file"
    file_.write_text("x")
    os.utime(file_, (now - 10_000, now - 10_000))
    assert sweep_stale_work_dirs(tmp_path, older_than_seconds=3600, now=now) == 1
    assert not old.exists() and young.exists() and other.exists() and file_.exists()


def test_sweep_never_follows_links(tmp_path):
    now = time.time()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("precious")
    base = tmp_path / "scratch"
    base.mkdir()
    link = base / f"{WORK_DIR_PREFIX}link"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted on this host")
    sweep_stale_work_dirs(base, older_than_seconds=0, now=now + 10)
    assert (outside / "keep.txt").read_text() == "precious"


def test_sweep_ignores_a_missing_or_relative_base(tmp_path):
    assert sweep_stale_work_dirs(tmp_path / "missing", older_than_seconds=0) == 0
    assert sweep_stale_work_dirs("relative/dir", older_than_seconds=0) == 0


# ------------------------------------------------------------------ feature flag at execution time
@pytest.mark.parametrize("flags", [(False, True, True), (True, False, True), (True, True, False)])
def test_container_adapter_refuses_when_disabled_at_execution_time(flags):
    settings = SimpleNamespace(feature_sbom_enabled=flags[0], feature_sbom_vulnerabilities_enabled=flags[1],
                               feature_container_scanning_enabled=flags[2])
    adapter = SyftImageAdapter(settings=settings)
    request = SimpleNamespace(target=SimpleNamespace(target="docker.io/library/alpine:3.20", attributes={}),
                              config={}, timeout_seconds=60)
    with pytest.raises(AdapterUnavailable, match="disabled"):
        adapter.execute(request)




# ------------------------------------------------------------------ P1-5 scanner child hardening (DB-free)
def test_child_limits_are_applied_through_prlimit():
    from app.workers.execution import CHILD_MAX_FILE_BYTES, CHILD_MAX_OPEN_FILES, apply_child_limits

    calls = []
    fake = SimpleNamespace(RLIMIT_CORE=4, RLIMIT_NOFILE=7, RLIMIT_FSIZE=1,
                           prlimit=lambda pid, which, lim: calls.append((pid, which, lim)))
    assert apply_child_limits(1234, resource_module=fake) == ["RLIMIT_CORE", "RLIMIT_NOFILE", "RLIMIT_FSIZE"]
    assert calls == [(1234, 4, (0, 0)), (1234, 7, (CHILD_MAX_OPEN_FILES,) * 2), (1234, 1, (CHILD_MAX_FILE_BYTES,) * 2)]


def test_child_limits_failures_are_tolerated():
    from app.workers.execution import apply_child_limits

    def refuse(*_a):
        raise OSError("EPERM")

    fake = SimpleNamespace(RLIMIT_CORE=4, RLIMIT_NOFILE=7, RLIMIT_FSIZE=1, prlimit=refuse)
    assert apply_child_limits(1, resource_module=fake) == []


def test_worker_marks_itself_non_dumpable():
    from app.workers.execution import make_process_non_dumpable

    seen = []
    assert make_process_non_dumpable(prctl=lambda *a: seen.append(a) or 0) is True
    assert seen == [(4, 0, 0, 0, 0)]
    assert make_process_non_dumpable(prctl=lambda *a: -1) is False


def test_scanner_environment_never_contains_the_database_url(monkeypatch, tmp_path):
    """The child environment is built from scratch: DATABASE_URL and other secrets are never inherited."""
    import sys as _sys

    from app.workers.execution import ExecutableAllowlist, ExecutionLimits, ProcessRunner

    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://vapt360_worker_login:SECRETPW@db/x")
    monkeypatch.setenv("JWT_SECRET_KEY", "SECRETJWT")
    runner = ProcessRunner(ExecutableAllowlist({"py": _sys.executable}), ExecutionLimits(timeout_seconds=30))
    script = tmp_path / "dump_env.py"
    script.write_text("import os\nprint(sorted(os.environ))\n", encoding="utf-8")
    result = runner.run("py", [str(script)])
    out = result.stdout.decode() if isinstance(result.stdout, bytes) else str(result.stdout)
    assert "DATABASE_URL" not in out and "JWT_SECRET_KEY" not in out and "SECRETPW" not in out
