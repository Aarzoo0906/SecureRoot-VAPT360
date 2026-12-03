"""Analysis lifecycle, executor capacity and the analysis run (checkpoint 2A.4). Database-free: --noconftest.

The run is exercised with a recording session and a patched repository, so
the transaction boundaries (claim / one work transaction / failure
transaction), the chunking (<= 500 identities, one candidate query per
source per chunk, no per-component queries) and the roll-back-on-failure
behaviour are checked without PostgreSQL. Executing the SQL itself needs an
approved disposable database.
"""
from __future__ import annotations

import threading
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy.exc import IntegrityError

from app.modules.sbom_vulnerabilities import repository as repo
from app.modules.sbom_vulnerabilities import service
from app.modules.sbom_vulnerabilities.evaluation import ComponentRow
from app.modules.sbom_vulnerabilities.executor import AnalysisCapacityExceeded, AnalysisExecutor
from app.modules.sbom_vulnerabilities.repository import Candidates


# ---------------------------------------------------------------- executor

def test_executor_admits_one_running_and_two_waiting_then_refuses():
    ex = AnalysisExecutor()
    slots = [ex.reserve() for _ in range(3)]
    with pytest.raises(AnalysisCapacityExceeded):
        ex.reserve()
    slots[0].release()
    slots[0].release()                                   # idempotent
    assert ex.admitted == 2
    ex.reserve()


def test_submitted_work_releases_its_slot_even_when_it_raises():
    ex = AnalysisExecutor(concurrency=1, max_waiting=0)
    done = threading.Event()

    def boom():
        done.set()
        raise RuntimeError("worker failure")

    ex.submit(ex.reserve(), boom)
    assert done.wait(5)
    for _ in range(50):
        if ex.admitted == 0:
            break
        threading.Event().wait(0.02)
    assert ex.admitted == 0
    ex.reserve()                                          # the slot came back


# ---------------------------------------------------------------- request side

class FakeDb:
    def __init__(self, duplicate=False):
        self.added, self.commits, self.rollbacks, self.duplicate = [], 0, 0, duplicate

    def add(self, obj):
        self.added.append(obj)

    def flush(self):
        if self.duplicate:
            raise IntegrityError("insert", {}, Exception("uq_sbom_vulnerability_analyses_project_active"))
        for obj in self.added:
            obj.id = obj.id or uuid.uuid4()

    def commit(self):
        self.commits += 1

    def refresh(self, obj):
        """What PostgreSQL's server defaults supply after the insert."""
        from datetime import UTC, datetime
        obj.requested_at = obj.requested_at or datetime.now(UTC)
        for name in ("component_count", "identified_component_count", "unidentified_component_count", "confirmed_match_count",
                     "probable_match_count", "insufficient_match_count", "no_match_count"):
            if getattr(obj, name) is None:
                setattr(obj, name, 0)
        self.refreshed = getattr(self, "refreshed", 0) + 1

    def rollback(self):
        self.rollbacks += 1


@pytest.fixture
def request_env(monkeypatch):
    from app.core import rate_limit
    monkeypatch.setattr(rate_limit, "enabled", lambda: False)
    state = {"identities": 3, "catalogue": 10, "audits": [], "submitted": []}
    monkeypatch.setattr(repo, "mark_abandoned", lambda db, pid: [])
    monkeypatch.setattr(repo, "inventory_state", lambda db, pid: (2, None, state["identities"]))
    monkeypatch.setattr(repo, "catalogue_state", lambda db: (None, state["catalogue"]))
    monkeypatch.setattr(service.audit_service, "record", lambda db, event, **kw: state["audits"].append((event, kw)))
    monkeypatch.setattr(service, "run_analysis", lambda *a: state["submitted"].append(a))
    user = SimpleNamespace(id=uuid.uuid4(), organization_id=uuid.uuid4())
    project = SimpleNamespace(id=uuid.uuid4(), organization_id=user.organization_id)
    return state, user, project


class InlineExecutor(AnalysisExecutor):
    def submit(self, reservation, fn, *args):
        try:
            fn(*args)
        finally:
            reservation.release()


def test_request_creates_a_queued_analysis_audits_and_hands_only_ids_to_the_executor(request_env):
    state, user, project = request_env
    ex, db = InlineExecutor(), FakeDb()
    analysis = service.request_analysis(db, user, project, executor=ex)
    assert analysis.status == "queued" and analysis.project_id == project.id and analysis.organization_id == project.organization_id
    assert db.commits == 1 and state["audits"][0][0] == "sbom.vulnerability_analysis_requested"
    assert db.refreshed == 1                                       # regression (2A.4): server defaults loaded for the response
    (args,) = state["submitted"]
    assert args[:3] == (analysis.id, project.organization_id, project.id)    # ids, never the request session
    assert not any(a is db for a in args)
    assert ex.admitted == 0


@pytest.mark.parametrize("identities,catalogue,code", [(0, 10, "no_active_sbom_components"), (3, 0, "catalogue_empty")])
def test_requests_without_components_or_catalogue_are_refused_and_release_the_slot(request_env, identities, catalogue, code):
    state, user, project = request_env
    state["identities"], state["catalogue"] = identities, catalogue
    ex = AnalysisExecutor()
    with pytest.raises(service.AnalysisRefused) as exc:
        service.request_analysis(FakeDb(), user, project, executor=ex)
    assert exc.value.code == code and ex.admitted == 0 and state["submitted"] == []


def test_a_concurrent_duplicate_is_refused_by_the_unique_index(request_env):
    state, user, project = request_env
    ex = AnalysisExecutor()
    with pytest.raises(service.AnalysisRefused) as exc:
        service.request_analysis(FakeDb(duplicate=True), user, project, executor=ex)
    assert exc.value.code == "analysis_already_running" and ex.admitted == 0 and state["submitted"] == []


def test_a_full_executor_refuses_before_touching_the_database(request_env):
    state, user, project = request_env
    ex = AnalysisExecutor(concurrency=1, max_waiting=0)
    ex.reserve()
    db = FakeDb()
    with pytest.raises(AnalysisCapacityExceeded):
        service.request_analysis(db, user, project, executor=ex)
    assert db.added == [] and db.commits == 0


def test_the_rate_limit_applies_per_user(monkeypatch, request_env):
    from fastapi import HTTPException

    from app.core import rate_limit
    state, user, project = request_env
    monkeypatch.setattr(rate_limit, "enabled", lambda: True)
    rate_limit.limiter.reset()
    ex = InlineExecutor()
    for _ in range(6):
        service.request_analysis(FakeDb(), user, project, executor=ex)
    with pytest.raises(HTTPException) as exc:
        service.request_analysis(FakeDb(), user, project, executor=ex)
    assert exc.value.status_code == 429
    rate_limit.limiter.reset()


# ---------------------------------------------------------------- the run

class RunDb:
    """Records the transaction boundaries of run_analysis."""

    def __init__(self, claim_rows=1):
        self.events, self.claim_rows, self.closed, self.info = [], claim_rows, False, {}

    def execute(self, stmt, *a, **k):
        self.events.append("update")            # run_analysis itself only issues UPDATEs (claim, complete, fail)
        return SimpleNamespace(rowcount=self.claim_rows)

    def connection(self, **kw):
        self.events.append(f"connection {kw.get('execution_options')}")

    def commit(self):
        self.events.append("commit")

    def rollback(self):
        self.events.append("rollback")

    def close(self):
        self.closed = True


def _rows(n, start=0):
    return [ComponentRow(f"{i:064x}", f"pkg:npm/pkg{i}@1.0.0", None, None) for i in range(start, start + n)]


@pytest.fixture
def run_env(monkeypatch):
    inventory = _rows(1203)
    state = {"chunks": [], "osv_calls": [], "nvd_calls": [], "inserts": [], "audits": [], "fail_at_chunk": None}

    def chunk(db, pid, after, limit=repo.CHUNK):
        rows = [r for r in inventory if after is None or r.identity_key > after][:limit]
        state["chunks"].append(len(rows))
        if state["fail_at_chunk"] is not None and len(state["chunks"]) == state["fail_at_chunk"]:
            raise RuntimeError("database went away")
        return rows

    monkeypatch.setattr(repo, "inventory_state", lambda db, pid: (2, None, len(inventory)))
    monkeypatch.setattr(repo, "catalogue_state", lambda db: (None, 5))
    monkeypatch.setattr(repo, "component_chunk", chunk)
    monkeypatch.setattr(repo, "osv_candidates", lambda db, packages: (state["osv_calls"].append(len(packages)), Candidates())[1])
    monkeypatch.setattr(repo, "nvd_candidates", lambda db, pairs: (state["nvd_calls"].append(len(pairs)), Candidates())[1])
    monkeypatch.setattr(repo, "insert_results", lambda db, results, matches: state["inserts"].append((len(results), len(matches))))
    monkeypatch.setattr(service.audit_service, "record", lambda db, event, **kw: state["audits"].append(event))
    return state


def test_run_claims_then_analyses_in_one_repeatable_read_transaction_in_chunks_of_500(run_env):
    db = RunDb()
    status = service.run_analysis(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: db)
    assert status == "completed" and db.closed
    assert run_env["chunks"] == [500, 500, 203]
    assert run_env["osv_calls"] == [500, 500, 203] and run_env["nvd_calls"] == [0, 0, 0]   # one query per chunk, not per component
    assert run_env["inserts"] == [(500, 0), (500, 0), (203, 0)]
    assert run_env["audits"] == ["sbom.vulnerability_analysis_completed"]
    assert db.events[1] == "commit"                                        # the claim is its own transaction
    assert "REPEATABLE READ" in db.events[2]
    assert db.events.count("commit") == 2 and "rollback" not in db.events


def test_a_failure_rolls_back_every_result_and_records_the_failure(run_env):
    run_env["fail_at_chunk"] = 2
    db = RunDb()
    status = service.run_analysis(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: db)
    assert status == "failed" and db.closed
    assert run_env["inserts"] == [(500, 0)]                                 # written inside the work transaction ...
    assert "rollback" in db.events                                          # ... and rolled back
    rollback = db.events.index("rollback")
    assert db.events[rollback + 1:] == ["update", "commit"]                  # then: mark failed + audit, one commit
    assert run_env["audits"] == ["sbom.vulnerability_analysis_failed"]


def test_an_analysis_that_is_no_longer_queued_is_skipped(run_env):
    db = RunDb(claim_rows=0)
    assert service.run_analysis(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: db) == "skipped"
    assert run_env["chunks"] == [] and db.closed


def test_worker_sessions_get_the_tenant_scope_of_the_analysis_organisation():
    org = uuid.uuid4()
    session = SimpleNamespace(info={})
    out = service._session(lambda: session, org)
    assert out.info["rls"] == {"org": str(org), "scope": "tenant"}


# ---------------------------------------------------------------- lifecycle timestamps (2026-12-01 validation finding)
#
# PostgreSQL now() is the START of the current transaction. The completion UPDATE runs at the end of the
# long REPEATABLE READ analysis transaction, so completed_at must use clock_timestamp() (the time the
# statement runs). These tests check the SQL the service sends; the PostgreSQL behaviour itself is checked by
# tests/test_sbom_vuln_database.py::test_clock_timestamp_records_the_statement_time_not_the_transaction_start.

class StatementDb(RunDb):
    """RunDb that keeps every statement (compiled for PostgreSQL) and where it ran relative to the work."""

    def __init__(self, claim_rows=1):
        super().__init__(claim_rows)
        self.statements = []

    def execute(self, stmt, *a, **k):
        from sqlalchemy.dialects import postgresql
        self.statements.append((len(self.events), str(stmt.compile(dialect=postgresql.dialect()))))
        return super().execute(stmt, *a, **k)


def _set_clause(sql: str) -> str:
    return sql.split(" SET ", 1)[1].split(" WHERE ", 1)[0]


def test_completion_records_clock_timestamp_after_the_work_and_leaves_failed_at_unset(run_env):
    db = StatementDb()
    assert service.run_analysis(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: db) == "completed"
    claim, complete = _set_clause(db.statements[0][1]), _set_clause(db.statements[-1][1])
    assert "started_at=now()" in claim                       # first statement of its own short transaction: start time is right
    assert "completed_at=clock_timestamp()" in complete and "completed_at=now()" not in complete
    assert "failed_at" not in complete and "status=%(status)s" in complete
    work = db.events.index(next(e for e in db.events if e.startswith("connection")))
    assert db.statements[-1][0] > work and run_env["inserts"]   # evaluated when the completion runs, after every chunk


def test_failure_records_clock_timestamp_and_leaves_completed_at_unset(run_env):
    run_env["fail_at_chunk"] = 2
    db = StatementDb()
    assert service.run_analysis(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: db) == "failed"
    fail = _set_clause(db.statements[-1][1])
    assert "failed_at=clock_timestamp()" in fail and "failed_at=now()" not in fail
    assert "completed_at" not in fail and "error_code=%(error_code)s" in fail
    assert db.statements[-1][0] > db.events.index("rollback")   # recorded after the rollback of the work


def test_abandoned_analyses_record_clock_timestamp_but_keep_the_cutoff_on_now():
    from datetime import timedelta

    from sqlalchemy.dialects import postgresql
    captured, params, marked = [], [], uuid.uuid4()

    def execute(stmt):
        compiled = stmt.compile(dialect=postgresql.dialect())
        captured.append(str(compiled))
        params.append(compiled.params)
        return SimpleNamespace(all=lambda: [(marked,)])
    db = SimpleNamespace(execute=execute)
    assert repo.mark_abandoned(db, uuid.uuid4()) == [marked]
    sql = captured[0]
    assert "failed_at=clock_timestamp()" in _set_clause(sql)
    where = sql.split(" WHERE ", 1)[1]
    # age: a running analysis from started_at, a queued one (started_at NULL) from requested_at; cutoff on now().
    # Hardening I1 (Phase 2 completion): the 30 minutes are a BOUND interval parameter, not SQL text.
    assert ("coalesce(sbom_vulnerability_analyses.started_at, sbom_vulnerability_analyses.requested_at) "
            "< now() - %(abandon_after)s") in where
    assert params[0]["abandon_after"] == timedelta(minutes=30) and "interval '" not in sql
    assert "sbom_vulnerability_analyses.project_id = %(project_id_1)s" in where and "RETURNING sbom_vulnerability_analyses.id" in sql


# ---------------------------------------------------------------- abandonment races (Phase 2A acceptance finding, Medium)

class SequenceDb(StatementDb):
    """StatementDb whose UPDATEs return the given row counts in order; `raise_at` makes that call raise."""

    def __init__(self, rowcounts, raise_at=None):
        super().__init__()
        self.rowcounts, self.raise_at, self.calls = list(rowcounts), raise_at, 0

    def execute(self, stmt, *a, **k):
        self.calls += 1
        super().execute(stmt, *a, **k)
        if self.calls == self.raise_at:
            raise RuntimeError("could not serialize access due to concurrent update")   # what PostgreSQL raises (40001)
        return SimpleNamespace(rowcount=self.rowcounts.pop(0))


def test_completion_only_updates_a_running_analysis_and_records_one_completion_event(run_env):
    db = SequenceDb([1, 1])
    assert service.run_analysis(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: db) == "completed"
    complete = db.statements[-1][1]
    assert "sbom_vulnerability_analyses.status = %(status_1)s" in complete.split(" WHERE ", 1)[1]
    assert run_env["audits"] == ["sbom.vulnerability_analysis_completed"]
    assert db.events.count("commit") == 2


def test_a_run_abandoned_before_its_snapshot_commits_nothing_and_records_no_event(run_env):
    db = SequenceDb([1, 0])                    # claim ok; completion finds the row no longer running
    assert service.run_analysis(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: db) == "abandoned"
    assert run_env["inserts"]                                       # results were written in the work transaction ...
    assert db.events[-1] == "rollback" and db.events.count("commit") == 1   # ... and rolled back; only the claim committed
    assert run_env["audits"] == []                                  # abandonment already recorded the terminal event
    assert len(db.statements) == 2                                  # no failure UPDATE either


def test_a_run_abandoned_during_its_snapshot_records_no_second_terminal_event(run_env):
    db = SequenceDb([1, 0], raise_at=2)       # completion raises the serialization failure; _fail then finds 0 rows
    assert service.run_analysis(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: db) == "abandoned"
    assert run_env["audits"] == []
    assert db.events.count("commit") == 1 and db.events[-1] == "rollback"
    assert "status IN" in db.statements[-1][1]                      # the failure UPDATE stays guarded by the active statuses


def test_a_genuine_failure_records_exactly_one_failure_event(run_env):
    run_env["fail_at_chunk"] = 2
    db = SequenceDb([1, 1])                    # claim, then the failure UPDATE marks the running row
    assert service.run_analysis(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: db) == "failed"
    assert run_env["audits"] == ["sbom.vulnerability_analysis_failed"]
    assert db.events.count("commit") == 2


def test_abandonment_during_a_request_records_one_failure_event_per_abandoned_analysis(request_env, monkeypatch):
    state, user, project = request_env
    stale = uuid.uuid4()
    monkeypatch.setattr(repo, "mark_abandoned", lambda db, pid: [stale] if pid == project.id else [])
    service.request_analysis(FakeDb(), user, project, executor=InlineExecutor())
    events = [(e, kw.get("metadata", {}).get("analysis_id"), kw.get("metadata", {}).get("error_code")) for e, kw in state["audits"]]
    assert events[0] == ("sbom.vulnerability_analysis_failed", str(stale), "abandoned")
    assert [e for e, *_ in events].count("sbom.vulnerability_analysis_failed") == 1
    assert events[1][0] == "sbom.vulnerability_analysis_requested"


@pytest.mark.parametrize("status,requested_ago,started_ago,abandoned", [
    ("queued", 31, None, True), ("running", 45, 5, False), ("running", 45, 31, True), ("completed", 90, 80, False)])
def test_the_abandoned_warning_uses_the_same_age_rule_as_mark_abandoned(monkeypatch, status, requested_ago, started_ago, abandoned):
    from datetime import UTC, datetime, timedelta

    from app.modules.sbom_vulnerabilities import routes
    monkeypatch.setattr(repo, "inventory_state", lambda db, pid: (1, None, 1))
    monkeypatch.setattr(repo, "catalogue_state", lambda db: (None, 1))
    now = datetime.now(UTC)
    analysis = SimpleNamespace(status=status, requested_at=now - timedelta(minutes=requested_ago),
                               started_at=None if started_ago is None else now - timedelta(minutes=started_ago),
                               active_document_count=1, latest_document_imported_at=None, catalogue_snapshot_at=None)
    assert routes._freshness(None, uuid.uuid4(), analysis).abandoned is abandoned


# ---------------------------------------------------------------- Low findings (acceptance review): committed request never left queued

class RecoveryDb(FakeDb):
    """FakeDb that also takes the recovery UPDATE; `refresh_error` / `execute_error` simulate failures."""

    def __init__(self, *, refresh_error=None, execute_error=None, rowcount=1):
        super().__init__()
        self.refresh_error, self.execute_error, self.rowcount, self.statements = refresh_error, execute_error, rowcount, []

    def refresh(self, obj):
        if self.refresh_error:
            raise self.refresh_error
        super().refresh(obj)

    def execute(self, stmt, *a, **k):
        from sqlalchemy.dialects import postgresql
        if self.execute_error:
            raise self.execute_error
        self.statements.append(str(stmt.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True})))
        return SimpleNamespace(rowcount=self.rowcount)


class BrokenSubmitExecutor(AnalysisExecutor):
    """The pool refuses the job, as ThreadPoolExecutor does after shutdown (the real submit releases first)."""

    def submit(self, reservation, fn, *args):
        reservation.release()
        raise RuntimeError("cannot schedule new futures after shutdown")


def _failure_events(state):
    return [kw["metadata"] for e, kw in state["audits"] if e == "sbom.vulnerability_analysis_failed"]


def test_a_submitted_request_records_no_failure_and_frees_nothing_twice(request_env):
    state, user, project = request_env
    ex, db = InlineExecutor(), RecoveryDb()
    service.request_analysis(db, user, project, executor=ex)
    assert _failure_events(state) == [] and db.statements == [] and ex.admitted == 0 and state["submitted"]


def test_a_failed_submission_fails_the_queued_row_once_and_reraises_the_original_error(request_env):
    state, user, project = request_env
    ex, db = BrokenSubmitExecutor(), RecoveryDb()
    with pytest.raises(RuntimeError, match="after shutdown"):
        service.request_analysis(db, user, project, executor=ex)
    (sql,) = db.statements
    assert "status='failed'" in sql and "error_code='submission_failed'" in sql and "failed_at=clock_timestamp()" in sql
    assert "status = 'queued'" in sql.split(" WHERE ", 1)[1] and f"project_id = '{project.id}'" in sql.split(" WHERE ", 1)[1].replace("::UUID", "")
    assert [m["error_code"] for m in _failure_events(state)] == ["submission_failed"]          # exactly one terminal event
    assert state["audits"][0][0] == "sbom.vulnerability_analysis_requested"
    assert db.commits == 2 and ex.admitted == 0 and state["submitted"] == []


def test_a_refresh_failure_after_commit_never_submits_and_fails_the_row(request_env):
    state, user, project = request_env
    ex, db = InlineExecutor(), RecoveryDb(refresh_error=RuntimeError("connection lost after commit"))
    with pytest.raises(RuntimeError, match="connection lost"):
        service.request_analysis(db, user, project, executor=ex)
    assert state["submitted"] == [] and ex.admitted == 0
    assert [m["error_code"] for m in _failure_events(state)] == ["submission_failed"]
    assert db.rollbacks >= 1 and db.commits == 2               # recovery ran in a new transaction; the request's stays committed


def test_a_failing_recovery_never_hides_the_original_error(request_env):
    state, user, project = request_env
    ex = BrokenSubmitExecutor()
    db = RecoveryDb(execute_error=RuntimeError("database unavailable"))
    with pytest.raises(RuntimeError, match="after shutdown"):               # the submission error, not the recovery one
        service.request_analysis(db, user, project, executor=ex)
    assert _failure_events(state) == [] and ex.admitted == 0 and db.commits == 1


def test_recovery_records_nothing_when_the_row_is_no_longer_queued(request_env):
    state, user, project = request_env
    db = RecoveryDb(rowcount=0)
    with pytest.raises(RuntimeError):
        service.request_analysis(db, user, project, executor=BrokenSubmitExecutor())
    assert _failure_events(state) == [] and db.commits == 1


def test_a_new_request_after_a_recovered_failure_is_accepted(request_env):
    state, user, project = request_env
    with pytest.raises(RuntimeError):
        service.request_analysis(RecoveryDb(), user, project, executor=BrokenSubmitExecutor())
    ex = InlineExecutor()
    analysis = service.request_analysis(RecoveryDb(), user, project, executor=ex)
    assert analysis.status == "queued" and len(state["submitted"]) == 1 and ex.admitted == 0


# ---------------------------------------------------------------- Low findings: claim inside the guarded block

class ClaimDb(SequenceDb):
    """SequenceDb whose FIRST statement (the claim) raises a database error."""

    def execute(self, stmt, *a, **k):
        if self.calls == 0:
            self.calls += 1
            self.statements.append((len(self.events), "claim"))
            self.events.append("update")
            from sqlalchemy.exc import OperationalError
            raise OperationalError("UPDATE sbom_vulnerability_analyses", {}, Exception("server closed the connection"))
        return super().execute(stmt, *a, **k)


def test_a_claim_error_runs_no_work_and_fails_the_row_with_one_event(run_env, monkeypatch):
    codes, real_fail = [], service._fail
    monkeypatch.setattr(service, "_fail", lambda db_, a, o, p_, code: (codes.append(code), real_fail(db_, a, o, p_, code))[1])
    db = ClaimDb([1])                         # the failure UPDATE (after the claim error) marks the row
    assert service.run_analysis(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: db) == "failed"
    assert run_env["chunks"] == [] and run_env["inserts"] == []              # no analysis work at all
    assert run_env["audits"] == ["sbom.vulnerability_analysis_failed"]
    assert codes == ["claim_failed"]
    assert "error_code=%(error_code)s" in db.statements[-1][1] and "status IN" in db.statements[-1][1].split("WHERE", 1)[1]
    assert db.closed and not any(e.startswith("connection") for e in db.events)


def test_a_claim_error_whose_failure_cannot_be_recorded_returns_error_without_events(run_env):
    db = ClaimDb([1], raise_at=2)            # the failure UPDATE fails as well
    assert service.run_analysis(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: db) == "error"
    assert run_env["chunks"] == [] and run_env["audits"] == [] and db.closed


def test_a_claim_of_zero_rows_is_skipped_without_events(run_env):
    db = RunDb(claim_rows=0)
    assert service.run_analysis(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: db) == "skipped"
    assert run_env["chunks"] == [] and run_env["audits"] == []


def test_the_executor_slot_is_released_after_a_claim_error(run_env):
    import time
    ex = AnalysisExecutor()
    reservation = ex.reserve()
    assert ex.admitted == 1
    ex.submit(reservation, service.run_analysis, uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), lambda: ClaimDb([1]))
    deadline = time.monotonic() + 5
    while ex.admitted and time.monotonic() < deadline:
        time.sleep(0.01)
    assert ex.admitted == 0 and run_env["chunks"] == []


# ---------------------------------------------------------------- Low findings: one CVSS band table for display and filter

BOUNDARIES = {0.0: "low", 0.1: "low", 3.9: "low", 4.0: "medium", 6.9: "medium", 7.0: "high", 8.9: "high", 9.0: "critical", 10.0: "critical"}


@pytest.mark.parametrize("score,band", sorted(BOUNDARIES.items()))
def test_every_cvss_score_has_exactly_one_band_and_the_filter_agrees(score, band):
    from app.modules.sbom_vulnerabilities import routes
    assert repo.severity_band(score) == band == routes._severity_band(score)
    inside = [b for b, (lower, upper) in repo.SEVERITY_BANDS.items() if score >= lower and (upper is None or score < upper)]
    assert inside == [band]                                   # the filter predicate selects it in exactly one band


def test_a_missing_score_stays_unscored():
    assert repo.severity_band(None) == "unscored"


@pytest.mark.parametrize("band,expected", [("low", ("max_score >= 0.0", "max_score < 4.0")), ("medium", ("max_score >= 4.0", "max_score < 7.0")),
                                          ("high", ("max_score >= 7.0", "max_score < 9.0")), ("critical", ("max_score >= 9.0",)),
                                          ("unscored", ("max_score IS NULL",))])
def test_the_severity_filter_sql_uses_the_same_half_open_bands(band, expected):
    from sqlalchemy.dialects import postgresql
    captured = []

    class Db:
        def execute(self, stmt):
            captured.append(" ".join(str(stmt.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True})).split()))
            return SimpleNamespace(scalar_one=lambda: 0, mappings=lambda: SimpleNamespace(all=lambda: []))

    analysis = SimpleNamespace(id=uuid.uuid4(), project_id=uuid.uuid4())
    repo.list_vulnerabilities(Db(), analysis, q=None, match_class=None, ecosystem=None, source=None, severity=band,
                              sort="severity", limit=10, offset=0)
    where = captured[1].rsplit(" WHERE ", 1)[1]
    for part in expected:
        assert f"g.{part}" in where, (band, where)
    if band == "critical":
        assert "g.max_score <" not in where
