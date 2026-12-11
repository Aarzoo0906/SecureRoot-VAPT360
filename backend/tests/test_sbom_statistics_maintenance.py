"""Planner-statistics maintenance (migration d3f5b7c9e1a2, app/db/maintenance.py), tested against PostgreSQL.

Privilege-sensitive checks run as the real roles (`SET LOCAL ROLE vapt360_app` / `vapt360_worker` /
`vapt360_stats_maint` inside a savepoint), never only as the owner the fixtures use. The concurrency check uses two
real connections. Calls that ANALYZE do so inside the test transaction (rolled back; PostgreSQL keeps only the
statistics side effects, which is what the function is for).
"""
from __future__ import annotations

import importlib.util
import logging
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.config import BACKEND_DIR, get_settings
from app.db import maintenance
from tests.test_rls import AsRole

MAINT = "vapt360_stats_maint"
FN = "public.sbom_refresh_planner_statistics(text, bigint, bigint)"
DECIDE = "public.sbom_statistics_maintenance_decision(real, boolean, bigint)"
TABLES = ("sbom_components", "sbom_vulnerability_component_results", "sbom_component_vulnerability_matches",
          "vex_statements", "vex_statement_components")
ANALYSIS = ("public.sbom_components", "public.sbom_vulnerability_component_results", "public.sbom_component_vulnerability_matches")
VEX = ("public.vex_statements", "public.vex_statement_components")
PRIVS = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
CALL = "SELECT table_name, outcome, changed_rows, threshold FROM public.sbom_refresh_planner_statistics(:s, :p, :q)"


def _sqlstate(exc: DBAPIError) -> str | None:
    return getattr(exc.orig, "sqlstate", None)


def _fails(db, sql, sqlstate, **params):
    sp = db.begin_nested()
    try:
        with pytest.raises(DBAPIError) as err:
            db.execute(text(sql), params)
        assert _sqlstate(err.value) == sqlstate, (sql, _sqlstate(err.value), str(err.value).splitlines()[0])
    finally:
        sp.rollback()


def _migration_owner(db) -> str:
    return db.execute(text("SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'alembic_version'")).scalar()


def _app_grants() -> dict[str, str]:
    """What the creating migrations granted vapt360_app on these tables (authoritative source)."""
    grants = {}
    for pattern in ("*-a7c9e2f4b6d8_sbom_management.py", "*-e3b5d7f9a1c4_sbom_vulnerability_analysis.py", "*-a4c6e8f0b2d1_sbom_vex.py"):
        path = next((BACKEND_DIR / "alembic" / "versions").glob(pattern))
        spec = importlib.util.spec_from_file_location(path.stem.replace("-", "_"), path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        grants.update({t: g for t, g in module.APP_GRANTS.items() if t in TABLES})
    return grants


def _privileges(db, role, table):
    return {p for p in PRIVS if db.execute(text("SELECT has_table_privilege(:r, :t, :p)"),
                                           {"r": role, "t": f"public.{table}", "p": p}).scalar()}


# ---------------------------------------------------------------- the role

def test_the_maintenance_role_has_no_privileged_attribute_and_no_membership(db):
    row = db.execute(text("SELECT rolsuper, rolcanlogin, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication, rolinherit "
                          "FROM pg_roles WHERE rolname = :r"), {"r": MAINT}).one()
    assert tuple(row) == (False,) * 7
    assert db.execute(text("SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid IN (m.member, m.roleid) "
                           "WHERE r.rolname = :r"), {"r": MAINT}).scalar() == 0
    owner = _migration_owner(db)
    for mode in ("MEMBER", "USAGE", "SET"):
        assert db.execute(text("SELECT pg_has_role(:m, :o, :mode)"), {"m": MAINT, "o": owner, "mode": mode}).scalar() is False
    assert db.execute(text("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = current_database()")).scalar() != MAINT
    assert db.execute(text("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'public'")).scalar() != MAINT


def test_the_role_owns_exactly_the_five_tables_and_the_two_functions(db):
    owned = db.execute(text("SELECT c.relname FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner "
                            "WHERE r.rolname = :r AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')"), {"r": MAINT}).scalars().all()
    assert sorted(owned) == sorted(TABLES)
    functions = db.execute(text("SELECT p.proname, p.prosecdef, p.proconfig FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner "
                                "WHERE r.rolname = :r ORDER BY 1"), {"r": MAINT}).all()
    assert [(f.proname, f.prosecdef) for f in functions] == [("sbom_refresh_planner_statistics", True),
                                                               ("sbom_statistics_maintenance_decision", False)]
    assert all(f.proconfig == ["search_path=pg_catalog, pg_temp"] for f in functions)


def test_only_the_application_role_may_execute_the_function(db):
    def can(role, fn):
        return db.execute(text("SELECT has_function_privilege(:r, :f, 'EXECUTE')"), {"r": role, "f": fn}).scalar()
    assert can("vapt360_app", FN) is True
    assert can("vapt360_worker", FN) is False and can("public", FN) is False
    assert not any(can(role, DECIDE) for role in ("vapt360_app", "vapt360_worker", "public"))
    acl = db.execute(text("SELECT proacl::text[] FROM pg_proc WHERE oid = CAST(:f AS regprocedure)"), {"f": FN}).scalar()
    assert not any(entry.startswith("=") for entry in acl), acl          # no PUBLIC entry
    # vapt360_app gains EXECUTE on this function only (no other function owned by the maintenance role)
    granted = db.execute(text("SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner "
                              "WHERE r.rolname = :m AND has_function_privilege('vapt360_app', p.oid, 'EXECUTE')"), {"m": MAINT}).scalars().all()
    assert granted == ["sbom_refresh_planner_statistics(text,bigint,bigint)"]


def test_worker_and_public_cannot_execute_it(db):
    with AsRole(db, role="vapt360_worker"):
        _fails(db, CALL, "42501", s="analysis", p=0, q=0)


def test_the_maintenance_role_cannot_escalate_or_touch_other_tables(db):
    """Run AS vapt360_stats_maint. (Switching back with SET ROLE is not tested here: PostgreSQL checks SET ROLE against
    the SESSION user - the superuser test login - not the current role; the role's own ability to become the owner is
    asserted with pg_has_role(..., 'SET') above, and PostgreSQL forbids SET ROLE inside SECURITY DEFINER functions.)"""
    for sql, state in (("CREATE ROLE stats_probe_escalation NOLOGIN", "42501"),
                       ("CREATE SCHEMA stats_probe_escalation", "42501"),   # (CREATEDB is an attribute: asserted above)
                       ("CREATE TABLE public.stats_probe_escalation (id int)", "42501"),
                       ("LOCK TABLE public.sbom_documents IN SHARE UPDATE EXCLUSIVE MODE NOWAIT", "42501"),
                       ("SELECT count(*) FROM public.findings", "42501"), ("ALTER ROLE vapt360_stats_maint SUPERUSER", "42501")):
        sp = db.begin_nested()
        try:
            db.execute(text(f"SET LOCAL ROLE {MAINT}"))
            _fails(db, sql, state)
        finally:
            sp.rollback()


def test_ownership_transfer_preserved_grants_rls_and_tenant_isolation(db):
    expected = _app_grants()
    for table in TABLES:
        flags = db.execute(text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = CAST(:t AS regclass)"),
                           {"t": f"public.{table}"}).one()
        assert tuple(flags) == (True, False), table
        assert db.execute(text("SELECT count(*) FROM pg_policies WHERE schemaname = 'public' AND tablename = :t "
                               "AND policyname = 'tenant_isolation'"), {"t": table}).scalar() == 1
        assert _privileges(db, "vapt360_app", table) == {p.strip() for p in expected[table].split(",")}, table
        assert _privileges(db, "vapt360_worker", table) == set(), table
    with AsRole(db, org=uuid.uuid4()):                     # an organisation with no rows sees none of them
        for table in TABLES:
            assert db.execute(text(f"SELECT count(*) FROM public.{table}")).scalar() == 0


# ---------------------------------------------------------------- the function

@pytest.mark.parametrize("scope", ["", "ANALYSIS", "analysis; DROP TABLE findings", "public.findings", "catalogue", None])
def test_unknown_scopes_are_rejected(db, scope):
    with AsRole(db, org=uuid.uuid4()):
        _fails(db, CALL, "22023", s=scope, p=0, q=0)


@pytest.mark.parametrize("p,q", [(-1, 0), (0, -5), (None, 0), (0, None), (1_000_000_001, 0)])
def test_invalid_row_counts_are_rejected(db, p, q):
    with AsRole(db, org=uuid.uuid4()):
        _fails(db, CALL, "22023", s="vex", p=p, q=q)


@pytest.mark.parametrize("reltuples,ever,changed,expected", [
    (100000, True, 999, "not_needed"),            # below the absolute minimum: auto-analyse's job
    (-1, False, 999, "not_needed"),
    (-1, False, 1000, "missing_statistics"),      # never analysed (reltuples -1)
    (0, False, 5000, "missing_statistics"),       # vacuumed while empty, never analysed
    (100000, True, 1000, "threshold_reached"),    # 1 % of 100,000
    (100000, True, 999, "not_needed"),
    (1000000, True, 9999, "not_needed"),          # below 1 % of 1,000,000
    (1000000, True, 10000, "threshold_reached"),
    (0, True, 1000, "threshold_reached"),         # analysed while empty: any change >= the minimum
    (5000, True, 5000, "threshold_reached"),
    (None, None, None, "not_needed"),
])
def test_the_decision_rule(db, reltuples, ever, changed, expected):
    assert db.execute(text(f"SELECT {DECIDE.split('(')[0]}(CAST(:r AS real), :e, CAST(:c AS bigint))"),
                      {"r": reltuples, "e": ever, "c": changed}).scalar() == expected


def _last_analyze(db, table):
    db.execute(text("SELECT pg_stat_clear_snapshot()"))
    return db.execute(text("SELECT pg_stat_get_last_analyze_time(CAST(:t AS regclass))"), {"t": table}).scalar()


def test_the_application_role_runs_it_and_statistics_really_change(db):
    before = {t: _last_analyze(db, t) for t in VEX}
    with AsRole(db, org=uuid.uuid4()) as r:
        rows = db.execute(text(CALL), {"s": "vex", "p": 1_000_000, "q": 1_000_000}).all()
        assert r.scalar("SELECT current_user") == "vapt360_app"
    assert [row.table_name for row in rows] == list(VEX)
    assert {row.outcome for row in rows} == {"analysed"}
    assert all(row.changed_rows == 1_000_000 for row in rows)
    after = {t: _last_analyze(db, t) for t in VEX}
    assert all(after[t] is not None and (before[t] is None or after[t] > before[t]) for t in VEX), (before, after)


def test_below_the_threshold_nothing_is_analysed(db):
    with AsRole(db, org=uuid.uuid4()):
        rows = db.execute(text(CALL), {"s": "analysis", "p": 0, "q": 0}).all()
    assert [row.table_name for row in rows] == list(ANALYSIS)
    for row in rows:
        # nothing changed by "this operation"; whatever the table's own counters say, the rule decides - and a
        # 'not_needed' row is never analysed
        decided = db.execute(text(f"SELECT {DECIDE.split('(')[0]}(c.reltuples, true, :n) FROM pg_class c "
                                  "WHERE c.oid = CAST(:t AS regclass)"), {"n": row.changed_rows, "t": row.table_name}).scalar()
        if row.changed_rows < 1000:
            assert row.outcome == "not_needed" and decided == "not_needed"


def test_a_concurrently_locked_table_is_reported_skipped_never_analysed(test_engine):
    holder = test_engine.connect()
    caller = test_engine.connect()
    try:
        holder.begin()
        holder.execute(text("LOCK TABLE public.sbom_vulnerability_component_results IN SHARE UPDATE EXCLUSIVE MODE"))
        caller.begin()
        caller.execute(text("SET LOCAL ROLE vapt360_app"))
        caller.execute(text("SELECT set_config('app.org_id', :o, true), set_config('app.scope', 'tenant', true)"),
                       {"o": str(uuid.uuid4())})
        caller.execute(text("SET LOCAL lock_timeout = '5s'"))   # NOWAIT must not need it; fails the test instead of hanging
        rows = {r.table_name: r.outcome for r in caller.execute(text(CALL), {"s": "analysis", "p": 1_000_000, "q": 1_000_000})}
        assert rows["public.sbom_vulnerability_component_results"] == "skipped_locked"
        assert rows["public.sbom_component_vulnerability_matches"] == "analysed"
    finally:
        caller.rollback()
        holder.rollback()
        caller.close()
        holder.close()


# ---------------------------------------------------------------- the application helper

@pytest.fixture
def maintenance_on(monkeypatch):
    monkeypatch.setattr(get_settings(), "feature_sbom_statistics_maintenance_enabled", True)


def _boom():
    raise AssertionError("must not open a session")


def test_disabled_by_default_and_then_does_nothing():
    assert get_settings().feature_sbom_statistics_maintenance_enabled is False
    assert maintenance.refresh_after_commit("analysis", organization_id=uuid.uuid4(), primary_rows=10**6, secondary_rows=10**6,
                                            session_factory=_boom) is None


def test_refuses_while_the_callers_transaction_is_open(db, maintenance_on, caplog):
    db.execute(text("SELECT 1"))
    assert db.in_transaction()
    with caplog.at_level(logging.ERROR, logger="vapt360.db.maintenance"):
        assert maintenance.refresh_after_commit("vex", organization_id=uuid.uuid4(), primary_rows=5000, secondary_rows=5000,
                                                committed_session=db, session_factory=_boom) == []
    assert "transaction is still open" in caplog.text


@pytest.mark.parametrize("scope,p", [("catalogue", 1), ("analysis", -1), ("vex", 10**10)])
def test_invalid_arguments_are_refused_without_a_session(maintenance_on, scope, p):
    assert maintenance.refresh_after_commit(scope, organization_id=uuid.uuid4(), primary_rows=p, secondary_rows=0,
                                            session_factory=_boom) == []


def test_any_failure_is_logged_and_never_raised(maintenance_on, caplog):
    def broken():
        raise ConnectionError("database unavailable")
    with caplog.at_level(logging.WARNING, logger="vapt360.db.maintenance"):
        assert maintenance.refresh_after_commit("analysis", organization_id=uuid.uuid4(), primary_rows=1, secondary_rows=1,
                                                session_factory=broken) == []
    assert "failed: ConnectionError" in caplog.text and "committed data unaffected" in caplog.text


def test_runs_as_the_application_role_in_its_own_session(test_engine, maintenance_on, monkeypatch):
    """Real session factory, real `rls.after_begin` hook with DB_SESSION_ROLE=vapt360_app: what production does."""
    from sqlalchemy.orm import Session
    monkeypatch.setattr(get_settings(), "db_session_role", "vapt360_app")
    seen = []
    real = maintenance._REFRESH

    class Probe(Session):
        def execute(self, statement, *a, **kw):
            if statement is real:
                seen.append(super().execute(text("SELECT current_user, current_setting('app.scope')")).one())
            return super().execute(statement, *a, **kw)
    outcomes = maintenance.refresh_after_commit("vex", organization_id=uuid.uuid4(), primary_rows=0, secondary_rows=0,
                                                session_factory=lambda: Probe(test_engine, expire_on_commit=False))
    assert seen and tuple(seen[0]) == ("vapt360_app", "tenant")
    assert [o.table for o in outcomes] == list(VEX) and all(o.outcome in maintenance.OUTCOMES for o in outcomes)


def test_a_function_error_is_contained(test_engine, maintenance_on, monkeypatch, caplog):
    from sqlalchemy.orm import Session
    monkeypatch.setattr(maintenance, "_REFRESH", text("SELECT * FROM public.sbom_refresh_planner_statistics('nope', 0, 0)"))
    with caplog.at_level(logging.WARNING, logger="vapt360.db.maintenance"):
        assert maintenance.refresh_after_commit("vex", organization_id=uuid.uuid4(), primary_rows=0, secondary_rows=0,
                                                session_factory=lambda: Session(test_engine)) == []
    assert "SQLSTATE 22023" in caplog.text


# ---------------------------------------------------------------- integration: after the commit, never before

def test_analysis_runs_maintenance_only_after_its_commit_and_a_failure_keeps_the_results(test_engine, committed_project,
                                                                                          maintenance_on, monkeypatch, caplog):
    from sqlalchemy.orm import Session

    from app.modules.sbom_vulnerabilities import repository as repo
    from app.modules.sbom_vulnerabilities import service
    from app.modules.sbom_vulnerabilities.evaluation import ComponentRow
    org, _, project = committed_project
    with test_engine.begin() as c:
        aid = c.execute(text("INSERT INTO sbom_vulnerability_analyses (organization_id, project_id, status) "
                             "VALUES (:o, :p, 'queued') RETURNING id"), {"o": org, "p": project}).scalar()
    key = "a" * 64
    monkeypatch.setattr(repo, "inventory_state", lambda db, pid: (1, None, 1))
    monkeypatch.setattr(repo, "catalogue_state", lambda db: (None, 1))
    monkeypatch.setattr(repo, "component_chunk", lambda db, pid, after, limit=repo.CHUNK:
                        [] if after else [ComponentRow(key, "pkg:npm/stats-probe@1.0.0", None, "1.0.0")])
    monkeypatch.setattr(repo, "osv_candidates", lambda db, packages: repo.Candidates())
    monkeypatch.setattr(repo, "nvd_candidates", lambda db, pairs: repo.Candidates())
    calls = []
    real = maintenance.refresh_after_commit

    def observed(scope, **kw):
        with test_engine.connect() as other:                 # what another session sees at that moment
            status = other.execute(text("SELECT status FROM sbom_vulnerability_analyses WHERE id = :i"), {"i": aid}).scalar()
        calls.append((scope, kw["committed_session"].in_transaction(), status, kw["primary_rows"], kw["secondary_rows"]))
        monkeypatch.setattr(maintenance, "_REFRESH", text("SELECT * FROM public.sbom_refresh_planner_statistics('broken', 0, 0)"))
        return real(scope, **kw)
    monkeypatch.setattr(maintenance, "refresh_after_commit", observed)
    with caplog.at_level(logging.WARNING, logger="vapt360.db.maintenance"):
        status = service.run_analysis(aid, org, project, lambda: Session(test_engine, expire_on_commit=False))
    assert status == "completed"
    assert calls == [("analysis", False, "completed", 1, 0)]          # after the commit, outside the transaction
    assert "statistics maintenance (analysis) failed" in caplog.text
    with test_engine.connect() as c:                                 # the failure rolled back nothing
        assert c.execute(text("SELECT status FROM sbom_vulnerability_analyses WHERE id = :i"), {"i": aid}).scalar() == "completed"
        assert c.execute(text("SELECT count(*) FROM sbom_vulnerability_component_results WHERE analysis_id = :i"),
                         {"i": aid}).scalar() == 1


def test_vex_import_runs_maintenance_after_its_commit(db, vex, people, project_a, seeded, maintenance_on, monkeypatch):
    calls = []
    real = maintenance.refresh_after_commit

    def observed(scope, **kw):
        calls.append((scope, kw["committed_session"].in_transaction(), kw["primary_rows"], kw["secondary_rows"]))
        return real(scope, **kw)
    monkeypatch.setattr(maintenance, "refresh_after_commit", observed)
    out = upload(vex, people["analyst"], project_a, openvex([st(LODASH), st("pkg:npm/p2b-left-pad@1.3.0", status="fixed")]))
    assert out["import_status"] == "completed" and out["statement_count"] == 2
    assert calls == [("vex", False, 2, 2)]


def test_a_rejected_or_failed_import_never_runs_maintenance(db, vex, people, project_a, seeded, maintenance_on, monkeypatch):
    calls = []
    monkeypatch.setattr(maintenance, "refresh_after_commit", lambda scope, **kw: calls.append(scope))
    upload(vex, people["analyst"], project_a, b'{"not": "vex"}', expect="failed")
    assert calls == []


from tests.test_sbom_vex_database import (  # noqa: E402,F401  (fixtures and helpers of the VEX database suite)
    LODASH, _inline_imports, _no_rate_limit, openvex, people, seeded, st, upload, vex,
)
from tests.test_sbom_vuln_database import committed_project  # noqa: E402,F401
