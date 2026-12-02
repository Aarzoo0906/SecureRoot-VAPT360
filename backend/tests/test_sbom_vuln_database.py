"""Phase 2A tables in PostgreSQL (migrations c8e1a3f5b7d9 and e3b5d7f9a1c4):
catalogue privileges, tenant RLS of the analysis tables, grants and
constraints.

DATABASE-BACKED. Like every such test it runs through tests/conftest.py,
which upgrades TEST_DATABASE_URL to head at session start: run it only
against an approved disposable database (Phase 2A validation, 2026-12-01).

Fixture rows are written as the table owner (RLS bypassed) inside the
per-test transaction that conftest rolls back; access is then checked as the
restricted roles (tests/test_rls.py pattern).
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.models.sbom_vulnerability import (
    MAX_EVIDENCE_BYTES, SbomComponentVulnerabilityMatch, SbomVulnerabilityAnalysis, SbomVulnerabilityComponentResult,
)
from app.models.vulnerability import VulnSourceRecord
from tests.test_multitenancy import tenant_b  # noqa: F401  (fixture)
from tests.test_rls import AsRole

CATALOGUE = ("vuln_sync_runs", "vuln_source_records", "vuln_aliases", "vuln_affected_packages", "vuln_severities", "vuln_references")
ANALYSIS = ("sbom_vulnerability_analyses", "sbom_vulnerability_component_results", "sbom_component_vulnerability_matches")
PRIVS = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
APP_EXPECTED = {
    **{t: {"SELECT"} for t in CATALOGUE},
    "sbom_vulnerability_analyses": {"SELECT", "INSERT", "UPDATE"},
    "sbom_vulnerability_component_results": {"SELECT", "INSERT"},
    "sbom_component_vulnerability_matches": {"SELECT", "INSERT"},
}
NOW = datetime(2026, 12, 1, tzinfo=UTC)


def _key(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


def _privileges(db, role: str, table: str) -> set[str]:
    return {p for p in PRIVS if db.execute(text("SELECT has_table_privilege(:r, :t, :p)"),
                                           {"r": role, "t": f"public.{table}", "p": p}).scalar()}


def _rejected(db, *rows, exc=IntegrityError):
    sp = db.begin_nested()
    try:
        with pytest.raises(exc):
            db.add_all(rows)
            db.flush()
    finally:
        sp.rollback()


def _record(db, source="osv", source_id="GHSA-vvvv-rrrr-qqqq", status="active"):
    rec = VulnSourceRecord(source=source, source_id=source_id, canonical_id=source_id, status=status, modified_at=NOW,
                           raw_sha256="0" * 64)
    db.add(rec)
    db.flush()
    return rec


def _analysis(db, project, status="completed", **kw):
    values = dict(organization_id=project.organization_id, project_id=project.id, status=status)
    if status == "completed":
        values["completed_at"] = NOW
    if status == "failed":
        values.update(failed_at=NOW, error_code="analysis_failed")
    values.update(kw)
    a = SbomVulnerabilityAnalysis(**values)
    db.add(a)
    db.flush()
    return a


def _result(analysis, key, **kw):
    return SbomVulnerabilityComponentResult(**({"analysis_id": analysis.id, "organization_id": analysis.organization_id,
                                                "project_id": analysis.project_id, "identity_key": key,
                                                "identification_status": "identified", "identifier_kind": "purl"} | kw))


def _match(analysis, key, record, **kw):
    return SbomComponentVulnerabilityMatch(**({"analysis_id": analysis.id, "organization_id": analysis.organization_id,
                                               "project_id": analysis.project_id, "identity_key": key,
                                               "source_record_id": record.id, "source": record.source,
                                               "source_id": record.source_id, "canonical_id": record.canonical_id,
                                               "match_class": "confirmed", "fixed_versions": [], "reasons": [], "evidence": {}} | kw))


@pytest.fixture
def two_tenants(db, tenant_b, project_a):
    """One completed analysis with a result and a match in each organisation."""
    record = _record(db)
    out = {"record": record}
    for label, project in (("a", project_a), ("b", tenant_b["project"])):
        analysis = _analysis(db, project)
        key = _key(label)
        db.add(_result(analysis, key))
        db.flush()
        match = _match(analysis, key, record)
        db.add(match)
        db.flush()
        out[label] = {"project": project, "analysis": analysis, "key": key, "match": match, "org": project.organization_id}
    return out


# ---------------------------------------------------------------- schema and privileges

def test_catalogue_is_global_without_rls_and_read_only_for_the_application(db):
    rls = dict(db.execute(text("SELECT relname, relrowsecurity FROM pg_class WHERE relname = ANY(:t)"), {"t": list(CATALOGUE)}).all())
    assert rls == {t: False for t in CATALOGUE}
    for table in CATALOGUE:
        assert _privileges(db, "vapt360_app", table) == APP_EXPECTED[table], table
        assert _privileges(db, "vapt360_worker", table) == set(), table
        assert _privileges(db, "public", table) == set(), table


def test_analysis_tables_have_the_tenant_project_policy_and_exact_grants(db):
    rows = {r.relname: (r.relrowsecurity, r.relforcerowsecurity) for r in db.execute(text(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = ANY(:t)"), {"t": list(ANALYSIS)})}
    # Same convention as the Phase 1 SBOM tables: RLS enabled, not forced (the owner runs migrations only).
    phase1 = db.execute(text("SELECT relforcerowsecurity FROM pg_class WHERE relname = 'sbom_documents'")).scalar()
    assert rows == {t: (True, phase1) for t in ANALYSIS}
    policies = db.execute(text("SELECT tablename, policyname, cmd, qual, with_check FROM pg_policies WHERE tablename = ANY(:t)"),
                          {"t": list(ANALYSIS)}).all()
    assert sorted(p.tablename for p in policies) == sorted(ANALYSIS)
    for p in policies:
        assert p.policyname == "tenant_isolation" and p.cmd == "ALL"
        for expr in (p.qual, p.with_check):
            assert "app_current_scope() = 'tenant'" in expr and "app_current_org()" in expr and "projects" in expr
    for table in ANALYSIS:
        assert _privileges(db, "vapt360_app", table) == APP_EXPECTED[table], table
        assert _privileges(db, "vapt360_worker", table) == set(), table
        assert _privileges(db, "public", table) == set(), table


def test_primary_keys_are_uuids_and_named_indexes_exist(db):
    for table in CATALOGUE + ANALYSIS:
        pk = db.execute(text("SELECT a.attname, format_type(a.atttypid, a.atttypmod) FROM pg_index i "
                             "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) "
                             "WHERE i.indrelid = CAST(:t AS regclass) AND i.indisprimary"), {"t": table}).all()
        assert [tuple(r) for r in pk] == [("id", "uuid")], table
    indexes = set(db.execute(text("SELECT indexname FROM pg_indexes WHERE tablename = ANY(:t)"), {"t": list(ANALYSIS)}).scalars())
    assert {"uq_sbom_vulnerability_analyses_project_active", "ix_sbom_vuln_component_results_project_identity",
            "ix_sbom_vuln_matches_analysis_canonical", "ix_sbom_vuln_matches_source_record"} <= indexes
    partial = db.execute(text("SELECT indexdef FROM pg_indexes WHERE indexname = 'uq_sbom_vulnerability_analyses_project_active'")).scalar()
    assert "UNIQUE" in partial and "queued" in partial and "running" in partial


# ---------------------------------------------------------------- application role on the catalogue

def test_application_reads_but_never_writes_the_catalogue(db, two_tenants, admin):
    rid = two_tenants["record"].id
    with AsRole(db, org=admin.organization_id) as r:
        assert r.scalar("SELECT count(*) FROM vuln_source_records WHERE id = :i", i=rid) == 1
    for sql in ("INSERT INTO vuln_aliases (record_id, alias, alias_type) VALUES (:i, 'CVE-2098-9000', 'cve')",
                "UPDATE vuln_source_records SET status = 'withdrawn' WHERE id = :i",
                "DELETE FROM vuln_source_records WHERE id = :i"):
        with AsRole(db, org=admin.organization_id) as r:
            with pytest.raises(DBAPIError, match="permission denied"):
                r.db.execute(text(sql), {"i": rid})


def test_worker_role_cannot_touch_catalogue_or_analysis_tables(db, two_tenants):
    for table in CATALOGUE + ANALYSIS:
        with AsRole(db, role="vapt360_worker", org=None, scope="worker") as r:
            with pytest.raises(DBAPIError, match="permission denied"):
                r.db.execute(text(f"SELECT 1 FROM {table} LIMIT 1")).all()


# ---------------------------------------------------------------- tenant isolation

def test_each_organisation_sees_only_its_own_analysis_rows(db, two_tenants):
    for mine, other in (("a", "b"), ("b", "a")):
        me, them = two_tenants[mine], two_tenants[other]
        with AsRole(db, org=me["org"]) as r:
            assert r.scalar("SELECT count(*) FROM sbom_vulnerability_analyses WHERE id = :i", i=me["analysis"].id) == 1
            assert r.scalar("SELECT count(*) FROM sbom_vulnerability_component_results WHERE analysis_id = :i", i=me["analysis"].id) == 1
            assert r.scalar("SELECT count(*) FROM sbom_component_vulnerability_matches WHERE id = :i", i=me["match"].id) == 1
            assert r.scalar("SELECT count(*) FROM sbom_vulnerability_analyses WHERE id = :i", i=them["analysis"].id) == 0
            assert r.scalar("SELECT count(*) FROM sbom_vulnerability_component_results WHERE analysis_id = :i", i=them["analysis"].id) == 0
            assert r.scalar("SELECT count(*) FROM sbom_component_vulnerability_matches WHERE id = :i", i=them["match"].id) == 0
            assert r.scalar("SELECT count(*) FROM sbom_component_vulnerability_matches WHERE organization_id = :o", o=them["org"]) == 0


@pytest.mark.parametrize("scope", ["platform", "auth", "none", "worker"])
def test_non_tenant_scopes_see_no_analysis_rows(db, two_tenants, scope):
    with AsRole(db, org=None, scope=scope) as r:
        for table in ANALYSIS:
            assert r.scalar(f"SELECT count(*) FROM {table}") == 0, (scope, table)


def test_a_tenant_cannot_write_into_another_organisation_or_its_projects(db, two_tenants):
    a, b = two_tenants["a"], two_tenants["b"]
    insert = ("INSERT INTO sbom_vulnerability_analyses (organization_id, project_id, status) "
              "VALUES (:o, :p, 'queued')")
    for org, project in ((b["org"], b["project"].id),      # the other organisation outright
                         (a["org"], b["project"].id)):     # own organisation id, foreign project
        with AsRole(db, org=a["org"]) as r:
            with pytest.raises(DBAPIError, match="row-level security"):
                r.db.execute(text(insert), {"o": org, "p": project})
    with AsRole(db, org=a["org"]) as r:
        assert r.db.execute(text("UPDATE sbom_vulnerability_analyses SET error_code = 'x' WHERE id = :i"),
                            {"i": b["analysis"].id}).rowcount == 0


def test_application_cannot_change_or_delete_stored_results(db, two_tenants):
    a = two_tenants["a"]
    for sql in ("UPDATE sbom_vulnerability_component_results SET confirmed_count = 9 WHERE analysis_id = :i",
                "UPDATE sbom_component_vulnerability_matches SET match_class = 'probable' WHERE analysis_id = :i",
                "DELETE FROM sbom_component_vulnerability_matches WHERE analysis_id = :i",
                "DELETE FROM sbom_vulnerability_component_results WHERE analysis_id = :i",
                "DELETE FROM sbom_vulnerability_analyses WHERE id = :i"):
        with AsRole(db, org=a["org"]) as r:
            with pytest.raises(DBAPIError, match="permission denied"):
                r.db.execute(text(sql), {"i": a["analysis"].id})


def test_the_application_role_can_run_the_analysis_write_path_in_its_own_tenant(db, two_tenants):
    a, record = two_tenants["a"], two_tenants["record"]
    with AsRole(db, org=a["org"]) as r:
        new = r.db.execute(text("INSERT INTO sbom_vulnerability_analyses (organization_id, project_id, status) "
                                "VALUES (:o, :p, 'queued') RETURNING id"), {"o": a["org"], "p": a["project"].id}).scalar()
        r.db.execute(text("UPDATE sbom_vulnerability_analyses SET status = 'running', started_at = now() WHERE id = :i"), {"i": new})
        r.db.execute(text("INSERT INTO sbom_vulnerability_component_results (analysis_id, organization_id, project_id, identity_key, "
                          "identification_status, identifier_kind) VALUES (:i, :o, :p, :k, 'identified', 'purl')"),
                     {"i": new, "o": a["org"], "p": a["project"].id, "k": _key("new")})
        r.db.execute(text("INSERT INTO sbom_component_vulnerability_matches (analysis_id, organization_id, project_id, identity_key, "
                          "source_record_id, source, source_id, canonical_id, match_class) "
                          "VALUES (:i, :o, :p, :k, :r, 'osv', 'GHSA-vvvv-rrrr-qqqq', 'GHSA-vvvv-rrrr-qqqq', 'confirmed')"),
                     {"i": new, "o": a["org"], "p": a["project"].id, "k": _key("new"), "r": record.id})
        r.db.execute(text("UPDATE sbom_vulnerability_analyses SET status = 'completed', completed_at = now() WHERE id = :i"), {"i": new})
        assert r.scalar("SELECT count(*) FROM sbom_component_vulnerability_matches WHERE analysis_id = :i", i=new) == 1


# ---------------------------------------------------------------- constraints

def test_only_one_queued_or_running_analysis_per_project(db, project_a):
    _analysis(db, project_a)                                   # completed: does not count
    _analysis(db, project_a, status="queued")
    _rejected(db, SbomVulnerabilityAnalysis(organization_id=project_a.organization_id, project_id=project_a.id, status="running"))
    _analysis(db, project_a, status="failed")                  # failed ones do not count either


def test_status_timestamps_and_error_codes_are_consistent(db, project_a):
    base = dict(organization_id=project_a.organization_id, project_id=project_a.id)
    _rejected(db, SbomVulnerabilityAnalysis(**base, status="completed"))                         # no completed_at
    _rejected(db, SbomVulnerabilityAnalysis(**base, status="failed", failed_at=NOW))             # no error code
    _rejected(db, SbomVulnerabilityAnalysis(**base, status="failed", failed_at=NOW, error_code="Bad Code!"))
    _rejected(db, SbomVulnerabilityAnalysis(**base, status="paused"))
    _rejected(db, SbomVulnerabilityAnalysis(**base, status="completed", completed_at=NOW, component_count=-1))


def test_matches_must_belong_to_a_result_of_the_same_analysis_and_project(db, two_tenants):
    a, b, record = two_tenants["a"], two_tenants["b"], two_tenants["record"]
    _rejected(db, _match(a["analysis"], _key("no-result"), record))                       # no component result
    _rejected(db, _result(a["analysis"], _key("x"), project_id=b["project"].id))          # analysis of another project
    _rejected(db, _match(a["analysis"], a["key"], record, project_id=b["project"].id))


def test_only_osv_confirms_and_evidence_is_bounded(db, two_tenants):
    a = two_tenants["a"]
    nvd = _record(db, source="nvd", source_id="CVE-2098-9001")
    _rejected(db, _match(a["analysis"], a["key"], nvd, match_class="confirmed"))
    _rejected(db, _match(a["analysis"], a["key"], nvd, match_class="no_match"))
    _rejected(db, _match(a["analysis"], a["key"], nvd, match_class="probable", evidence={"x": "y" * MAX_EVIDENCE_BYTES}))
    _rejected(db, _match(a["analysis"], a["key"], two_tenants["record"]))                 # duplicate (analysis, key, record)
    db.add(_match(a["analysis"], a["key"], nvd, match_class="probable", evidence={"x": "y" * 100}))
    db.flush()
    assert len(json.dumps({"x": "y" * 100})) < MAX_EVIDENCE_BYTES


def test_a_matched_catalogue_record_cannot_be_deleted(db, two_tenants):
    sp = db.begin_nested()
    try:
        with pytest.raises(IntegrityError):
            db.execute(text("DELETE FROM vuln_source_records WHERE id = :i"), {"i": two_tenants["record"].id})
    finally:
        sp.rollback()


def test_catalogue_store_values_satisfy_the_postgresql_constraints(db):
    """Regression (validation 2026-12-01): OSV records (no configuration tree) failed configurations_shape because a
    plain None was stored as JSON null. The store's own row values must insert for OSV and NVD records alike."""
    from sqlalchemy import insert

    from app.modules.sbom.catalogue import sql_store
    from app.modules.sbom.catalogue.limits import ImportLimits
    from app.modules.sbom.catalogue.nvd import parse_nvd_item
    from app.modules.sbom.catalogue.osv import parse_osv_record
    limits = ImportLimits()
    osv = parse_osv_record({"id": "GHSA-vvvv-rrrr-qqqq", "modified": "2099-01-02T00:00:00Z", "aliases": ["CVE-2098-9000"],
                            "affected": [{"package": {"ecosystem": "npm", "name": "synth"},
                                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]}]}, limits)
    nvd = parse_nvd_item({"cve": {"id": "CVE-2098-9001", "published": "2099-01-01T00:00:00.000", "lastModified": "2099-01-03T00:00:00.000",
                                  "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "x"}], "references": []}}, limits)
    for rec in (osv, nvd):
        rid = db.execute(insert(sql_store.R).values(**sql_store._record_values(rec, None)).returning(sql_store.R.c.id)).scalar_one()
        for table, values in sql_store._children(rid, rec).items():
            if values:
                db.execute(insert(table), values)
        stored = db.execute(text("SELECT configurations IS NULL, jsonb_typeof(configurations) FROM vuln_source_records WHERE id = :i"),
                            {"i": rid}).one()
        assert stored[0] is True or stored[1] == "array", (rec.source, tuple(stored))
    assert db.execute(text("SELECT configurations IS NULL FROM vuln_source_records WHERE source_id = 'GHSA-vvvv-rrrr-qqqq'")).scalar() is True


@pytest.mark.parametrize("outcome", ["completed", "failed"])
def test_clock_timestamp_records_the_statement_time_not_the_transaction_start(db, project_a, outcome):
    """Lifecycle timestamps (2026-12-01 validation finding): the completion/failure UPDATE runs late in a long
    transaction, so now() (transaction start) would record a time before the work. The service uses
    clock_timestamp(); this checks that PostgreSQL behaviour with the same expressions and a short controlled delay."""
    from sqlalchemy import func, update

    analysis = _analysis(db, project_a, status="queued")
    db.execute(update(SbomVulnerabilityAnalysis).where(SbomVulnerabilityAnalysis.id == analysis.id)
               .values(status="running", started_at=func.now()))
    db.execute(text("SELECT pg_sleep(0.05)"))                   # the analysis work inside the same transaction
    values = ({"status": "completed", "completed_at": func.clock_timestamp()} if outcome == "completed"
              else {"status": "failed", "failed_at": func.clock_timestamp(), "error_code": "analysis_failed"})
    db.execute(update(SbomVulnerabilityAnalysis).where(SbomVulnerabilityAnalysis.id == analysis.id).values(**values))
    row = db.execute(text("SELECT requested_at, started_at, completed_at, failed_at, now() AS tx_start "
                          "FROM sbom_vulnerability_analyses WHERE id = :i"), {"i": analysis.id}).one()
    finished = row.completed_at if outcome == "completed" else row.failed_at
    other = row.failed_at if outcome == "completed" else row.completed_at
    assert other is None
    assert finished.tzinfo is not None                          # timestamptz, as before
    assert row.requested_at <= row.started_at <= finished
    assert (finished - row.tx_start).total_seconds() >= 0.05    # now() would equal the transaction start


# ---------------------------------------------------------------- abandonment age and completion races (acceptance finding, Medium)

def _active(db, project, status, *, requested_ago, started_ago=None):
    """An active analysis whose requested_at / started_at lie the given number of minutes in the past."""
    a = _analysis(db, project, status=status)
    db.execute(text("UPDATE sbom_vulnerability_analyses SET requested_at = now() - make_interval(mins => :r), "
                    "started_at = CASE WHEN CAST(:s AS int) IS NULL THEN NULL ELSE now() - make_interval(mins => CAST(:s AS int)) END "
                    "WHERE id = :i"), {"r": requested_ago, "s": started_ago, "i": a.id})
    return a


@pytest.mark.parametrize("status,requested_ago,started_ago,abandoned", [
    ("queued", 31, None, True),            # queued for over 30 minutes: abandoned
    ("queued", 5, None, False),
    ("running", 45, 5, False),             # waited long in the queue, started recently: NOT abandoned
    ("running", 45, 31, True),             # running for over 30 minutes: abandoned
])
def test_abandonment_age_counts_from_started_at_once_running(db, project_a, status, requested_ago, started_ago, abandoned):
    from app.modules.sbom_vulnerabilities import repository as repo
    a = _active(db, project_a, status, requested_ago=requested_ago, started_ago=started_ago)
    assert repo.mark_abandoned(db, project_a.id) == ([a.id] if abandoned else [])
    row = db.execute(text("SELECT status, error_code, failed_at FROM sbom_vulnerability_analyses WHERE id = :i"), {"i": a.id}).one()
    assert (row.status, row.error_code, row.failed_at is not None) == (("failed", "abandoned", True) if abandoned else (status, None, False))


def test_abandonment_touches_only_the_requested_project(db, project_a, tenant_b):
    from app.modules.sbom_vulnerabilities import repository as repo
    mine = _active(db, project_a, "queued", requested_ago=40)
    other = _active(db, tenant_b["project"], "queued", requested_ago=40)
    assert repo.mark_abandoned(db, project_a.id) == [mine.id]
    assert db.execute(text("SELECT status FROM sbom_vulnerability_analyses WHERE id = :i"), {"i": other.id}).scalar() == "queued"


@pytest.fixture
def committed_project(test_engine):
    """A project committed outside the per-test transaction (the race needs two real sessions); removed afterwards."""
    import uuid as _uuid

    from sqlalchemy.orm import Session

    from app.models.client import Client
    from app.models.organization import Organization
    from app.models.project import Project
    suffix = _uuid.uuid4().hex[:8]
    with Session(test_engine, expire_on_commit=False) as s:
        org = Organization(name=f"vuln race {suffix}", slug=f"vuln-race-{suffix}")
        s.add(org)
        s.flush()
        client = Client(name=f"vuln race {suffix}", organization_id=org.id)
        s.add(client)
        s.flush()
        project = Project(client_id=client.id, name=f"vuln race {suffix}")
        s.add(project)
        s.commit()
        ids = (org.id, client.id, project.id)
    yield ids
    with test_engine.begin() as c:
        c.execute(text("SET LOCAL app.audit_maintenance = 'on'"))
        c.execute(text("DELETE FROM audit_events WHERE organization_id = :o"), {"o": ids[0]})
        c.execute(text("DELETE FROM sbom_vulnerability_analyses WHERE organization_id = :o"), {"o": ids[0]})   # cascades results
        c.execute(text("DELETE FROM projects WHERE id = :p"), {"p": ids[2]})
        c.execute(text("DELETE FROM clients WHERE id = :c"), {"c": ids[1]})
        c.execute(text("DELETE FROM organizations WHERE id = :o"), {"o": ids[0]})


@pytest.mark.parametrize("race", [None, "before_snapshot", "during_snapshot"])
def test_a_run_never_completes_or_double_records_an_abandoned_analysis(test_engine, committed_project, monkeypatch, race):
    """The real run_analysis on its own REPEATABLE READ session while a SECOND session abandons the analysis:
    before the run's snapshot (completion finds no running row) or during it (PostgreSQL raises a serialization
    failure). Either way: no results, status failed/abandoned, and no completion or failure event from the run."""
    from sqlalchemy.orm import Session

    from app.modules.sbom_vulnerabilities import repository as repo
    from app.modules.sbom_vulnerabilities import service
    from app.modules.sbom_vulnerabilities.evaluation import ComponentRow
    org, _, project = committed_project
    with test_engine.begin() as c:
        aid = c.execute(text("INSERT INTO sbom_vulnerability_analyses (organization_id, project_id, status) "
                             "VALUES (:o, :p, 'queued') RETURNING id"), {"o": org, "p": project}).scalar()
    abandoned = []

    def abandon():                             # another request: the run looks hung for 31 minutes and is abandoned
        with Session(test_engine) as other:
            other.execute(text("UPDATE sbom_vulnerability_analyses SET started_at = now() - interval '31 minutes' WHERE id = :i"),
                          {"i": aid})
            abandoned.extend(repo.mark_abandoned(other, project))
            other.commit()

    def inventory_state(db, pid):
        if race == "before_snapshot":
            abandon()                          # committed before the run's first statement takes its snapshot
        return 1, None, 1

    real_insert = repo.insert_results

    def insert_results(db, results, matches):
        real_insert(db, results, matches)      # the run's snapshot now exists and its result row is written
        if race == "during_snapshot":
            abandon()

    monkeypatch.setattr(repo, "inventory_state", inventory_state)
    monkeypatch.setattr(repo, "catalogue_state", lambda db: (None, 1))
    monkeypatch.setattr(repo, "component_chunk", lambda db, pid, after, limit=repo.CHUNK:
                        [] if after else [ComponentRow(_key("race"), "pkg:npm/race@1.0.0", None, "1.0.0")])
    monkeypatch.setattr(repo, "osv_candidates", lambda db, packages: repo.Candidates())
    monkeypatch.setattr(repo, "nvd_candidates", lambda db, pairs: repo.Candidates())
    monkeypatch.setattr(repo, "insert_results", insert_results)

    status = service.run_analysis(aid, org, project, lambda: Session(test_engine, expire_on_commit=False))

    with test_engine.connect() as c:
        row = c.execute(text("SELECT status, error_code, completed_at, failed_at FROM sbom_vulnerability_analyses WHERE id = :i"),
                        {"i": aid}).one()
        results = c.execute(text("SELECT count(*) FROM sbom_vulnerability_component_results WHERE analysis_id = :i"),
                            {"i": aid}).scalar()
        events = c.execute(text("SELECT event_type FROM audit_events WHERE metadata->>'analysis_id' = :i"),
                           {"i": str(aid)}).scalars().all()
    if race is None:
        assert status == "completed" and row.status == "completed" and row.completed_at and row.failed_at is None and results == 1
        assert events == ["sbom.vulnerability_analysis_completed"]
    else:
        assert abandoned == [aid]
        assert status == "abandoned"
        assert (row.status, row.error_code, row.completed_at) == ("failed", "abandoned", None) and row.failed_at is not None
        assert results == 0                    # the run's results were rolled back, never committed
        assert events == []                    # no completion and no second failure from the run (the request records it)


# ---------------------------------------------------------------- Low findings: submission recovery and CVSS bands on PostgreSQL

def test_a_failed_submission_frees_the_project_for_the_next_request(db, project_a, admin, monkeypatch):
    """A committed request whose job cannot be handed to the executor is failed (one event), so the partial unique
    index no longer blocks the project and the next request is accepted at once (not after 30 minutes)."""
    from app.core import rate_limit
    from app.modules.sbom_vulnerabilities import repository as repo
    from app.modules.sbom_vulnerabilities import service
    from app.modules.sbom_vulnerabilities.executor import AnalysisExecutor

    class Broken(AnalysisExecutor):
        def submit(self, reservation, fn, *args):
            reservation.release()
            raise RuntimeError("cannot schedule new futures after shutdown")

    class Accepting(AnalysisExecutor):
        def submit(self, reservation, fn, *args):
            reservation.release()                # accepted; the job itself is not run here

    monkeypatch.setattr(rate_limit, "enabled", lambda: False)
    monkeypatch.setattr(repo, "inventory_state", lambda db_, pid: (1, None, 1))
    monkeypatch.setattr(repo, "catalogue_state", lambda db_: (None, 1))
    with pytest.raises(RuntimeError, match="after shutdown"):
        service.request_analysis(db, admin, project_a, executor=Broken())
    first = db.execute(text("SELECT id, status, error_code, failed_at FROM sbom_vulnerability_analyses WHERE project_id = :p"),
                       {"p": project_a.id}).one()
    assert (first.status, first.error_code) == ("failed", "submission_failed") and first.failed_at is not None
    events = db.execute(text("SELECT event_type FROM audit_events WHERE metadata->>'analysis_id' = :i ORDER BY occurred_at"),
                        {"i": str(first.id)}).scalars().all()
    assert events == ["sbom.vulnerability_analysis_requested", "sbom.vulnerability_analysis_failed"]
    second = service.request_analysis(db, admin, project_a, executor=Accepting())
    assert second.status == "queued" and second.id != first.id


def test_the_severity_filter_returns_every_stored_score_in_exactly_one_band(db, project_a):
    from app.modules.sbom_vulnerabilities import repository as repo
    from app.models.vulnerability import VulnSeverity
    analysis = _analysis(db, project_a)
    key = _key("severity")
    db.add(_result(analysis, key))
    db.flush()
    expected = {}
    for i, (score, band) in enumerate([(0.0, "low"), (3.9, "low"), (4.0, "medium"), (9.0, "critical"), (10.0, "critical"), (None, "unscored")]):
        record = _record(db, source_id=f"GHSA-{'23456789cf'[i]}222-2222-2222")
        if score is not None:
            db.add(VulnSeverity(record_id=record.id, ordinal=0, kind="cvss", cvss_version="3.1", base_score=score))
        db.add(_match(analysis, key, record))
        db.flush()
        expected[record.canonical_id] = band
    seen = {}
    for band in ("critical", "high", "medium", "low", "unscored"):
        rows, total = repo.list_vulnerabilities(db, analysis, q=None, match_class=None, ecosystem=None, source=None,
                                                severity=band, sort="id", limit=200, offset=0)
        assert total == len(rows)
        for r in rows:
            assert r["canonical_id"] not in seen, (r["canonical_id"], seen[r["canonical_id"]], band)   # exactly one band
            seen[r["canonical_id"]] = band
            assert repo.severity_band(float(r["max_score"]) if r["max_score"] is not None else None) == band   # display agrees
    assert seen == expected
