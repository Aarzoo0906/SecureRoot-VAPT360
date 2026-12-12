"""Day 14 phase 1: finding tables, constraints, relationships and the migration.

Every test except the migration round trip runs inside the rolled-back test
transaction. The migration round trip is opt-in: it runs only when
VAPT360_RUN_MIGRATION_ROUNDTRIP=1, and then in its own disposable database
(created on the TEST_DATABASE_URL server, dropped afterwards), never in the
shared test database and never in the development database.
"""
import hashlib
import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.orm import Session

from app.core.config import BACKEND_DIR, get_settings
from app.models import Base
from app.models.asset import Asset
from app.models.enums import AssetType, Confidence, FindingStatus, ScanModule, ScanStatus, Severity
from app.models.finding import Finding
from app.models.finding_occurrence import FindingOccurrence
from app.models.finding_status_change import FindingStatusChange

from app.models.scan_job import ScanJob
from app.scanners.identity import FINGERPRINT_VERSION, compute_finding_fingerprint
from tests.db_guard import (
    DISPOSABLE_MIGRATION_DB_PREFIX,
    TestTargetPolicy,
    UnsafeTestDatabase,
    assert_disposable_migration_database,
)

ROUNDTRIP_ENV = "VAPT360_RUN_MIGRATION_ROUNDTRIP"

NOW = datetime.now(UTC)
PREVIOUS_REVISION = "a3c368f65aad"
THIS_REVISION = "f2c4e6a8b0d3"   # head after outbound notifications (2026-12-12: notification channels and deliveries); before that Phase 3 container scanning (2026-12-04: container registries, image scan results, images); before that statistics maintenance (2026-12-04: role, table ownership, functions; no model change); before that the Phase 2 completion (finding links, KEV/EPSS, async VEX); before that the VEX tables (Phase 2B), ... SBOM tables, the vulnerability catalogue and the project vulnerability analysis


def make_job(db, asset: Asset, scanner="zap-baseline") -> ScanJob:
    job = ScanJob(project_id=asset.project_id, asset_id=asset.id, module=ScanModule.WEB, scanner=scanner,
                  status=ScanStatus.COMPLETED)
    db.add(job)
    db.commit()
    return job


def make_finding(db, asset: Asset, job: ScanJob, *, rule="10020", commit=True, **overrides) -> Finding:
    values = {
        "project_id": asset.project_id, "asset_id": asset.id, "first_scan_job_id": job.id, "last_scan_job_id": job.id,
        "fingerprint": compute_finding_fingerprint(asset_id=asset.id, scanner="zap-baseline", rule_id=rule,
                                                   title="t", location="https://a.example.com/"),
        "fingerprint_version": FINGERPRINT_VERSION, "scanner": "zap-baseline", "scanner_reference": rule,
        "title": "Missing Anti-clickjacking Header", "severity": Severity.MEDIUM,
        "first_seen_at": NOW, "last_seen_at": NOW,
    }
    values.update(overrides)
    finding = Finding(**values)
    db.add(finding)
    if commit:
        db.commit()
    return finding


def rejected(db, action) -> None:
    """The action must be refused by the database (constraint or column type);
    the test transaction survives."""
    with pytest.raises((IntegrityError, DataError)):
        with db.begin_nested():
            action()
            db.flush()
    db.expire_all()


@pytest.fixture
def job_a(db, asset_a) -> ScanJob:
    return make_job(db, asset_a)


@pytest.fixture
def finding_a(db, asset_a, job_a) -> Finding:
    return make_finding(db, asset_a, job_a)


# --------------------------------------------------------------------------
# Defaults and status vocabulary
# --------------------------------------------------------------------------
def test_finding_defaults(db, finding_a):
    db.refresh(finding_a)
    assert finding_a.status is FindingStatus.OPEN and finding_a.confidence is Confidence.UNKNOWN
    assert finding_a.severity_source == "scanner" and finding_a.occurrence_count == 1 and finding_a.reopened_count == 0
    assert finding_a.cve_ids == [] and finding_a.references == []
    assert finding_a.correlation_key is None and finding_a.resolved_at is None and finding_a.risk_accepted_until is None
    assert finding_a.status_changed_at is None and finding_a.status_changed_by_id is None


def test_status_enum_values():
    assert [s.value for s in FindingStatus] == ["open", "confirmed", "in_progress", "resolved", "accepted_risk", "false_positive"]
    assert not hasattr(FindingStatus, "IN_REVIEW")


def test_status_check_constraint(db, finding_a):
    for status in ("confirmed", "in_progress", "accepted_risk", "false_positive", "open"):
        db.execute(text("UPDATE findings SET status = :s WHERE id = :id"), {"s": status, "id": finding_a.id})
    for bad in ("in_review", "new", "closed", ""):
        rejected(db, lambda bad=bad: db.execute(text("UPDATE findings SET status = :s WHERE id = :id"),
                                                {"s": bad, "id": finding_a.id}))


def test_resolved_at_must_match_status(db, finding_a):
    update = "UPDATE findings SET status = :s, resolved_at = :r WHERE id = :id"
    rejected(db, lambda: db.execute(text(update), {"s": "resolved", "r": None, "id": finding_a.id}))
    rejected(db, lambda: db.execute(text(update), {"s": "open", "r": NOW, "id": finding_a.id}))
    db.execute(text(update), {"s": "resolved", "r": NOW, "id": finding_a.id})
    db.execute(text(update), {"s": "open", "r": None, "id": finding_a.id})


def test_risk_acceptance_expiry_needs_accepted_status(db, finding_a):
    update = "UPDATE findings SET status = :s, risk_accepted_until = :u WHERE id = :id"
    until = NOW + timedelta(days=90)
    rejected(db, lambda: db.execute(text(update), {"s": "open", "u": until, "id": finding_a.id}))
    db.execute(text(update), {"s": "accepted_risk", "u": until, "id": finding_a.id})
    db.execute(text(update), {"s": "accepted_risk", "u": None, "id": finding_a.id})


@pytest.mark.parametrize("column,value", [
    ("fingerprint", "short"), ("fingerprint", "G" * 64), ("fingerprint", "A" * 64),
    ("fingerprint_version", 0), ("correlation_key", "nothex"),
    ("severity_source", "guess"), ("confidence", "certain"), ("severity", "urgent"),
    ("cvss_version", "5.0"), ("cvss_score", 10.5), ("occurrence_count", 0), ("reopened_count", -1),
    ("last_seen_at", NOW - timedelta(days=1)),
])
def test_value_constraints(db, finding_a, column, value):
    rejected(db, lambda: db.execute(text(f"UPDATE findings SET {column} = :v WHERE id = :id"),
                                    {"v": value, "id": finding_a.id}))


def test_json_columns_must_be_arrays(db, finding_a):
    for column in ("cve_ids", '"references"'):
        rejected(db, lambda column=column: db.execute(
            text(f"UPDATE findings SET {column} = '{{}}'::jsonb WHERE id = :id"), {"id": finding_a.id}))
    finding_a.cve_ids = ["CVE-2024-12345"]
    finding_a.references = ["https://owasp.org/x"]
    db.commit()
    db.refresh(finding_a)
    assert finding_a.cve_ids == ["CVE-2024-12345"] and finding_a.references == ["https://owasp.org/x"]


# --------------------------------------------------------------------------
# Uniqueness: one row per unique issue on an asset
# --------------------------------------------------------------------------
def test_fingerprint_is_unique_per_asset(db, asset_a, asset_a2, job_a, finding_a):
    second_job = make_job(db, asset_a)
    rejected(db, lambda: make_finding(db, asset_a, second_job, commit=False))        # same asset + fingerprint
    make_finding(db, asset_a, second_job, rule="10021")                              # different fingerprint: fine
    other_job = make_job(db, asset_a2)
    make_finding(db, asset_a2, other_job, fingerprint=finding_a.fingerprint)         # same fingerprint, other asset: fine
    assert db.query(Finding).count() == 3


# --------------------------------------------------------------------------
# Composite foreign keys
# --------------------------------------------------------------------------
def test_finding_project_must_be_the_assets_project(db, asset_a, project_b, job_a):
    rejected(db, lambda: make_finding(db, asset_a, job_a, commit=False, project_id=project_b.id))
    rejected(db, lambda: make_finding(db, asset_a, job_a, commit=False, project_id=uuid.uuid4()))


def test_finding_scan_jobs_must_be_for_the_same_asset(db, asset_a, asset_a2, asset_b, job_a):
    sibling_job = make_job(db, asset_a2)      # same project, other asset
    foreign_job = make_job(db, asset_b)       # other project
    for wrong in (sibling_job, foreign_job):
        rejected(db, lambda wrong=wrong: make_finding(db, asset_a, job_a, commit=False, first_scan_job_id=wrong.id))
        rejected(db, lambda wrong=wrong: make_finding(db, asset_a, job_a, commit=False, last_scan_job_id=wrong.id))
    rejected(db, lambda: make_finding(db, asset_a, job_a, commit=False, last_scan_job_id=uuid.uuid4()))


def test_scan_job_with_findings_cannot_be_deleted(db, job_a, finding_a):
    rejected(db, lambda: db.execute(text("DELETE FROM scan_jobs WHERE id = :id"), {"id": job_a.id}))
    assert db.get(Finding, finding_a.id) is not None


def test_scan_job_with_only_occurrences_cannot_be_deleted(db, asset_a, finding_a):
    later = make_job(db, asset_a)
    db.add(FindingOccurrence(finding_id=finding_a.id, scan_job_id=later.id, asset_id=asset_a.id, severity=Severity.MEDIUM))
    db.commit()
    rejected(db, lambda: db.execute(text("DELETE FROM scan_jobs WHERE id = :id"), {"id": later.id}))
    # Through the ORM as well: the relationship must not null or delete children first.
    rejected(db, lambda: db.delete(db.get(ScanJob, later.id)))


def test_scan_job_without_findings_can_still_be_deleted(db, asset_a):
    job = make_job(db, asset_a)
    db.delete(job)
    db.commit()
    assert db.get(ScanJob, job.id) is None


def test_status_changed_by_survives_user_removal(db, finding_a, analyst):
    finding_a.status_changed_by_id = analyst.id
    finding_a.status_changed_at = NOW
    db.commit()
    db.execute(text("DELETE FROM users WHERE id = :id"), {"id": analyst.id})
    db.refresh(finding_a)
    assert finding_a.status_changed_by_id is None and finding_a.status_changed_at is not None


# --------------------------------------------------------------------------
# Occurrences
# --------------------------------------------------------------------------
def occurrence(finding: Finding, job: ScanJob, **overrides) -> FindingOccurrence:
    values = {"finding_id": finding.id, "scan_job_id": job.id, "asset_id": finding.asset_id, "severity": Severity.MEDIUM}
    values.update(overrides)
    return FindingOccurrence(**values)


def test_occurrence_defaults_and_evidence(db, finding_a, job_a):
    excerpt = "param: q | evidence: <script>"
    row = occurrence(finding_a, job_a, scanner_version="2.17.0", raw_reference="alerts[0]", evidence_excerpt=excerpt,
                     evidence_sha256=hashlib.sha256(excerpt.encode()).hexdigest(), metadata_={"template_set": "baseline"})
    db.add(row)
    db.commit()
    db.refresh(row)
    assert row.seen_at is not None and row.metadata_ == {"template_set": "baseline"}
    assert db.execute(text("SELECT metadata FROM finding_occurrences WHERE id = :id"), {"id": row.id}).scalar_one() == {"template_set": "baseline"}
    bare = occurrence(finding_a, make_job(db, finding_a.asset))
    db.add(bare)
    db.commit()
    db.refresh(bare)
    assert bare.metadata_ == {} and bare.evidence_excerpt is None


def test_one_occurrence_per_finding_per_job(db, finding_a, job_a):
    db.add(occurrence(finding_a, job_a))
    db.commit()
    rejected(db, lambda: db.add(occurrence(finding_a, job_a)))
    db.add(occurrence(finding_a, make_job(db, finding_a.asset)))   # another job: fine
    db.commit()
    assert db.query(FindingOccurrence).filter_by(finding_id=finding_a.id).count() == 2


def test_occurrence_must_tie_finding_and_job_to_one_asset(db, finding_a, job_a, asset_a2, asset_b):
    sibling_job, foreign_job = make_job(db, asset_a2), make_job(db, asset_b)
    # A job that scanned another asset cannot be recorded against this finding...
    rejected(db, lambda: db.add(occurrence(finding_a, sibling_job)))
    rejected(db, lambda: db.add(occurrence(finding_a, foreign_job)))
    # ...whichever asset id the row claims.
    rejected(db, lambda: db.add(occurrence(finding_a, sibling_job, asset_id=asset_a2.id)))
    rejected(db, lambda: db.add(occurrence(finding_a, job_a, asset_id=asset_a2.id)))
    rejected(db, lambda: db.add(occurrence(finding_a, job_a, finding_id=uuid.uuid4())))


@pytest.mark.parametrize("field,value", [
    ("evidence_sha256", "xyz"), ("evidence_sha256", "A" * 64), ("severity", "urgent"),
])
def test_occurrence_value_constraints(db, finding_a, job_a, field, value):
    db.add(occurrence(finding_a, job_a))
    db.commit()
    rejected(db, lambda: db.execute(text(f"UPDATE finding_occurrences SET {field} = :v WHERE finding_id = :id"),
                                    {"v": value, "id": finding_a.id}))


def test_occurrence_excerpt_and_metadata_limits(db, finding_a, job_a):
    db.add(occurrence(finding_a, job_a, evidence_excerpt="x" * 2000))
    db.commit()
    rejected(db, lambda: db.execute(text("UPDATE finding_occurrences SET evidence_excerpt = repeat('x', 2001)::text WHERE finding_id = :id"),
                                    {"id": finding_a.id}))
    rejected(db, lambda: db.execute(text("UPDATE finding_occurrences SET metadata = '[]'::jsonb WHERE finding_id = :id"),
                                    {"id": finding_a.id}))


# --------------------------------------------------------------------------
# Status history
# --------------------------------------------------------------------------
def test_status_change_rows(db, finding_a, analyst):
    db.add_all([
        FindingStatusChange(finding_id=finding_a.id, from_status=None, to_status=FindingStatus.OPEN,
                            changed_at=NOW - timedelta(minutes=2)),
        FindingStatusChange(finding_id=finding_a.id, from_status=FindingStatus.OPEN, to_status=FindingStatus.CONFIRMED,
                            changed_by_id=analyst.id, reason="Reproduced manually", changed_at=NOW - timedelta(minutes=1)),
        FindingStatusChange(finding_id=finding_a.id, from_status=FindingStatus.CONFIRMED,
                            to_status=FindingStatus.ACCEPTED_RISK, changed_by_id=analyst.id),
    ])
    db.commit()
    db.refresh(finding_a)
    assert [c.to_status for c in finding_a.status_changes] == [FindingStatus.OPEN, FindingStatus.CONFIRMED, FindingStatus.ACCEPTED_RISK]
    assert finding_a.status_changes[1].changed_by.email == analyst.email
    # History outlives the user who made the change.
    db.execute(text("DELETE FROM users WHERE id = :id"), {"id": analyst.id})
    db.expire_all()
    assert [c.changed_by_id for c in db.get(Finding, finding_a.id).status_changes] == [None, None, None]


def test_status_change_constraints(db, finding_a):
    rejected(db, lambda: db.add(FindingStatusChange(finding_id=finding_a.id, from_status=FindingStatus.OPEN, to_status=FindingStatus.OPEN)))
    rejected(db, lambda: db.add(FindingStatusChange(finding_id=uuid.uuid4(), to_status=FindingStatus.OPEN)))
    rejected(db, lambda: db.execute(text("INSERT INTO finding_status_changes (finding_id, to_status) VALUES (:f, 'in_review')"),
                                    {"f": finding_a.id}))
    rejected(db, lambda: db.execute(text("INSERT INTO finding_status_changes (finding_id, from_status, to_status) VALUES (:f, 'new', 'open')"),
                                    {"f": finding_a.id}))


# --------------------------------------------------------------------------
# ORM relationships
# --------------------------------------------------------------------------
def test_relationships(db, asset_a, job_a, finding_a):
    later = make_job(db, asset_a, scanner="nuclei-api")
    db.add_all([occurrence(finding_a, job_a, seen_at=NOW - timedelta(hours=1)), occurrence(finding_a, later, seen_at=NOW)])
    finding_a.last_scan_job_id = later.id
    finding_a.occurrence_count = 2
    db.commit()
    db.expire_all()

    finding = db.get(Finding, finding_a.id)
    assert finding.asset.id == asset_a.id and finding in asset_a.findings
    assert finding.first_scan_job.id == job_a.id and finding.last_scan_job.id == later.id
    assert [o.scan_job_id for o in finding.occurrences] == [job_a.id, later.id]          # ordered by seen_at
    assert finding.occurrences[0].finding is finding and finding.occurrences[1].scan_job.scanner == "nuclei-api"
    assert [o.finding_id for o in db.get(ScanJob, later.id).finding_occurrences] == [finding.id]
    assert db.get(ScanJob, job_a.id).findings == [finding] and db.get(ScanJob, later.id).findings == [finding]
    assert finding.status_changed_by is None and finding.status_changes == []


def test_deleting_a_finding_removes_its_occurrences_and_history(db, finding_a, job_a):
    db.add_all([occurrence(finding_a, job_a), FindingStatusChange(finding_id=finding_a.id, to_status=FindingStatus.OPEN)])
    db.commit()
    db.execute(text("DELETE FROM findings WHERE id = :id"), {"id": finding_a.id})
    assert db.query(FindingOccurrence).count() == 0 and db.query(FindingStatusChange).count() == 0
    assert db.get(ScanJob, job_a.id) is not None     # the scan job is history of its own and stays


def test_asset_deletion_guard_still_counts_findings(db, client, admin_headers, project_a, asset_a, finding_a):
    r = client.delete(f"/api/v1/assets/{asset_a.id}", headers=admin_headers)
    assert r.status_code == 409, r.text
    assert db.get(Finding, finding_a.id) is not None


# --------------------------------------------------------------------------
# Schema shape
# --------------------------------------------------------------------------
def test_tables_indexes_and_constraints_exist(db):
    insp = inspect(db.connection())
    assert {"findings", "finding_occurrences", "finding_status_changes"} <= set(insp.get_table_names())
    columns = {c["name"] for c in insp.get_columns("findings")}
    assert "scan_job_id" not in columns
    assert {"project_id", "fingerprint", "fingerprint_version", "correlation_key", "scanner", "confidence",
            "severity_source", "scanner_severity", "cve_ids", "cvss_version", "cvss_vector", "references",
            "first_seen_at", "last_seen_at", "occurrence_count", "resolved_at", "reopened_count",
            "status_changed_at", "status_changed_by_id", "risk_accepted_until", "first_scan_job_id",
            "last_scan_job_id", "title", "description", "severity", "status", "cvss_score", "cwe_id", "location",
            "evidence", "remediation", "scanner_reference"} <= columns
    uniques = {u["name"]: u["column_names"] for u in insp.get_unique_constraints("findings")}
    assert uniques["uq_findings_asset_id_fingerprint"] == ["asset_id", "fingerprint"]
    assert uniques["uq_findings_id_asset_id"] == ["id", "asset_id"]
    fks = {f["name"]: f for f in insp.get_foreign_keys("findings")}
    assert fks["fk_findings_asset_id_project_id_assets"]["options"]["ondelete"] == "CASCADE"
    assert fks["fk_findings_asset_id_project_id_assets"]["referred_columns"] == ["id", "project_id"]
    for name in ("fk_findings_first_scan_job_id_asset_id_scan_jobs", "fk_findings_last_scan_job_id_asset_id_scan_jobs"):
        assert fks[name]["options"]["ondelete"] == "RESTRICT" and fks[name]["referred_columns"] == ["id", "asset_id"]
    assert "fk_findings_asset_id_assets" not in fks and "fk_findings_scan_job_id_asset_id_scan_jobs" not in fks
    indexes = {i["name"] for i in insp.get_indexes("findings")}
    assert {"ix_findings_project_id", "ix_findings_asset_id", "ix_findings_first_scan_job_id", "ix_findings_last_scan_job_id",
            "ix_findings_correlation_key", "ix_findings_scanner", "ix_findings_last_seen_at", "ix_findings_severity",
            "ix_findings_status"} <= indexes
    occ_fks = {f["name"]: f["options"]["ondelete"] for f in insp.get_foreign_keys("finding_occurrences")}
    assert occ_fks == {"fk_finding_occurrences_finding_id_asset_id_findings": "CASCADE",
                       "fk_finding_occurrences_scan_job_id_asset_id_scan_jobs": "RESTRICT"}
    assert [u["column_names"] for u in insp.get_unique_constraints("finding_occurrences")] == [["finding_id", "scan_job_id"]]


def test_models_and_migrated_schema_agree(db):
    """What `alembic check` verifies, against the test database."""
    context = MigrationContext.configure(db.connection(), opts={"compare_type": True, "compare_server_default": True})
    assert compare_metadata(context, Base.metadata) == []
    assert context.get_current_revision() == THIS_REVISION


# --------------------------------------------------------------------------
# Migration round trip (opt-in, disposable database only)
# --------------------------------------------------------------------------
_GUARD_POLICY = TestTargetPolicy("127.0.0.1", 5434, "vapt360_test", "7000000000000000001", "test_owner",
                                 "Disposable: VAPT360 unit-test policy")


@pytest.mark.parametrize("name", [
    "vapt360", "vapt360_test", "", DISPOSABLE_MIGRATION_DB_PREFIX, "postgres", "vapt360_test_migration_x; drop",
])
def test_disposable_migration_database_guard_refuses(name):
    dev = "postgresql+psycopg://u@127.0.0.1:5433/vapt360"
    test = "postgresql+psycopg://u@127.0.0.1:5434/vapt360_test"
    with pytest.raises(UnsafeTestDatabase):
        assert_disposable_migration_database(name, test, dev, _GUARD_POLICY)


def test_disposable_migration_database_guard_accepts_prefixed_name():
    dev = "postgresql+psycopg://u@127.0.0.1:5433/vapt360"
    test = "postgresql+psycopg://u@127.0.0.1:5434/vapt360_test"
    name = f"{DISPOSABLE_MIGRATION_DB_PREFIX}abc123"
    assert assert_disposable_migration_database(name, test, dev, _GUARD_POLICY) == name


def test_disposable_migration_database_guard_refuses_the_dev_server():
    """P1-8: a disposable database is never created on the development cluster."""
    dev = "postgresql+psycopg://u@127.0.0.1:5433/vapt360"
    test = "postgresql+psycopg://u@127.0.0.1:5433/vapt360_test"
    with pytest.raises(UnsafeTestDatabase):
        assert_disposable_migration_database(f"{DISPOSABLE_MIGRATION_DB_PREFIX}abc123", test, dev, _GUARD_POLICY)


@pytest.mark.skipif(os.environ.get(ROUNDTRIP_ENV) != "1"
                    or os.environ.get("VAPT360_ALLOW_CLUSTER_WORKER_BYPASSRLS_DOWNGRADE") != "1",
                    reason=f"opt-in: set {ROUNDTRIP_ENV}=1 to run the destructive migration round trip (it uses its own "
                           "disposable database). Its downgrade passes f9b2d6e4a8c3, which changes the cluster-wide "
                           "worker role (D-24): also set VAPT360_ALLOW_CLUSTER_WORKER_BYPASSRLS_DOWNGRADE=1, and only "
                           "on a dedicated disposable cluster, never one that hosts vapt360 or vapt360_test")
def test_migration_upgrade_and_downgrade_preserve_rows():
    settings = get_settings()
    test_url = make_url(str(settings.test_database_url or ""))
    db_name = assert_disposable_migration_database(
        f"{DISPOSABLE_MIGRATION_DB_PREFIX}{uuid.uuid4().hex[:12]}",
        settings.test_database_url, settings.database_url)
    url = test_url.set(database=db_name)
    admin = create_engine(test_url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        # P1-8: the approved cluster only (system identifier), before CREATE DATABASE.
        sysid = conn.execute(text("SELECT system_identifier::text FROM pg_control_system()")).scalar_one()
        if sysid != TestTargetPolicy.from_environment().system_identifier:
            pytest.exit("migration round trip refused: not the approved test cluster", returncode=4)
        conn.execute(text(f'CREATE DATABASE "{db_name}"'))
    url_str = url.render_as_string(hide_password=False)
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url_str.replace("%", "%%"))
    engine = create_engine(url_str, pool_pre_ping=True)

    marker = f"migration-roundtrip-{uuid.uuid4().hex[:8]}"
    ids: dict[str, uuid.UUID] = {}
    try:
        command.upgrade(cfg, "head")
        command.downgrade(cfg, PREVIOUS_REVISION)
        with engine.connect() as conn:
            assert MigrationContext.configure(conn).get_current_revision() == PREVIOUS_REVISION
            columns = {c["name"] for c in inspect(conn).get_columns("findings")}
            assert "scan_job_id" in columns and "fingerprint" not in columns
            assert "finding_occurrences" not in inspect(conn).get_table_names()

        # Rows in the *old* shape, committed for real (removed in `finally`).
        with Session(engine) as session:
            # Explicit columns: the Client model has columns (website, status, ...)
            # that do not exist at PREVIOUS_REVISION.
            client_id = uuid.uuid4()
            session.execute(text("INSERT INTO clients (id, name) VALUES (:id, :n)"), {"id": client_id, "n": marker})

            class client_row:  # noqa: N801 - minimal stand-in
                id = client_id
            # Explicit columns again: Project gained code/project_type/priority later.
            project_id = uuid.uuid4()
            session.execute(text("INSERT INTO projects (id, client_id, name) VALUES (:id, :c, :n)"),
                            {"id": project_id, "c": client_row.id, "n": marker})

            class project:  # noqa: N801 - minimal stand-in
                id = project_id
            asset = Asset(project_id=project.id, name=marker, asset_type=AssetType.DOMAIN, target=f"{marker}.example.com")
            session.add(asset)
            session.flush()
            # Explicit columns: the ORM model now has columns (outcome, ...)
            # that do not exist at PREVIOUS_REVISION.
            job_id = uuid.uuid4()
            session.execute(text(
                "INSERT INTO scan_jobs (id, project_id, asset_id, module, scanner, status, config) "
                "VALUES (:id, :p, :a, 'web', 'zap-baseline', 'completed', '{}'::jsonb)"),
                {"id": job_id, "p": project.id, "a": asset.id})

            class job:  # noqa: N801 - minimal stand-in for the rows below
                id = job_id
            ids.update(client=client_row.id, project=project.id, asset=asset.id, job=job.id)
            for title, status, evidence in (("legacy open", "open", "token=abc " * 400), ("legacy review", "in_review", None),
                                            ("legacy resolved", "resolved", "short"), ("legacy open", "open", None)):
                session.execute(text(
                    "INSERT INTO findings (scan_job_id, asset_id, title, severity, status, evidence, scanner_reference) "
                    "VALUES (:j, :a, :t, 'high', :s, :e, '10020')"), {"j": job.id, "a": asset.id, "t": title, "s": status, "e": evidence})
            session.commit()

        command.upgrade(cfg, "head")
        with engine.connect() as conn:
            rows = conn.execute(text(
                "SELECT title, status, project_id, scanner, first_scan_job_id, last_scan_job_id, fingerprint, "
                "fingerprint_version, first_seen_at = created_at AS seen_ok, last_seen_at = created_at AS last_ok, "
                "occurrence_count, resolved_at IS NOT NULL AS has_resolved, evidence, scanner_reference, severity "
                "FROM findings WHERE asset_id = :a ORDER BY title, status"), {"a": ids["asset"]}).mappings().all()
            assert len(rows) == 4                                                       # nothing lost
            assert sorted(r["status"] for r in rows) == ["in_progress", "open", "open", "resolved"]   # in_review mapped
            assert all(r["project_id"] == ids["project"] and r["scanner"] == "zap-baseline" for r in rows)
            assert all(r["first_scan_job_id"] == ids["job"] == r["last_scan_job_id"] for r in rows)
            assert all(r["fingerprint_version"] == 1 and len(r["fingerprint"]) == 64 for r in rows)
            assert len({r["fingerprint"] for r in rows}) == 4                           # identical legacy rows stay distinct
            assert all(r["seen_ok"] and r["last_ok"] and r["occurrence_count"] == 1 for r in rows)
            assert [r["has_resolved"] for r in rows if r["status"] == "resolved"] == [True]
            assert all(not r["has_resolved"] for r in rows if r["status"] != "resolved")
            assert all(r["scanner_reference"] == "10020" and r["severity"] == "high" for r in rows)
            assert max(len(r["evidence"] or "") for r in rows) == 4000                  # original evidence untouched
            occurrences = conn.execute(text(
                "SELECT o.scan_job_id, o.asset_id, o.severity, char_length(o.evidence_excerpt) AS n, o.evidence_sha256, "
                "o.seen_at = f.created_at AS seen_ok FROM finding_occurrences o JOIN findings f ON f.id = o.finding_id "
                "WHERE f.asset_id = :a"), {"a": ids["asset"]}).mappings().all()
            assert len(occurrences) == 4 and all(o["scan_job_id"] == ids["job"] and o["seen_ok"] for o in occurrences)
            assert sorted(o["n"] or 0 for o in occurrences) == [0, 0, 5, 2000]
            assert sum(o["evidence_sha256"] is not None for o in occurrences) == 2
            assert conn.execute(text("SELECT count(*) FROM finding_status_changes")).scalar_one() == 0
            migration = MigrationContext.configure(conn, opts={"compare_type": True, "compare_server_default": True})
            assert compare_metadata(migration, Base.metadata) == []

        # New-vocabulary values must survive a downgrade as their closest old value.
        with engine.begin() as conn:
            conn.execute(text("UPDATE findings SET status = 'accepted_risk' WHERE asset_id = :a AND title = 'legacy review'"), {"a": ids["asset"]})
        command.downgrade(cfg, PREVIOUS_REVISION)
        with engine.connect() as conn:
            statuses = sorted(conn.execute(text("SELECT status FROM findings WHERE asset_id = :a"), {"a": ids["asset"]}).scalars())
            assert statuses == ["open", "open", "open", "resolved"]                     # accepted_risk -> open (documented loss)
            assert conn.execute(text("SELECT count(*) FROM findings WHERE asset_id = :a AND scan_job_id = :j"),
                                {"a": ids["asset"], "j": ids["job"]}).scalar_one() == 4
            fks = {f["name"]: f["options"].get("ondelete") for f in inspect(conn).get_foreign_keys("findings")}
            assert fks == {"fk_findings_asset_id_assets": "CASCADE", "fk_findings_scan_job_id_asset_id_scan_jobs": "CASCADE"}
        command.upgrade(cfg, "head")
        with engine.connect() as conn:
            assert conn.execute(text("SELECT count(*) FROM findings WHERE asset_id = :a"), {"a": ids["asset"]}).scalar_one() == 4
    finally:
        # The whole disposable database goes, rows and dropped columns alike.
        engine.dispose()
        assert db_name.startswith(DISPOSABLE_MIGRATION_DB_PREFIX)
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)'))
        admin.dispose()
