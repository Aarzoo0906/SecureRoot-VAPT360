"""Import orchestration, idempotency, target safety and the CLI (checkpoint 2A.3).

Database-free: run with --noconftest. The orchestration is exercised against
an in-memory store that applies the SAME decisions as sql_store.SqlCatalogueStore
(insert / unchanged / stale / update with child replacement) with real
transaction staging; the SQL store's statements are compiled offline for
PostgreSQL. Executing the SQL store needs an approved disposable database
(a later checkpoint).
"""
from __future__ import annotations

import argparse
import io
import json
import zipfile
from contextlib import redirect_stderr, redirect_stdout

import pytest
from sqlalchemy import delete, insert, update
from sqlalchemy.dialects import postgresql

from app.modules.sbom.catalogue import commands
from app.modules.sbom.catalogue.importer import BatchCounts, ImportSummary, parse_osv, run_import
from app.modules.sbom.catalogue.limits import MAX_BATCH_SIZE, ImportLimits
from app.modules.sbom.catalogue.osv import parse_osv_record
from app.modules.sbom.catalogue.readers import Item
from app.modules.sbom.catalogue.records import CatalogueRecord
from app.modules.sbom.catalogue.target import (
    PROTECTED_DATABASES, ServerIdentity, TargetRefused, check_expected_system_id, check_requested_database, verify_identity,
)

L = ImportLimits()


def advisory(n: int, *, modified="2024-01-01T00:00:00Z", summary="s"):
    return {"id": f"GHSA-{n:04d}-test", "modified": modified, "summary": summary, "aliases": [f"CVE-2024-{1000 + n}"],
            "affected": [{"package": {"ecosystem": "npm", "name": f"pkg{n}"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]}]}


def items(objs):
    return iter([Item(f"entry {i}", o) for i, o in enumerate(objs)])


class MemoryStore:
    """Same decisions as SqlCatalogueStore; a batch is staged and committed atomically."""

    def __init__(self, fail_on_batch: int | None = None) -> None:
        self.rows: dict[str, CatalogueRecord] = {}
        self.runs: list[dict] = []
        self.batches: list[int] = []
        self.fail_on_batch = fail_on_batch

    def begin_run(self, source, file_label, file_sha256, file_size):
        self.runs.append({"source": source, "label": file_label, "status": "running"})
        return len(self.runs) - 1

    def apply_batch(self, run_id, records, cursor):
        assert len(records) <= MAX_BATCH_SIZE
        staged, counts = dict(self.rows), BatchCounts()
        for i, rec in enumerate(records):
            if self.fail_on_batch == len(self.batches) and i == len(records) // 2:
                raise RuntimeError("injected failure mid-batch")
            old = staged.get(rec.source_id)
            if old is None:
                staged[rec.source_id] = rec
                counts.inserted += 1
            elif old.raw_sha256 == rec.raw_sha256:
                counts.unchanged += 1
            elif rec.modified_at < old.modified_at:
                counts.stale += 1
            else:
                staged[rec.source_id] = rec
                counts.updated += 1
        self.rows = staged                       # commit
        self.batches.append(len(records))
        return counts

    def finish_run(self, run_id, summary: ImportSummary):
        self.runs[run_id]["status"] = summary.status


def run(objs, store, limits=L, **kw):
    return run_import(source="osv", items=items(objs), parse=parse_osv, limits=limits, store=store,
                      file_label="all.zip", file_sha256="0" * 64, file_size=1, **kw)


# ---------------------------------------------------------------- idempotency and batching

def test_first_import_inserts_and_an_identical_reimport_changes_nothing():
    store = MemoryStore()
    first = run([advisory(i) for i in range(3)], store)
    assert (first.status, first.inserted, first.unchanged) == ("completed", 3, 0)
    second = run([advisory(i) for i in range(3)], store)
    assert (second.inserted, second.updated, second.unchanged) == (0, 0, 3)
    assert len(store.rows) == 3


def test_modified_records_replace_and_older_versions_are_stale():
    store = MemoryStore()
    run([advisory(1)], store)
    newer = run([advisory(1, modified="2024-06-01T00:00:00Z", summary="changed")], store)
    assert newer.updated == 1 and store.rows["GHSA-0001-test"].summary == "changed"
    older = run([advisory(1, modified="2023-01-01T00:00:00Z", summary="old")], store)
    assert older.stale == 1 and store.rows["GHSA-0001-test"].summary == "changed"


def test_duplicates_inside_one_file_keep_the_newest():
    store = MemoryStore()
    s = run([advisory(1, modified="2024-06-01T00:00:00Z", summary="new"), advisory(1, summary="old")], store)
    assert s.duplicates_in_file == 1 and s.inserted == 1 and store.rows["GHSA-0001-test"].summary == "new"


def test_batches_never_exceed_500_records():
    store = MemoryStore()
    s = run([advisory(i) for i in range(1203)], store)
    assert store.batches == [500, 500, 203] and s.inserted == 1203 and s.batches == 3
    with pytest.raises(ValueError):
        ImportLimits(batch_size=501)


def test_a_failing_batch_is_rolled_back_and_stops_the_run_while_earlier_batches_stay():
    store = MemoryStore(fail_on_batch=1)
    s = run([advisory(i) for i in range(12)], store, limits=ImportLimits(batch_size=5))
    assert s.status == "failed" and s.file_error == "batch_failed"
    assert len(store.rows) == 5                                     # batch 0 committed, batch 1 rolled back entirely
    assert store.runs[-1]["status"] == "failed"
    assert any("batch_failed (RuntimeError)" in c for c in s.error_codes)
    store.fail_on_batch = None                                      # a re-run is idempotent and completes
    rerun = run([advisory(i) for i in range(12)], store, limits=ImportLimits(batch_size=5))
    assert rerun.status == "completed" and rerun.unchanged == 5 and rerun.inserted == 7


def test_rejected_records_are_counted_with_bounded_codes_never_dropped_silently():
    objs = [advisory(1), {"id": "bad id"}, "not an object", advisory(2)] + [{"modified": "x"}] * 80
    store = MemoryStore()
    s = run(objs, store)
    assert (s.records_seen, s.valid, s.rejected, s.inserted) == (84, 2, 82, 2)
    assert s.rejected_by_code["osv_invalid_id"] == 81 and s.rejected_by_code["osv_not_an_object"] == 1
    assert len(s.error_codes) == L.max_error_codes and s.error_codes[0] == "entry 1: osv_invalid_id"


def test_record_count_limit_keeps_the_records_before_it():
    store = MemoryStore()
    s = run([advisory(i) for i in range(10)], store, max_records=4)
    assert s.status == "failed" and s.file_error == "record_limit_reached" and len(store.rows) == 4
    assert s.records_seen == 4                                      # regression (2A.3): used to report 5


def test_dry_run_writes_nothing_and_needs_no_store():
    s = run([advisory(i) for i in range(3)], None)
    assert s.dry_run and s.status == "completed" and s.valid == 3 and s.inserted == 0


# ---------------------------------------------------------------- the SQL store's statements (offline)

def test_sql_store_statements_compile_for_postgresql():
    from app.modules.sbom.catalogue import sql_store
    rec = parse_osv_record(advisory(1) | {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                                          "references": [{"type": "WEB", "url": "https://example.com"}]}, L)
    dialect = postgresql.dialect()
    str(insert(sql_store.R).values(**sql_store._record_values(rec, None)).compile(dialect=dialect))
    str(update(sql_store.R).values(**sql_store._record_values(rec, None)).compile(dialect=dialect))
    children = sql_store._children("00000000-0000-4000-8000-000000000001", rec)
    assert {t.name for t, v in children.items() if v} == {"vuln_aliases", "vuln_affected_packages", "vuln_severities", "vuln_references"}
    for table, values in children.items():
        for row in values:
            str(insert(table).values(**row).compile(dialect=dialect))
        str(delete(table).where(table.c.record_id == "x").compile(dialect=dialect))


def test_records_without_a_configuration_tree_store_sql_null_not_json_null():
    """Regression (PostgreSQL validation 2026-12-01): None in a JSONB column is the JSON value null, which the
    configurations_shape CHECK (IS NULL OR nvd array) rejects; every OSV batch failed on PostgreSQL."""
    from app.modules.sbom.catalogue import sql_store
    rec = parse_osv_record(advisory(1), L)
    sql = insert(sql_store.R).values(**sql_store._record_values(rec, None)).compile(dialect=postgresql.dialect())
    assert "configurations" in str(sql) and "NULL" in str(sql).split("VALUES")[1]
    assert "configurations" not in sql.params


# ---------------------------------------------------------------- target safety

@pytest.mark.parametrize("name", sorted(PROTECTED_DATABASES))
def test_protected_databases_are_refused_before_connecting(name):
    with pytest.raises(TargetRefused) as exc:
        check_requested_database(name)
    assert exc.value.code == "protected_database"


@pytest.mark.parametrize("name", ["", "Vapt360", "db;drop", "a" * 64, "1db", None, "vapt360 ", "../x"])
def test_invalid_database_names_are_refused(name):
    with pytest.raises(TargetRefused) as exc:
        check_requested_database(name)
    assert exc.value.code == "invalid_database_name"


def test_identity_checks_refuse_mismatches_and_unknown_servers():
    good = ServerIdentity("vuln_catalogue_test", "192.0.2.10", 5432, "1234567890123456789")
    verify_identity("vuln_catalogue_test", "1234567890123456789", good)
    cases = [(ServerIdentity("other_db", "h", 1, "1234567890123456789"), "database_mismatch"),
             (ServerIdentity("vuln_catalogue_test", "h", 1, "1111"), "server_identity_mismatch"),
             (ServerIdentity("vuln_catalogue_test", "h", 1, None), "server_identity_unavailable"),
             (ServerIdentity("vapt360", "h", 1, "1234567890123456789"), "protected_database")]
    for observed, code in cases:
        with pytest.raises(TargetRefused) as exc:
            verify_identity("vuln_catalogue_test", "1234567890123456789", observed)
        assert exc.value.code == code
    for bad in (None, "", "abc", "1" * 21):
        with pytest.raises(TargetRefused):
            check_expected_system_id(bad)


# ---------------------------------------------------------------- CLI handlers

def ns(**kw):
    base = {"file": "x.json", "database": "vuln_catalogue_test", "expect_system_id": None, "dry_run": True, "max_records": None}
    return argparse.Namespace(**(base | kw))


def call(fn, *args, **kw):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = fn(*args, **kw)
    return code, out.getvalue(), err.getvalue()


def never_connect(*_a, **_k):
    raise AssertionError("no database connection may be attempted")


def osv_zip(tmp_path, n=3):
    path = tmp_path / "all.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(n):
            z.writestr(f"GHSA-{i}.json", json.dumps(advisory(i)))
    return path


def test_dry_run_parses_the_file_and_connects_to_nothing(tmp_path):
    path = osv_zip(tmp_path)
    code, out, err = call(commands.run_import_command, ns(file=str(path)), "osv", engine_factory=never_connect)
    assert code == 0 and "DRY RUN (nothing written)" in out and "valid 3" in out
    assert str(tmp_path) not in out + err                       # never the directory


def test_protected_or_invalid_targets_are_refused_even_in_a_dry_run(tmp_path):
    path = osv_zip(tmp_path)
    for name in ("vapt360", "vapt360_test", "Bad-Name"):
        code, out, err = call(commands.run_import_command, ns(file=str(path), database=name), "osv", engine_factory=never_connect)
        assert code == 2 and "refused" in err and out == ""


def test_a_real_import_requires_the_expected_system_id(tmp_path):
    path = osv_zip(tmp_path)
    code, _, err = call(commands.run_import_command, ns(file=str(path), dry_run=False), "osv", engine_factory=never_connect)
    assert code == 2 and "expected_system_id_required" in err


def test_identity_mismatch_stops_before_any_write(tmp_path):
    path = osv_zip(tmp_path)

    def mismatching(database, expected):
        verify_identity(database, expected, ServerIdentity("some_other_db", "h", 5432, expected))

    code, out, err = call(commands.run_import_command, ns(file=str(path), dry_run=False, expect_system_id="123"), "osv",
                          engine_factory=mismatching)
    assert code == 2 and "database_mismatch" in err and out == ""

    def other_cluster(database, expected):
        verify_identity(database, expected, ServerIdentity(database, "h", 5432, "999"))

    code, _, err = call(commands.run_import_command, ns(file=str(path), dry_run=False, expect_system_id="123"), "osv",
                        engine_factory=other_cluster)
    assert code == 2 and "server_identity_mismatch" in err


def test_unsupported_files_and_bad_limits_are_refused(tmp_path):
    yaml_file = tmp_path / "advisory.yaml"
    yaml_file.write_text("id: x", encoding="utf-8")
    code, _, err = call(commands.run_import_command, ns(file=str(yaml_file)), "osv", engine_factory=never_connect)
    assert code == 2 and "unsupported_file_type" in err
    code, _, err = call(commands.run_import_command, ns(file=str(osv_zip(tmp_path)), max_records=0), "osv",
                        engine_factory=never_connect)
    assert code == 2 and "invalid_max_records" in err


def test_commands_are_registered_on_the_operator_cli(tmp_path):
    from app import cli
    path = osv_zip(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        assert cli.main(["import-osv", "--file", str(path), "--database", "vapt360", "--dry-run"]) == 2
        assert cli.main(["import-osv", "--file", str(path), "--database", "vuln_dry", "--dry-run", "--max-records", "2"]) == 1
        with pytest.raises(SystemExit):
            cli.main(["import-nvd", "--file", str(path), "--database", "vuln_dry", "--max-records", "2"])   # not an NVD option
    assert "protected_database" in err.getvalue() and "record_limit_reached" in out.getvalue()
