"""Protected-database operator override (2026-12-10). Database-free: run with
`pytest --noconftest -p no:cacheprovider tests/test_catalogue_protected_override.py`.

The default stays a refusal; the override needs --allow-protected-database, --confirm-database <same name>, the
expected cluster system identifier and (for writes) --operator. `vapt360_test` is never overridable.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
from types import SimpleNamespace

import pytest

from app.modules.container import commands as container_commands
from app.modules.sbom.catalogue import commands
from app.modules.sbom.catalogue.target import (
    ServerIdentity, TargetRefused, check_requested_database, is_protected_override, verify_identity,
)

SYSID = "7000000000000000001"


def ns(**kw):
    base = {"file": "x.json", "database": "vuln_catalogue_test", "expect_system_id": SYSID, "dry_run": False,
            "max_records": None}
    return argparse.Namespace(**(base | kw))


def call(fn, *args, **kw):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = fn(*args, **kw)
    return code, out.getvalue(), err.getvalue()


def osv_file(tmp_path):
    # Unit-test input only (never imported anywhere): a minimal, schema-valid OSV document.
    path = tmp_path / "unit-test-advisory.json"
    path.write_text(json.dumps({"schema_version": "1.6.0", "id": "UNITTEST-0001", "modified": "2024-01-01T00:00:00Z",
                                "affected": [{"package": {"ecosystem": "npm", "name": "unit-test-package"},
                                              "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"},
                                                                                         {"fixed": "1.0.0"}]}]}]}))
    return path


# ---------------------------------------------------------------- target checks

def test_default_still_refuses_both_protected_names():
    for name in ("vapt360", "vapt360_test"):
        with pytest.raises(TargetRefused) as exc:
            check_requested_database(name)
        assert exc.value.code == "protected_database"


@pytest.mark.parametrize("confirm,code", [(None, "protected_database_confirmation_mismatch"),
                                         ("vapt360_test", "protected_database_confirmation_mismatch"),
                                         ("VAPT360", "protected_database_confirmation_mismatch"),
                                         (" vapt360", "protected_database_confirmation_mismatch")])
def test_override_needs_the_exact_typed_confirmation(confirm, code):
    with pytest.raises(TargetRefused) as exc:
        check_requested_database("vapt360", allow_protected=True, confirm=confirm)
    assert exc.value.code == code


def test_confirmation_alone_is_not_an_override():
    with pytest.raises(TargetRefused) as exc:
        check_requested_database("vapt360", confirm="vapt360")
    assert exc.value.code == "protected_database"


def test_override_accepts_only_the_original_database():
    assert check_requested_database("vapt360", allow_protected=True, confirm="vapt360") == "vapt360"
    with pytest.raises(TargetRefused) as exc:
        check_requested_database("vapt360_test", allow_protected=True, confirm="vapt360_test")
    assert exc.value.code == "protected_database_not_overridable"


@pytest.mark.parametrize("kw", [{"allow_protected": True}, {"confirm": "scratch_db"},
                                {"allow_protected": True, "confirm": "scratch_db"}])
def test_override_flags_on_an_unprotected_name_are_refused(kw):
    with pytest.raises(TargetRefused) as exc:
        check_requested_database("scratch_db", **kw)
    assert exc.value.code == "protected_override_not_applicable"


def test_is_protected_override():
    assert is_protected_override("vapt360", True)
    assert not is_protected_override("vapt360", False)
    assert not is_protected_override("vapt360_test", True)


def test_identity_check_with_override():
    verify_identity("vapt360", SYSID, ServerIdentity("vapt360", "h", 5432, SYSID), allow_protected=True)
    with pytest.raises(TargetRefused) as exc:              # override never bypasses the cluster identity
        verify_identity("vapt360", SYSID, ServerIdentity("vapt360", "h", 5432, "999"), allow_protected=True)
    assert exc.value.code == "server_identity_mismatch"
    with pytest.raises(TargetRefused) as exc:              # nor an unreadable identity
        verify_identity("vapt360", SYSID, ServerIdentity("vapt360", "h", 5432, None), allow_protected=True)
    assert exc.value.code == "server_identity_unavailable"
    with pytest.raises(TargetRefused) as exc:              # without the override the original stays refused
        verify_identity("vapt360", SYSID, ServerIdentity("vapt360", "h", 5432, SYSID))
    assert exc.value.code == "protected_database"
    with pytest.raises(TargetRefused) as exc:              # connected somewhere protected that was not requested
        verify_identity("scratch_db", SYSID, ServerIdentity("vapt360", "h", 5432, SYSID), allow_protected=True)
    assert exc.value.code == "protected_database"
    with pytest.raises(TargetRefused) as exc:
        verify_identity("vapt360_test", SYSID, ServerIdentity("vapt360_test", "h", 5432, SYSID), allow_protected=True)
    assert exc.value.code == "protected_database"


# ---------------------------------------------------------------- CLI behaviour

def never_connect(*a, **k):
    pytest.fail("connected to a database")


PROTECTED = {"database": "vapt360", "allow_protected_database": True, "confirm_database": "vapt360"}


def test_import_without_override_refuses_vapt360_before_connecting(tmp_path):
    code, _, err = call(commands.run_import_command, ns(file=str(osv_file(tmp_path)), database="vapt360"), "osv",
                        engine_factory=never_connect)
    assert code == commands.EXIT_REFUSED and "protected_database" in err


@pytest.mark.parametrize("operator", [None, "", "   ", "bad;label", "x" * 101])
def test_override_write_needs_a_valid_operator_label(tmp_path, operator):
    code, _, err = call(commands.run_import_command, ns(file=str(osv_file(tmp_path)), operator=operator, **PROTECTED),
                        "osv", engine_factory=never_connect)
    assert code == commands.EXIT_REFUSED and "operator_required" in err


def test_override_dry_run_needs_no_operator_and_never_connects(tmp_path):
    code, out, _ = call(commands.run_import_command, ns(file=str(osv_file(tmp_path)), dry_run=True,
                                                         expect_system_id=None, **PROTECTED), "osv",
                        engine_factory=never_connect)
    assert code == commands.EXIT_OK and "DRY RUN" in out


def test_override_write_still_needs_the_system_identifier(tmp_path):
    code, _, err = call(commands.run_import_command, ns(file=str(osv_file(tmp_path)), expect_system_id=None,
                                                         operator="ops", **PROTECTED), "osv", engine_factory=never_connect)
    assert code == commands.EXIT_REFUSED and "expected_system_id_required" in err


def test_factory_receives_the_override_only_when_given(tmp_path):
    seen = []

    def factory(database, expected, **kw):
        seen.append((database, expected, kw))
        raise TargetRefused("stop_here")

    call(commands.run_import_command, ns(file=str(osv_file(tmp_path)), operator="ops", **PROTECTED), "osv",
         engine_factory=factory)
    call(commands.run_import_command, ns(file=str(osv_file(tmp_path))), "osv", engine_factory=factory)
    assert seen == [("vapt360", SYSID, {"allow_protected": True}), ("vuln_catalogue_test", SYSID, {})]


class _FakeStore:
    def __init__(self, engine):
        self.engine = engine

    @contextlib.contextmanager
    def lock(self):
        yield


def _summary(status="completed"):
    return SimpleNamespace(source="osv", dry_run=False, status=status, records_seen=1, valid=1, rejected=0,
                           duplicates_in_file=0, batches=1, inserted=1, updated=0, unchanged=0, stale=0, file_error=None,
                           rejected_by_code={}, warnings_by_code={})


@pytest.mark.parametrize("override,expected_events", [(True, 1), (False, 0)])
def test_protected_import_is_audited(tmp_path, monkeypatch, override, expected_events):
    from app.modules.sbom.catalogue import sql_store
    monkeypatch.setattr(sql_store, "SqlCatalogueStore", _FakeStore)
    monkeypatch.setattr(commands, "run_import", lambda **kw: _summary())
    events = []
    monkeypatch.setattr(commands, "audit_protected_write", lambda engine, event, **kw: events.append((event, kw)))
    args = ns(file=str(osv_file(tmp_path)), operator="ops team", **PROTECTED) if override else ns(file=str(osv_file(tmp_path)))
    code, _, _ = call(commands.run_import_command, args, "osv", engine_factory=lambda d, e, **k: object())
    assert code == commands.EXIT_OK and len(events) == expected_events
    if override:
        event, kw = events[0]
        assert event == "catalogue.protected_import" and kw["operator"] == "ops team" and kw["database"] == "vapt360"
        assert kw["metadata"]["source"] == "osv" and len(kw["metadata"]["file_sha256"]) == 64
        assert "unit-test-advisory" not in json.dumps(kw)        # no file name or path in the audit metadata


def test_audit_failure_is_reported_with_fixed_text(capsys):
    class Broken:
        def connect(self, *a, **k):
            raise RuntimeError("postgresql://user:secret@host/db")

    commands.audit_protected_write(Broken(), "catalogue.protected_import", database="vapt360", operator="ops",
                                   outcome="success", metadata={})
    err = capsys.readouterr().err
    assert "audit_event_not_recorded" in err and "secret" not in err


@pytest.mark.parametrize("source", ["kev", "epss"])
def test_exploit_import_override_needs_operator(source):
    code, _, err = call(commands.run_exploit_import_command, ns(file="x.json", **PROTECTED), source,
                        engine_factory=never_connect)
    assert code == commands.EXIT_REFUSED and "operator_required" in err


def test_rescore_and_status_follow_the_same_rules():
    code, _, err = call(commands.run_rescore_command, ns(all=False, database="vapt360"), engine_factory=never_connect)
    assert code == commands.EXIT_REFUSED and "protected_database" in err
    code, _, err = call(commands.run_rescore_command, ns(all=False, **PROTECTED), engine_factory=never_connect)
    assert code == commands.EXIT_REFUSED and "operator_required" in err
    seen = []

    def factory(database, expected, **kw):
        seen.append(kw)
        raise TargetRefused("stop_here")
    call(commands.run_status_command, ns(**PROTECTED), engine_factory=factory)     # read-only: no operator needed
    assert seen == [{"allow_protected": True}]


def test_container_profile_command_uses_the_same_override():
    base = {"enable": True, "disable": False, "expect_system_id": SYSID}
    code, _, err = call(container_commands.run_profile_command, argparse.Namespace(database="vapt360", **base),
                        engine_factory=never_connect)
    assert code == container_commands.EXIT_REFUSED and "protected_database" in err
    code, _, err = call(container_commands.run_profile_command,
                        argparse.Namespace(**PROTECTED, operator=None, **base), engine_factory=never_connect)
    assert code == container_commands.EXIT_REFUSED and "operator_required" in err
    seen = []

    def factory(database, expected, **kw):
        seen.append((database, kw))
        raise TargetRefused("stop_here")
    call(container_commands.run_profile_command, argparse.Namespace(**PROTECTED, operator="ops", **base),
         engine_factory=factory)
    assert seen == [("vapt360", {"allow_protected": True})]


def test_cli_parsers_expose_the_override_flags():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    commands.add_parsers(sub)
    container_commands.add_parsers(sub)
    for cmd in (["import-osv", "--file", "f.json"], ["import-nvd", "--file", "f.json"], ["import-kev", "--file", "f.json"],
                ["import-epss", "--file", "f.csv"], ["rescore-cvss", "--expect-system-id", SYSID],
                ["vulnerability-source-status", "--expect-system-id", SYSID],
                ["container-profile", "--enable", "--expect-system-id", SYSID]):
        a = parser.parse_args(cmd + ["--database", "vapt360", "--allow-protected-database", "--confirm-database", "vapt360",
                                     "--operator", "ops"])
        assert a.allow_protected_database and a.confirm_database == "vapt360" and a.operator == "ops"


@pytest.mark.parametrize("label,ok", [("SecureRoot operator (user-authorized assisted import)", True), ("ops", True),
                                      ("a" * 100, True), ("a" * 101, False), ("x; drop", False), ("<b>", False),
                                      ("line\nbreak", False), ("", False)])
def test_operator_label_charset(label, ok):
    args = ns(file="x.json", **{**PROTECTED, "operator": label})
    if ok:
        assert commands.resolve_target(args)[2] == label.strip()
    else:
        with pytest.raises(commands.TargetRefused, match="operator_required"):
            commands.resolve_target(args)
