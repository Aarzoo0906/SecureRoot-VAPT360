"""P1-8 regression tests: the test suite may migrate and write ONLY to the approved disposable target.

DB-free (run with --noconftest as well). The live check is exercised through `check_identity_row` and a fake
connection; `test_conftest_verifies_identity_before_migrating` pins the order in conftest.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from tests import db_guard
from tests.db_guard import (
    TestTargetPolicy,
    UnsafeTestDatabase,
    assert_safe_test_database,
    check_identity_row,
    verify_test_database_identity,
)

MARKER = "Disposable: VAPT360 regression-test target; test-only cluster"
SYSID = "7716443035184963618"
POLICY = TestTargetPolicy("127.0.0.1", 5434, "vapt360_test_rc", SYSID, "p3b_admin", MARKER)
OK_URL = "postgresql+psycopg://p3b_admin:s3cr3t@127.0.0.1:5434/vapt360_test_rc"
DEV_URL = "postgresql+psycopg://vapt360:devpw@127.0.0.1:5433/vapt360"
GOOD_ROW = ("vapt360_test_rc", SYSID, "p3b_admin", MARKER, "p3b_admin")
ENV = {
    db_guard.ENV_AUTHORIZED: "1", db_guard.ENV_HOST: "127.0.0.1", db_guard.ENV_PORT: "5434",
    db_guard.ENV_NAME: "vapt360_test_rc", db_guard.ENV_SYSTEM_IDENTIFIER: SYSID, db_guard.ENV_OWNER: "p3b_admin",
    db_guard.ENV_MARKER: MARKER,
}


def _refused(url, dev=DEV_URL, policy=POLICY):
    with pytest.raises(UnsafeTestDatabase) as exc:
        assert_safe_test_database(url, dev, policy)
    message = str(exc.value)
    assert "s3cr3t" not in message and "devpw" not in message       # never echo credentials
    return message


# --------------------------------------------------------------------- before connecting
def test_original_database_is_rejected():
    _refused("postgresql+psycopg://vapt360:devpw@127.0.0.1:5433/vapt360")


@pytest.mark.parametrize("name", ["vapt360", "postgres", "template1", "vapt360_restore_rehearsal_20261210"])
def test_protected_databases_are_rejected_even_on_the_approved_server(name):
    _refused(f"postgresql+psycopg://p3b_admin:s3cr3t@127.0.0.1:5434/{name}",
             policy=TestTargetPolicy("127.0.0.1", 5434, name, SYSID, "p3b_admin", MARKER))


def test_test_named_database_on_the_development_server_is_rejected():
    """The pre-2026-12-11 hole: vapt360_test on 5433 was accepted and migrated."""
    _refused("postgresql+psycopg://vapt360:devpw@127.0.0.1:5433/vapt360_test",
             policy=TestTargetPolicy("127.0.0.1", 5433, "vapt360_test", SYSID, "vapt360", MARKER))


@pytest.mark.parametrize("url", [
    "postgresql+psycopg://u:s3cr3t@127.0.0.1:6543/anything_test",          # unknown port
    "postgresql+psycopg://u:s3cr3t@10.0.0.7:5434/vapt360_test_rc",         # not loopback
    "postgresql+psycopg://u:s3cr3t@db.example.com:5434/vapt360_test_rc",   # remote host
    "postgresql+psycopg://u:s3cr3t@127.0.0.1:5434/anything_test",          # not the approved database
])
def test_unknown_servers_and_undeclared_databases_are_rejected(url):
    _refused(url)


def test_non_postgres_and_unnamed_urls_are_rejected():
    _refused("sqlite:///vapt360_test.db")
    _refused("postgresql+psycopg://u:s3cr3t@127.0.0.1:5434/")
    _refused(None)


def test_name_without_test_marker_is_rejected():
    _refused("postgresql+psycopg://u:s3cr3t@127.0.0.1:5434/vapt360_prod",
             policy=TestTargetPolicy("127.0.0.1", 5434, "vapt360_prod", SYSID, "p3b_admin", MARKER))


def test_approved_target_is_accepted():
    assert assert_safe_test_database(OK_URL, DEV_URL, POLICY) == OK_URL
    assert assert_safe_test_database(OK_URL.replace("127.0.0.1", "localhost"), DEV_URL, POLICY)


# --------------------------------------------------------------------- explicit authorisation
def test_policy_requires_explicit_authorisation():
    env = dict(ENV)
    env.pop(db_guard.ENV_AUTHORIZED)
    with pytest.raises(UnsafeTestDatabase, match="not authorised"):
        TestTargetPolicy.from_environment(env)
    with pytest.raises(UnsafeTestDatabase):
        TestTargetPolicy.from_environment({**ENV, db_guard.ENV_AUTHORIZED: "yes"})


@pytest.mark.parametrize("key", db_guard.POLICY_ENV)
def test_policy_requires_every_identity_field(key):
    with pytest.raises(UnsafeTestDatabase):
        TestTargetPolicy.from_environment({**ENV, key: ""})


@pytest.mark.parametrize("key,value", [
    (db_guard.ENV_MARKER, "vapt360 test database"),          # no disposable prefix
    (db_guard.ENV_MARKER, "Disposable: VAPT360 x\nDROP"),    # control characters
    (db_guard.ENV_PORT, "54x4"),
    (db_guard.ENV_SYSTEM_IDENTIFIER, "cluster-a"),
])
def test_policy_rejects_malformed_values(key, value):
    with pytest.raises(UnsafeTestDatabase):
        TestTargetPolicy.from_environment({**ENV, key: value})


def test_policy_from_environment_round_trip():
    assert TestTargetPolicy.from_environment(ENV) == POLICY


def test_default_policy_comes_from_the_process_environment(monkeypatch):
    for key in (db_guard.ENV_AUTHORIZED, *db_guard.POLICY_ENV):
        monkeypatch.delenv(key, raising=False)
    with pytest.raises(UnsafeTestDatabase, match="not authorised"):
        assert_safe_test_database(OK_URL, DEV_URL)          # no policy declared: fail closed
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    assert assert_safe_test_database(OK_URL, DEV_URL) == OK_URL


# --------------------------------------------------------------------- after connecting (live identity)
def test_matching_live_identity_is_accepted():
    assert check_identity_row(GOOD_ROW, POLICY)["system_identifier"] == SYSID


@pytest.mark.parametrize("index,value,what", [
    (1, "1234567890123456789", "cluster system identifier"),
    (3, "", "disposable marker"),
    (3, "Disposable: VAPT360 some other run", "disposable marker"),
    (2, "vapt360", "database owner"),
    (0, "vapt360_test_other", "database name"),
])
def test_wrong_live_identity_is_rejected(index, value, what):
    row = list(GOOD_ROW)
    row[index] = value
    with pytest.raises(UnsafeTestDatabase, match=what):
        check_identity_row(tuple(row), POLICY)


def test_unreadable_identity_fails_closed():
    class Broken:
        def execute(self, *_a, **_k):
            raise RuntimeError("permission denied for function pg_control_system")

    with pytest.raises(UnsafeTestDatabase, match="could not be verified"):
        verify_test_database_identity(Broken(), POLICY)
    with pytest.raises(UnsafeTestDatabase):
        check_identity_row(None, POLICY)


def test_verify_reads_identity_through_the_connection():
    class Result:
        def first(self):
            return GOOD_ROW

    class Conn:
        def execute(self, statement, *_a, **_k):
            assert "pg_control_system" in str(statement) and "shobj_description" in str(statement)
            return Result()

    assert verify_test_database_identity(Conn(), POLICY)["database"] == "vapt360_test_rc"


# --------------------------------------------------------------------- migrations run only after verification
def test_conftest_verifies_identity_before_migrating():
    """Static order check: in test_engine, verify_test_database_identity is called before command.upgrade."""
    source = (Path(__file__).parent / "conftest.py").read_text(encoding="utf-8")
    fn = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.FunctionDef) and n.name == "test_engine")
    calls = [(n.lineno, ast.unparse(n.func)) for n in ast.walk(fn) if isinstance(n, ast.Call)]
    verify = min(line for line, name in calls if name == "verify_test_database_identity")
    upgrade = min(line for line, name in calls if name == "command.upgrade")
    guard = min(line for line, name in calls if name == "assert_safe_test_database")
    assert guard < verify < upgrade
