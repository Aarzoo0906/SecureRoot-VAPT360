"""P0-1: the API and worker refuse to start with a database login that could bypass RLS (DB-free unit tests)."""
from __future__ import annotations

import logging
from collections import namedtuple
from types import SimpleNamespace

import pytest

from app.db import runtime_security as rs

Role = namedtuple("Role", "rolname rolsuper rolbypassrls rolcreaterole rolcreatedb rolreplication is_login")


def role(name, *, login=False, superuser=False, bypass=False, createrole=False, createdb=False, replication=False):
    return Role(name, superuser, bypass, createrole, createdb, replication, login)


SAFE_ROLES = [role("vapt360_api_login", login=True), role("vapt360_app")]


class _Result:
    def __init__(self, value):
        self.value = value

    def one(self):
        return self.value

    def all(self):
        return self.value

    def scalar_one(self):
        return self.value

    def scalars(self):
        return self


class FakeConn:
    def __init__(self, *, login="vapt360_api_login", database="vapt360", roles=SAFE_ROLES, owned=0, unprotected=()):
        self.answers = {
            rs.IDENTITY_SQL: (login, database), rs.ROLES_SQL: list(roles), rs.OWNED_TABLES_SQL: owned,
            rs.UNPROTECTED_TENANT_TABLES_SQL: list(unprotected),
        }

    def execute(self, statement, *_a, **_k):
        return _Result(self.answers[statement])

    def rollback(self):
        pass


def inspect(conn, *, session_role="vapt360_app", expected="vapt360", production=True):
    return rs.inspect_connection(conn, component="api", session_role=session_role, expected_database=expected,
                                 require_production_settings=production)


def test_least_privilege_login_passes():
    report = inspect(FakeConn())
    assert report.ok, report.problems


@pytest.mark.parametrize("kwargs,label", [
    ({"superuser": True}, "SUPERUSER"), ({"bypass": True}, "BYPASSRLS"), ({"createrole": True}, "CREATEROLE"),
    ({"replication": True}, "REPLICATION"), ({"createdb": True}, "CREATEDB"),
])
def test_privileged_login_is_refused(kwargs, label):
    report = inspect(FakeConn(roles=[role("vapt360", login=True, **kwargs), role("vapt360_app")]))
    assert any(label in p and "the login" in p for p in report.problems)


def test_membership_in_a_privileged_role_is_refused():
    """SET ROLE to a superuser/BYPASSRLS role (e.g. from injected SQL) must not be possible."""
    report = inspect(FakeConn(roles=SAFE_ROLES + [role("vapt360", superuser=True, bypass=True)]))
    assert any("'vapt360' reachable from the login has SUPERUSER" in p for p in report.problems)
    report = inspect(FakeConn(roles=SAFE_ROLES + [role("pg_write_server_files")]))
    assert any("pg_write_server_files" in p for p in report.problems)


def test_table_owner_login_is_refused():
    assert any("owners bypass RLS" in p for p in inspect(FakeConn(owned=42)).problems)


def test_tenant_tables_without_rls_are_refused():
    report = inspect(FakeConn(unprotected=["findings", "sbom_documents"]))
    assert any("2 tenant table(s)" in p and "findings" in p for p in report.problems)


def test_session_role_must_be_reachable_and_set_in_production():
    assert any("not a role the login can switch to" in p
               for p in inspect(FakeConn(), session_role="vapt360_worker").problems)
    assert any("DB_SESSION_ROLE is not set" in p for p in inspect(FakeConn(), session_role=None).problems)
    assert inspect(FakeConn(), session_role=None, expected=None, production=False).ok


def test_expected_database_must_match_and_be_set_in_production():
    assert any("expected 'vapt360'" in p for p in inspect(FakeConn(database="vapt360_test")).problems)
    assert any("DB_EXPECTED_DATABASE is not set" in p for p in inspect(FakeConn(), expected=None).problems)


def _settings(mode, env="production"):
    return SimpleNamespace(effective_db_runtime_security=mode, db_session_role="vapt360_app",
                           db_expected_database="vapt360", app_env=env)


class FakeEngine:
    def __init__(self, conn=None, error=None):
        self.conn, self.error = conn, error

    def connect(self):
        engine = self

        class _Ctx:
            def __enter__(self):
                if engine.error:
                    raise engine.error
                return engine.conn

            def __exit__(self, *exc):
                return False
        return _Ctx()


def test_enforce_mode_refuses_to_start_without_leaking_credentials():
    engine = FakeEngine(FakeConn(roles=[role("vapt360", login=True, superuser=True, bypass=True)]))
    with pytest.raises(rs.UnsafeDatabaseRuntime) as exc:
        rs.verify_runtime_database_security(engine, _settings("enforce"), component="api")
    assert "SUPERUSER" in str(exc.value) and "BYPASSRLS" in str(exc.value)
    assert "://" not in str(exc.value)


def test_unverifiable_database_is_unsafe():
    engine = FakeEngine(error=OSError("connection refused for postgresql://vapt360:pw@127.0.0.1:5433/vapt360"))
    with pytest.raises(rs.UnsafeDatabaseRuntime) as exc:
        rs.verify_runtime_database_security(engine, _settings("enforce"), component="worker")
    assert "could not be verified (OSError)" in str(exc.value) and "pw@" not in str(exc.value)


def test_warn_mode_logs_and_continues(caplog):
    engine = FakeEngine(FakeConn(roles=[role("vapt360", login=True, superuser=True)]))
    with caplog.at_level(logging.WARNING, logger="vapt360.db.runtime_security"):
        report = rs.verify_runtime_database_security(engine, _settings("warn", "development"), component="api")
    assert not report.ok and "UNSAFE database runtime tolerated in development" in caplog.text


def test_safe_login_starts_in_enforce_mode():
    assert rs.verify_runtime_database_security(FakeEngine(FakeConn()), _settings("enforce"), component="api").ok


# ------------------------------------------------------------------ settings
def _make(**env):
    from app.core.config import Settings
    return Settings(_env_file=None, database_url="postgresql+psycopg://u@127.0.0.1:5433/vapt360",
                    jwt_secret_key="Zq8#vL2m!Rt9@wK4pX7&nB3cY6$hJ1sD5fG0aE", **env)


def test_default_mode_is_enforce_outside_development():
    assert _make(app_env="development").effective_db_runtime_security == "warn"
    assert _make(app_env="development", db_runtime_security="enforce").effective_db_runtime_security == "enforce"


def test_warn_mode_is_rejected_outside_development():
    with pytest.raises(ValueError, match="DB_RUNTIME_SECURITY=warn"):
        _make(app_env="staging", db_runtime_security="warn")


def test_api_lifespan_runs_the_check(monkeypatch):
    """The API refuses to start when the check raises (TestClient runs the lifespan on enter)."""
    from fastapi.testclient import TestClient

    import app.main as main_module

    def refuse(*_a, **_k):
        raise rs.UnsafeDatabaseRuntime("api: unsafe database runtime: the login has SUPERUSER")

    monkeypatch.setattr(main_module, "verify_runtime_database_security", refuse)
    with pytest.raises(rs.UnsafeDatabaseRuntime):
        with TestClient(main_module.app):
            pass


def test_worker_exits_before_claiming_when_unsafe(monkeypatch):
    from app.workers import scan_worker

    def refuse(*_a, **_k):
        raise rs.UnsafeDatabaseRuntime("worker: unsafe database runtime: the login has BYPASSRLS")

    monkeypatch.setattr(rs, "verify_runtime_database_security", refuse)

    def no_worker(*_a, **_k):
        raise AssertionError("the worker must not be constructed")

    monkeypatch.setattr(scan_worker, "ScanWorker", no_worker)
    assert scan_worker.main(["--once"]) == 3
