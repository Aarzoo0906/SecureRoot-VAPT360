"""Decide whether a database may be used (and migrated) by the test suite.

A database NAME is never proof that a database is disposable (P1-8, 2026-12-11): the earlier rule — "the name
contains 'test'" — accepted `vapt360_test` on the protected development cluster and the suite then ran
`alembic upgrade head` there. The suite now fails closed unless ALL of the following hold:

Before connecting (pure, `assert_safe_test_database`):
 1. the run is explicitly authorised: VAPT360_TEST_DB_AUTHORIZED=1;
 2. an approved target is declared through VAPT360_TEST_DB_{HOST,PORT,NAME,SYSTEM_IDENTIFIER,OWNER,MARKER};
 3. TEST_DATABASE_URL is a PostgreSQL URL whose host, port and database equal the declared target exactly;
 4. the host is a loopback address (tests never reach another machine);
 5. the database name is not protected (vapt360, postgres, templates, restore copies) and carries a test marker;
 6. the server (host, port) is not the server of DATABASE_URL (the development database's cluster).

After connecting, before any migration or write (`verify_test_database_identity`):
 7. current_database(), the cluster's system identifier, the database owner and the database COMMENT (the
    disposable marker, which must start with "Disposable: VAPT360") equal the declared target.

Errors never contain credentials: URLs are described as host:port/database only.
"""
from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

TEST_NAME_MARKERS = ("_test", "test_", "-test", "test-")
MARKER_PREFIX = "Disposable: VAPT360"
# Never a test target, whatever else is declared.
PROTECTED_DATABASE_NAMES = frozenset({"vapt360", "postgres", "template0", "template1"})
PROTECTED_DATABASE_PREFIXES = ("vapt360_restore",)

ENV_AUTHORIZED = "VAPT360_TEST_DB_AUTHORIZED"
ENV_HOST = "VAPT360_TEST_DB_HOST"
ENV_PORT = "VAPT360_TEST_DB_PORT"
ENV_NAME = "VAPT360_TEST_DB_NAME"
ENV_SYSTEM_IDENTIFIER = "VAPT360_TEST_DB_SYSTEM_IDENTIFIER"
ENV_OWNER = "VAPT360_TEST_DB_OWNER"
ENV_MARKER = "VAPT360_TEST_DB_MARKER"
POLICY_ENV = (ENV_HOST, ENV_PORT, ENV_NAME, ENV_SYSTEM_IDENTIFIER, ENV_OWNER, ENV_MARKER)

IDENTITY_SQL = (
    "SELECT current_database(), (SELECT system_identifier::text FROM pg_control_system()), "
    "pg_get_userbyid(d.datdba), coalesce(shobj_description(d.oid, 'pg_database'), ''), current_user "
    "FROM pg_database d WHERE d.datname = current_database()"
)


class UnsafeTestDatabase(RuntimeError):
    pass


def describe_url(url: str) -> str:
    """Host, port and database name only — never credentials."""
    parts = urlsplit(url)
    host = parts.hostname or "?"
    port = f":{parts.port}" if parts.port else ""
    return f"{host}{port}{parts.path or '/?'}"


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _server(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if host in ("localhost", "::1"):
        host = "127.0.0.1"
    return host, parts.port or 5432


def is_protected_database_name(name: str) -> bool:
    lowered = (name or "").lower()
    return lowered in PROTECTED_DATABASE_NAMES or lowered.startswith(PROTECTED_DATABASE_PREFIXES)


@dataclass(frozen=True)
class TestTargetPolicy:
    """The one database a test run is authorised to migrate and write to."""

    __test__ = False  # not a pytest test class

    host: str
    port: int
    database: str
    system_identifier: str
    owner: str
    marker: str

    @classmethod
    def from_environment(cls, environ: Mapping[str, str] | None = None) -> "TestTargetPolicy":
        env = os.environ if environ is None else environ
        if env.get(ENV_AUTHORIZED) != "1":
            raise UnsafeTestDatabase(
                f"Database-backed tests are not authorised: set {ENV_AUTHORIZED}=1 together with an approved "
                f"disposable target ({', '.join(POLICY_ENV)}). See docs/test-database-safety.md. Refusing.")
        missing = [k for k in POLICY_ENV if not (env.get(k) or "").strip()]
        if missing:
            raise UnsafeTestDatabase(f"Approved test target incomplete: {', '.join(missing)} not set. Refusing.")
        port_text = env[ENV_PORT].strip()
        if not port_text.isdigit() or not 0 < int(port_text) < 65536:
            raise UnsafeTestDatabase(f"{ENV_PORT} is not a TCP port. Refusing.")
        sysid = env[ENV_SYSTEM_IDENTIFIER].strip()
        if not sysid.isdigit():
            raise UnsafeTestDatabase(f"{ENV_SYSTEM_IDENTIFIER} must be the cluster's numeric system identifier.")
        marker = env[ENV_MARKER]
        if not marker.startswith(MARKER_PREFIX) or len(marker) < len(MARKER_PREFIX) + 8 \
                or len(marker) > 1000 or any(c in marker for c in "\r\n\x00"):
            raise UnsafeTestDatabase(f"{ENV_MARKER} must be the database comment and start with {MARKER_PREFIX!r}.")
        return cls(env[ENV_HOST].strip(), int(port_text), env[ENV_NAME].strip(), sysid, env[ENV_OWNER].strip(),
                   marker)


def assert_safe_test_database(test_url: str | None, dev_url: str | None,
                              policy: TestTargetPolicy | None = None) -> str:
    """Return `test_url` if it may be used, else raise (pure: no connection). See module docstring, rules 1-6.

    `policy` defaults to the one declared in the environment (rules 1-2)."""
    if not test_url:
        raise UnsafeTestDatabase(
            "TEST_DATABASE_URL is not set. The test suite refuses to fall back to DATABASE_URL (the development "
            "database). See docs/test-database-safety.md.")
    parts = urlsplit(test_url)
    name = (parts.path or "").lstrip("/")
    if not parts.scheme.startswith("postgresql"):
        raise UnsafeTestDatabase(f"TEST_DATABASE_URL '{describe_url(test_url)}' is not a PostgreSQL URL. Refusing.")
    if not name or is_protected_database_name(name):
        raise UnsafeTestDatabase(f"TEST_DATABASE_URL '{describe_url(test_url)}' names a protected database. Refusing.")
    if not any(marker in name.lower() for marker in TEST_NAME_MARKERS):
        raise UnsafeTestDatabase(
            f"TEST_DATABASE_URL points at '{describe_url(test_url)}', whose database name does not look like a test "
            "database (expected a name containing 'test'). Refusing.")
    if dev_url:
        if _server(dev_url) == _server(test_url):
            raise UnsafeTestDatabase(
                f"TEST_DATABASE_URL '{describe_url(test_url)}' is on the same PostgreSQL server as DATABASE_URL "
                f"('{describe_url(dev_url)}'). Tests must use a separate, disposable cluster. Refusing.")
    host = parts.hostname or ""
    if not _is_loopback(host):
        raise UnsafeTestDatabase(f"TEST_DATABASE_URL host '{host}' is not a loopback address. Refusing.")
    policy = TestTargetPolicy.from_environment() if policy is None else policy
    if _server(test_url) != _server(f"postgresql://{policy.host}:{policy.port}/") or name != policy.database:
        raise UnsafeTestDatabase(
            f"TEST_DATABASE_URL '{describe_url(test_url)}' is not the approved test target "
            f"'{policy.host}:{policy.port}/{policy.database}'. Refusing.")
    return test_url


def check_identity_row(row, policy: TestTargetPolicy) -> dict:
    """Rule 7 on the IDENTITY_SQL row; returns a credential-free description for logs and evidence."""
    if row is None:
        raise UnsafeTestDatabase("Test database identity could not be read. Refusing.")
    database, sysid, owner, comment, current_user = row
    problems = []
    if database != policy.database:
        problems.append("database name")
    if str(sysid) != policy.system_identifier:
        problems.append("cluster system identifier")
    if owner != policy.owner:
        problems.append("database owner")
    if comment != policy.marker:
        problems.append("disposable marker (database comment)")
    if is_protected_database_name(database):
        problems.append("protected database")
    if problems:
        raise UnsafeTestDatabase(
            f"Connected database '{database}' does not match the approved test target: {', '.join(problems)} "
            "differ. Refusing before any migration or write.")
    return {"database": database, "system_identifier": str(sysid), "owner": owner, "current_user": current_user}


def verify_test_database_identity(connection, policy: TestTargetPolicy | None = None) -> dict:
    """Post-connect identity check (rule 7). `connection` is a SQLAlchemy Connection. Fails closed on any error."""
    from sqlalchemy import text

    policy = TestTargetPolicy.from_environment() if policy is None else policy
    try:
        row = connection.execute(text(IDENTITY_SQL)).first()
    except Exception as exc:  # noqa: BLE001 - any failure means the identity is unproven
        raise UnsafeTestDatabase(f"Test database identity could not be verified ({type(exc).__name__}). "
                                 "Refusing.") from None
    return check_identity_row(tuple(row) if row is not None else None, policy)


# The opt-in migration round trip runs in its own throwaway database, created
# and dropped by the test, never in the shared test database (repeated
# downgrade/upgrade cycles leave dropped columns behind, and PostgreSQL counts
# them toward its 1600-column limit) and never in the development database.
DISPOSABLE_MIGRATION_DB_PREFIX = "vapt360_test_migration_"


def assert_disposable_migration_database(name: str, test_url: str | None, dev_url: str | None,
                                         policy: TestTargetPolicy | None = None) -> str:
    """Return `name` if it is safe to create, migrate and drop, else raise.

    Rules:
    1. It must start with DISPOSABLE_MIGRATION_DB_PREFIX and have a suffix.
    2. It must be neither the shared test database nor the development database.
    3. TEST_DATABASE_URL itself must pass `assert_safe_test_database`, since the
       disposable database is created on that (approved) server.
    """
    assert_safe_test_database(test_url, dev_url, policy)
    lowered = (name or "").lower()
    if not lowered.startswith(DISPOSABLE_MIGRATION_DB_PREFIX) or len(lowered) <= len(DISPOSABLE_MIGRATION_DB_PREFIX):
        raise UnsafeTestDatabase(
            f"Disposable migration database '{name}' must start with '{DISPOSABLE_MIGRATION_DB_PREFIX}'. Refusing.")
    if not lowered.replace("_", "").isalnum():
        raise UnsafeTestDatabase(f"Disposable migration database '{name}' contains unexpected characters. Refusing.")
    for label, url in (("TEST_DATABASE_URL", test_url), ("DATABASE_URL", dev_url)):
        other = (urlsplit(url).path or "").lstrip("/").lower() if url else ""
        if other and other == lowered:
            raise UnsafeTestDatabase(f"Disposable migration database '{name}' is the {label} database. Refusing.")
    return name
