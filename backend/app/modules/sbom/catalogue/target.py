"""Database target checks for the operator importers (checkpoint 2A.3).

Before ANY write:
1. the requested name is a plain PostgreSQL identifier and is not a protected
   database (`vapt360`, `vapt360_test`): refused before connecting;
2. after connecting, the actual `current_database()` must equal the request;
3. the server's system identifier must equal the operator-supplied
   `--expect-system-id` (it identifies the PostgreSQL cluster, so another
   server reachable under the same address is refused); if it cannot be read
   the run is refused (fail closed);
4. the six catalogue tables must exist (migration c8e1a3f5b7d9 applied); the
   importer never creates a database or runs a migration.

The connection reuses the configured server and credentials of DATABASE_URL
with only the database name replaced, explicitly; the URL is never printed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

PROTECTED_DATABASES = frozenset({"vapt360", "vapt360_test"})
# Protected-database override (2026-12-10): ONLY the original application database may be written by an operator,
# and only with --allow-protected-database AND --confirm-database naming it again AND the expected cluster system
# identifier. `vapt360_test` is never overridable (the test suite migrates and empties it).
OVERRIDABLE_DATABASES = frozenset({"vapt360"})
CATALOGUE_TABLES = ("vuln_sync_runs", "vuln_source_records", "vuln_aliases", "vuln_affected_packages",
                    "vuln_severities", "vuln_references")
_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_SYSTEM_ID = re.compile(r"^[0-9]{1,20}$")


class TargetRefused(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ServerIdentity:
    database: str
    address: str | None
    port: int | None
    system_identifier: str | None


def check_requested_database(name: object, *, allow_protected: bool = False, confirm: object = None) -> str:
    """Refuse protected names unless the explicit, typed override is given (default: refuse).

    The override needs BOTH `allow_protected` and `confirm` equal to the requested name, and only for a database in
    OVERRIDABLE_DATABASES. Override flags on an unprotected name are refused too, so a mistyped target never
    silently "works" with a dangerous flag attached.
    """
    if not isinstance(name, str) or not _NAME.match(name):
        raise TargetRefused("invalid_database_name")
    if name in PROTECTED_DATABASES:
        if not allow_protected:
            raise TargetRefused("protected_database")
        if name not in OVERRIDABLE_DATABASES:
            raise TargetRefused("protected_database_not_overridable")
        if confirm != name:
            raise TargetRefused("protected_database_confirmation_mismatch")
    elif allow_protected or confirm is not None:
        raise TargetRefused("protected_override_not_applicable")
    return name


def is_protected_override(name: str, allow_protected: bool) -> bool:
    return bool(allow_protected) and name in OVERRIDABLE_DATABASES


def check_expected_system_id(value: object) -> str:
    if not isinstance(value, str) or not _SYSTEM_ID.match(value):
        raise TargetRefused("expected_system_id_required")
    return value


def verify_identity(requested: str, expected_system_id: str, observed: ServerIdentity, *,
                    allow_protected: bool = False) -> None:
    if observed.database in PROTECTED_DATABASES and not (
            allow_protected and observed.database == requested and requested in OVERRIDABLE_DATABASES):
        raise TargetRefused("protected_database")
    if observed.database != requested:
        raise TargetRefused("database_mismatch")
    if observed.system_identifier is None:
        raise TargetRefused("server_identity_unavailable")
    if observed.system_identifier != expected_system_id:
        raise TargetRefused("server_identity_mismatch")


def target_url(requested: str) -> Any:
    """The configured server and login with ONLY the database name replaced."""
    from sqlalchemy.engine import make_url

    from app.core.config import get_settings
    return make_url(get_settings().database_url).set(database=requested)


def read_identity(conn: Any) -> ServerIdentity:
    from sqlalchemy import text
    db, addr, port = conn.execute(text("SELECT current_database(), host(inet_server_addr()), inet_server_port()")).one()
    try:
        sysid = conn.execute(text("SELECT system_identifier::text FROM pg_control_system()")).scalar()
    except Exception:                               # no privilege: fail closed in verify_identity
        conn.rollback()
        sysid = None
    return ServerIdentity(db, addr, port, sysid)


def check_catalogue_present(conn: Any) -> None:
    from sqlalchemy import text
    for table in CATALOGUE_TABLES:
        if conn.execute(text("SELECT to_regclass(:t)"), {"t": f"public.{table}"}).scalar() is None:
            raise TargetRefused("catalogue_not_migrated")
