"""Runtime database security check (P0-1, 2026-12-11).

Row-level security only isolates tenants if the connecting login cannot step around it. PostgreSQL skips RLS
for superusers, for roles with BYPASSRLS and for a table's owner (no FORCE ROW LEVEL SECURITY here), and a
login that is a MEMBER of such a role can `SET ROLE` to it — including from an injected SQL statement. The
API and the worker therefore verify, before serving a request or claiming a job:

 1. the login (session_user) and every role it can become are not SUPERUSER / BYPASSRLS / CREATEROLE /
    REPLICATION / CREATEDB, and are not members of the privileged built-in pg_* roles;
 2. the login cannot become the owner of any table in the public schema;
 3. every public table with an organization_id or project_id column has RLS enabled and at least one policy;
 4. DB_SESSION_ROLE, when set, is a role the login can switch to (it is covered by rule 1 as well);
 5. outside development: DB_SESSION_ROLE and DB_EXPECTED_DATABASE are set and current_database() matches.

Mode (`Settings.effective_db_runtime_security`): 'enforce' raises UnsafeDatabaseRuntime (the process does not
start), 'warn' logs every problem (development only). Messages never contain credentials or URLs.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine

log = logging.getLogger("vapt360.db.runtime_security")

PRIVILEGED_BUILTIN_ROLES = frozenset({
    "pg_read_server_files", "pg_write_server_files", "pg_execute_server_program", "pg_read_all_data",
    "pg_write_all_data", "pg_signal_backend", "pg_checkpoint", "pg_create_subscription",
    "pg_use_reserved_connections", "pg_database_owner",
})

# session_user plus every role reachable through pg_auth_members (membership of any kind counts: a member
# with the SET option can switch to the role, one with INHERIT uses its privileges directly).
ROLES_SQL = text("""
WITH RECURSIVE reachable(oid) AS (
    SELECT oid FROM pg_roles WHERE rolname = session_user
    UNION
    SELECT m.roleid FROM pg_auth_members m JOIN reachable r ON m.member = r.oid
)
SELECT ro.rolname, ro.rolsuper, ro.rolbypassrls, ro.rolcreaterole, ro.rolcreatedb, ro.rolreplication,
       ro.rolname = session_user AS is_login
FROM pg_roles ro JOIN reachable r ON ro.oid = r.oid
ORDER BY ro.rolname
""")

OWNED_TABLES_SQL = text("""
SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND pg_has_role(session_user, c.relowner, 'MEMBER')
""")

UNPROTECTED_TENANT_TABLES_SQL = text("""
SELECT c.relname
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
  AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND NOT a.attisdropped
              AND a.attname IN ('organization_id', 'project_id'))
  AND (NOT c.relrowsecurity OR NOT EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid))
ORDER BY c.relname
""")

IDENTITY_SQL = text("SELECT session_user, current_database()")


class UnsafeDatabaseRuntime(RuntimeError):
    """The database login or schema would let this process bypass tenant isolation."""


@dataclass
class RuntimeSecurityReport:
    component: str
    login: str = "?"
    database: str = "?"
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def inspect_connection(conn: Connection, *, component: str, session_role: str | None,
                       expected_database: str | None, require_production_settings: bool) -> RuntimeSecurityReport:
    login, database = conn.execute(IDENTITY_SQL).one()
    report = RuntimeSecurityReport(component=component, login=login, database=database)
    problems = report.problems

    reachable = conn.execute(ROLES_SQL).all()
    names = {row.rolname for row in reachable}
    for row in reachable:
        who = "the login" if row.is_login else f"role {row.rolname!r} reachable from the login"
        for flag, label in ((row.rolsuper, "SUPERUSER"), (row.rolbypassrls, "BYPASSRLS"),
                            (row.rolcreaterole, "CREATEROLE"), (row.rolreplication, "REPLICATION"),
                            (row.rolcreatedb, "CREATEDB")):
            if flag:
                problems.append(f"{who} has {label}")
    for name in sorted(names & PRIVILEGED_BUILTIN_ROLES):
        problems.append(f"the login can use the privileged built-in role {name!r}")

    owned = conn.execute(OWNED_TABLES_SQL).scalar_one()
    if owned:
        problems.append(f"the login owns (or can become the owner of) {owned} table(s); owners bypass RLS")

    unprotected = conn.execute(UNPROTECTED_TENANT_TABLES_SQL).scalars().all()
    if unprotected:
        shown = ", ".join(unprotected[:10]) + (" ..." if len(unprotected) > 10 else "")
        problems.append(f"{len(unprotected)} tenant table(s) without RLS or without a policy: {shown}")

    if session_role:
        if session_role not in names:
            problems.append(f"DB_SESSION_ROLE {session_role!r} is not a role the login can switch to")
    elif require_production_settings:
        problems.append("DB_SESSION_ROLE is not set")

    if expected_database:
        if database != expected_database:
            problems.append(f"connected to database {database!r}, expected {expected_database!r}")
    elif require_production_settings:
        problems.append("DB_EXPECTED_DATABASE is not set")
    return report


def verify_runtime_database_security(engine: Engine, settings, *, component: str,
                                     session_role: str | None = None) -> RuntimeSecurityReport:
    """Run the checks on a fresh connection; raise in 'enforce' mode, log in 'warn' mode.

    `session_role` defaults to settings.db_session_role (the worker passes its own)."""
    mode = settings.effective_db_runtime_security
    role = settings.db_session_role if session_role is None else session_role
    try:
        with engine.connect() as conn:
            report = inspect_connection(conn, component=component, session_role=role,
                                        expected_database=settings.db_expected_database,
                                        require_production_settings=settings.app_env != "development")
            conn.rollback()
    except UnsafeDatabaseRuntime:
        raise
    except Exception as exc:  # noqa: BLE001 - an unverifiable database is an unsafe one
        report = RuntimeSecurityReport(component=component,
                                       problems=[f"database security could not be verified ({type(exc).__name__})"])
    if report.ok:
        log.info("%s database runtime security verified (login %s, database %s)",
                 component, report.login, report.database)
        return report
    summary = "; ".join(report.problems)
    if mode == "enforce":
        log.critical("%s refuses to start: unsafe database runtime (login %s, database %s): %s",
                     component, report.login, report.database, summary)
        raise UnsafeDatabaseRuntime(f"{component}: unsafe database runtime: {summary}")
    log.warning("%s: UNSAFE database runtime tolerated in development (login %s, database %s): %s",
                component, report.login, report.database, summary)
    return report
