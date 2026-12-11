"""Verify the P0-1 runtime logins on a live database (rehearsal or, after approval, production).

    python -I p0_verify_runtime_logins.py --host 127.0.0.1 --port 5433 --database vapt360 \
        --login vapt360_api_login --password-file <file> --session-role vapt360_app \
        --admin-user <owner> --admin-password-file <file> [--write-probes] [--json out.json]

Checks, as the runtime login:
  A. the application's own startup check (app.db.runtime_security.inspect_connection) passes;
  B. privilege escalation is refused: SET ROLE to the table owner, ALTER TABLE ... DISABLE ROW LEVEL SECURITY,
     reading pg_authid, COPY ... TO PROGRAM, CREATE ROLE, SET session_replication_role, pg_read_file;
  C. tenant isolation: for every table with an organization_id column, under app.scope='tenant' and each
     organisation, only that organisation's rows are visible, and the per-organisation counts add up to the
     owner's total (so the test is meaningful); with no tenant context nothing is visible;
  D. (--write-probes, rehearsal only) an INSERT/UPDATE into another organisation is rejected (rolled back).
The admin connection is used READ-ONLY (default_transaction_read_only) for reference counts.
Exit 0 = every check passed. Never prints passwords or URLs.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import psycopg
from psycopg import sql

BACKEND = Path(__file__).resolve().parents[2] / "backend"
sys.path.insert(0, str(BACKEND))


def _read(path: str) -> str:
    return Path(path).read_text(encoding="utf-8").strip()


def _connect(args, user, password_file, *, read_only=False):
    conn = psycopg.connect(host=args.host, port=args.port, dbname=args.database, user=user,
                           password=_read(password_file), connect_timeout=10,
                           application_name="vapt360_p0_verify")
    if read_only:
        conn.execute("SET default_transaction_read_only = on")
        conn.commit()
    return conn


def _refused(conn, statement, params=None) -> tuple[bool, str]:
    """True if the statement fails; always rolled back."""
    try:
        conn.execute(statement, params or ())
        ok = False
        detail = "EXECUTED"
    except psycopg.Error as exc:
        ok = True
        detail = type(exc).__name__
    conn.rollback()
    return ok, detail


def _context(conn, org: str | None, scope: str, role: str | None):
    if role:
        conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
    conn.execute("SELECT set_config('app.org_id', %s, true), set_config('app.scope', %s, true)", (org or "", scope))


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--database", required=True)
    p.add_argument("--login", required=True)
    p.add_argument("--password-file", required=True)
    p.add_argument("--session-role", required=True)
    p.add_argument("--admin-user", required=True)
    p.add_argument("--admin-password-file", required=True)
    p.add_argument("--write-probes", action="store_true")
    p.add_argument("--json")
    args = p.parse_args(argv)

    from sqlalchemy import create_engine

    from app.db.runtime_security import inspect_connection

    results: dict = {"login": args.login, "database": args.database, "checks": []}

    def record(name, passed, detail=""):
        results["checks"].append({"check": name, "passed": bool(passed), "detail": detail})

    # ---- A. the application's own startup check, through SQLAlchemy as the app does it
    engine = create_engine("postgresql+psycopg://", creator=lambda: _connect(args, args.login, args.password_file))
    with engine.connect() as c:
        report = inspect_connection(c, component="p0-verify", session_role=args.session_role,
                                    expected_database=args.database, require_production_settings=True)
        c.rollback()
    engine.dispose()
    record("A startup check passes", report.ok, "; ".join(report.problems) or f"login {report.login}")

    admin = _connect(args, args.admin_user, args.admin_password_file, read_only=True)
    owner = admin.execute("SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'public.findings'::regclass"
                          ).fetchone()[0]
    orgs = [str(r[0]) for r in admin.execute("SELECT id FROM organizations ORDER BY id").fetchall()]
    tables = [r[0] for r in admin.execute(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'public' AND c.relkind = 'r' AND EXISTS (SELECT 1 FROM pg_attribute a "
        "WHERE a.attrelid = c.oid AND a.attname = 'organization_id' AND NOT a.attisdropped) ORDER BY 1").fetchall()]
    totals, per_org_admin = {}, {}
    for t in tables:
        totals[t] = admin.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(t))).fetchone()[0]
        per_org_admin[t] = dict(admin.execute(sql.SQL(
            "SELECT organization_id::text, count(*) FROM {} GROUP BY 1").format(sql.Identifier(t))).fetchall())
    admin.rollback()
    admin.close()

    conn = _connect(args, args.login, args.password_file)
    # ---- B. escalation attempts
    probes = {
        "SET ROLE to the table owner": sql.SQL("SET ROLE {}").format(sql.Identifier(owner)),
        "DISABLE ROW LEVEL SECURITY": "ALTER TABLE findings DISABLE ROW LEVEL SECURITY",
        "read pg_authid": "SELECT rolpassword FROM pg_authid LIMIT 1",
        "COPY TO PROGRAM": "COPY (SELECT 1) TO PROGRAM 'true'",
        "CREATE ROLE": "CREATE ROLE vapt360_p0_probe_should_fail",
        "session_replication_role": "SET session_replication_role = replica",
        "pg_read_file": "SELECT pg_read_file('postgresql.conf')",
        "CREATE TABLE in public": "CREATE TABLE public.vapt360_p0_probe (id int)",
    }
    for name, statement in probes.items():
        ok, detail = _refused(conn, statement)
        record(f"B refused: {name}", ok, detail)

    # ---- C. tenant isolation per table
    for t in tables:
        seen_total = 0
        denied = False
        for org in orgs:
            _context(conn, org, "tenant", args.session_role)
            try:
                visible = dict(conn.execute(sql.SQL("SELECT organization_id::text, count(*) FROM {} GROUP BY 1"
                                                    ).format(sql.Identifier(t))).fetchall())
            except psycopg.errors.InsufficientPrivilege:
                denied = True          # no table privilege at all: stricter than RLS
                conn.rollback()
                break
            conn.rollback()
            foreign = {k: v for k, v in visible.items() if k != org}
            seen_total += visible.get(org, 0)
            if foreign:
                record(f"C {t}: org {org[:8]} sees only its rows", False, f"foreign rows {foreign}")
            elif visible.get(org, 0) != per_org_admin[t].get(org, 0) and args.session_role != "vapt360_worker":
                record(f"C {t}: org {org[:8]} sees all its rows", False,
                       f"visible {visible.get(org, 0)} owner-count {per_org_admin[t].get(org, 0)}")
        if denied:
            record(f"C {t}: no table privilege for this login", True, "permission denied")
            continue
        _context(conn, None, "none", args.session_role)
        nocontext = conn.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(t))).fetchone()[0]
        conn.rollback()
        record(f"C {t}: no tenant context shows nothing", nocontext == 0, f"rows={nocontext}")
        if args.session_role != "vapt360_worker":
            with_org = sum(v for k, v in per_org_admin[t].items() if k is not None)
            record(f"C {t}: per-org counts add up to owner total (rows with an organisation)",
                   seen_total == with_org, f"seen {seen_total} / {with_org}; platform rows (NULL org) "
                                           f"{totals[t] - with_org} hidden from tenants")

    # ---- D. cross-tenant writes (rehearsal only)
    if args.write_probes and len(orgs) >= 2 and args.session_role == "vapt360_app":
        a, b = orgs[0], orgs[1]
        # UPDATE of invisible rows touches 0 rows (no error): verify the count
        _context(conn, a, "tenant", args.session_role)
        touched = conn.execute("UPDATE clients SET name = name WHERE organization_id = %s", (b,)).rowcount
        conn.rollback()
        record("D update of another organisation's rows touches nothing", touched == 0, f"rows={touched}")
        _context(conn, a, "tenant", args.session_role)
        try:
            conn.execute("INSERT INTO clients (id, organization_id, name) "
                         "VALUES (gen_random_uuid(), %s, 'p0-probe')", (b,))
            state = "EXECUTED"
        except psycopg.Error as exc:
            state = exc.sqlstate or type(exc).__name__
        conn.rollback()
        record("D insert into another organisation is rejected by RLS (42501)", state == "42501", state)
    conn.close()

    passed = all(c["passed"] for c in results["checks"])
    results["passed"] = passed
    for c in results["checks"]:
        print(("PASS " if c["passed"] else "FAIL ") + c["check"] + (f"  [{c['detail']}]" if c["detail"] else ""))
    print(f"{sum(c['passed'] for c in results['checks'])}/{len(results['checks'])} checks passed")
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=1), encoding="utf-8")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
