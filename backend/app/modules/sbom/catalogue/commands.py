"""CLI handlers for the catalogue importers (checkpoint 2A.3), registered in app/cli.py.

    python -m app.cli import-osv --file PATH --database NAME --expect-system-id ID [--dry-run] [--max-records N]
    python -m app.cli import-nvd --file PATH --database NAME --expect-system-id ID [--dry-run]
    python -m app.cli vulnerability-source-status --database NAME --expect-system-id ID
    python -m app.cli import-kev  --file known_exploited_vulnerabilities.json --database NAME --expect-system-id ID [--dry-run]
    python -m app.cli import-epss --file epss_scores-YYYY-MM-DD.csv[.gz]       --database NAME --expect-system-id ID [--dry-run]
    python -m app.cli rescore-cvss --database NAME --expect-system-id ID [--all]
      (Phase 2 completion: exploitation intelligence and calculated CVSS; same target safety and import lock)

    Original database only (2026-12-10): add to any command above
      --allow-protected-database --confirm-database vapt360 --operator "LABEL"
    (vapt360_test is never overridable; writes need --operator and record an audit event; the identity checks
    below still apply. See docs/vulnerability-intelligence.md, "Audited operator override".)

* The database name is checked first (protected names refused) - also in a
  dry run, so a typo cannot be "validated" now and written later.
* A dry run parses and validates the file and connects to NO database.
* Otherwise: connect to exactly the named database on the configured server
  (owner login, as every operator command), verify the actual database name
  and the cluster's system identifier, require the catalogue tables, take the
  import lock, and import in batches. Nothing is created or migrated.
* Output: counts and fixed codes only; never the connection URL, credentials,
  the file's directory or record content.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

from app.modules.sbom.catalogue.importer import ImportSummary, parse_nvd, parse_osv, run_import
from app.modules.sbom.catalogue.limits import DEFAULT_LIMITS, ImportLimits
from app.modules.sbom.catalogue.readers import (
    NVD_SUFFIXES, OSV_SUFFIXES, check_input_file, iter_nvd_items, iter_osv_documents,
)
from app.modules.sbom.catalogue.records import FileRejected
from app.modules.sbom.catalogue.target import (
    TargetRefused, check_catalogue_present, check_expected_system_id, check_requested_database, is_protected_override,
    read_identity, target_url, verify_identity,
)

EXIT_OK, EXIT_FAILED, EXIT_REFUSED = 0, 1, 2
_LABEL_UNSAFE = re.compile(r"[^A-Za-z0-9._ ()+-]")


def file_label(path: Path) -> str:
    return (_LABEL_UNSAFE.sub("_", path.name) or "file")[:255]


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def print_summary(summary: ImportSummary, out=None) -> None:
    out = out or sys.stdout                       # looked up at call time, so redirection works
    mode = "DRY RUN (nothing written)" if summary.dry_run else "import"
    print(f"{summary.source} {mode}: status {summary.status}", file=out)
    print(f"  records seen {summary.records_seen}, valid {summary.valid}, rejected {summary.rejected}, "
          f"duplicates in file {summary.duplicates_in_file}, batches {summary.batches}", file=out)
    if not summary.dry_run:
        print(f"  inserted {summary.inserted}, updated {summary.updated}, unchanged {summary.unchanged}, "
              f"stale {summary.stale}", file=out)
    if summary.file_error:
        print(f"  stopped: {summary.file_error}", file=out)
    for code, n in sorted(summary.rejected_by_code.items()):
        print(f"  rejected {code}: {n}", file=out)
    for code, n in sorted(summary.warnings_by_code.items()):
        print(f"  warning {code}: {n}", file=out)


def _engine(database: str):
    from sqlalchemy import create_engine
    from sqlalchemy.pool import NullPool
    return create_engine(target_url(database), poolclass=NullPool)


def _verified_engine(database: str, expected_system_id: str, allow_protected: bool = False):
    engine = _engine(database)
    with engine.connect() as conn:
        verify_identity(database, expected_system_id, read_identity(conn), allow_protected=allow_protected)
        check_catalogue_present(conn)
        conn.rollback()
    return engine


# ---------------------------------------------------------------- protected-database override (2026-12-10)

_OPERATOR = re.compile(r"^[A-Za-z0-9._@ ()-]{1,100}$")      # 2026-12-10: parentheses allowed (owner label)


def resolve_target(args: argparse.Namespace, *, dry_run: bool = False) -> tuple[str, bool, str | None]:
    """(database, override, operator). Default: protected names refused. The override needs
    --allow-protected-database, --confirm-database <same name> and, for any write, --operator <label>."""
    allow = bool(getattr(args, "allow_protected_database", False))
    database = check_requested_database(args.database, allow_protected=allow,
                                        confirm=getattr(args, "confirm_database", None))
    override = is_protected_override(database, allow)
    operator = getattr(args, "operator", None)
    if override and not dry_run:
        if not isinstance(operator, str) or not _OPERATOR.match(operator.strip() or ""):
            raise TargetRefused("operator_required")
        operator = operator.strip()
    return database, override, operator if override else None


def factory_kwargs(override: bool) -> dict:
    return {"allow_protected": True} if override else {}


def audit_protected_write(engine, event_type: str, *, database: str, operator: str | None, outcome: str,
                          metadata: dict) -> None:
    """Platform audit event for every write through the protected-database override (no content, no paths)."""
    from sqlalchemy.orm import Session

    from app.services import audit_service
    try:
        with Session(engine) as db:
            audit_service.record(db, event_type, outcome=outcome,
                                 detail=f"operator CLI write to protected database {database} ({event_type})",
                                 metadata={"database": database, "operator": operator or "", **metadata})
            db.commit()
    except Exception:                       # fixed text only: never a URL, SQL or credential
        print("warning: audit_event_not_recorded (the data change above WAS committed; record it manually)",
              file=sys.stderr)


def add_target_arguments(p) -> None:
    p.add_argument("--allow-protected-database", action="store_true",
                   help="Operator override: permit the original application database (vapt360). Requires "
                        "--confirm-database with the same name, --expect-system-id and --operator. Audited.")
    p.add_argument("--confirm-database", help="Type the protected database name again to confirm the override")
    p.add_argument("--operator", help="Operator label recorded in the audit event (letters, digits, . _ @ - ( ) space)")


def run_import_command(args: argparse.Namespace, source: str, *, limits: ImportLimits = DEFAULT_LIMITS,
                       engine_factory=_verified_engine) -> int:
    try:
        database, override, operator = resolve_target(args, dry_run=args.dry_run)
        expected = None if args.dry_run else check_expected_system_id(args.expect_system_id)
        max_records = getattr(args, "max_records", None)
        if max_records is not None and max_records < 1:
            raise TargetRefused("invalid_max_records")
    except TargetRefused as exc:
        print(f"refused: {exc.code}", file=sys.stderr)
        return EXIT_REFUSED
    path = Path(args.file)
    suffixes = OSV_SUFFIXES if source == "osv" else NVD_SUFFIXES
    try:
        size = check_input_file(path, suffixes, limits)
    except FileRejected as exc:
        print(f"refused: {exc.code}", file=sys.stderr)
        return EXIT_REFUSED
    items = iter_osv_documents(path, limits) if source == "osv" else iter_nvd_items(path, limits)
    parse = parse_osv if source == "osv" else parse_nvd
    common = dict(source=source, items=items, parse=parse, limits=limits, file_label=file_label(path),
                  file_sha256=file_sha256(path), file_size=size, max_records=max_records)
    if args.dry_run:
        summary = run_import(store=None, **common)
    else:
        from app.modules.sbom.catalogue.sql_store import ImportBusy, SqlCatalogueStore
        try:
            engine = engine_factory(database, expected, **factory_kwargs(override))
            store = SqlCatalogueStore(engine)
            with store.lock():
                summary = run_import(store=store, **common)
        except TargetRefused as exc:
            print(f"refused: {exc.code}", file=sys.stderr)
            return EXIT_REFUSED
        except ImportBusy:
            print("refused: import_already_running", file=sys.stderr)
            return EXIT_REFUSED
        if override:
            audit_protected_write(engine, "catalogue.protected_import", database=database, operator=operator,
                                  outcome="success" if summary.status == "completed" else "failure",
                                  metadata={"source": source, "status": summary.status, "file_sha256": common["file_sha256"],
                                            "file_size": size, "inserted": summary.inserted, "updated": summary.updated,
                                            "unchanged": summary.unchanged, "stale": summary.stale,
                                            "rejected": summary.rejected})
    print_summary(summary)
    return EXIT_OK if summary.status == "completed" else EXIT_FAILED


def run_status_command(args: argparse.Namespace, *, engine_factory=_verified_engine) -> int:
    try:
        database, override, _ = resolve_target(args, dry_run=True)       # read-only: no operator label needed
        expected = check_expected_system_id(args.expect_system_id)
        from app.modules.sbom.catalogue.sql_store import SqlCatalogueStore
        status = SqlCatalogueStore(engine_factory(database, expected, **factory_kwargs(override))).status()
    except TargetRefused as exc:
        print(f"refused: {exc.code}", file=sys.stderr)
        return EXIT_REFUSED
    print("catalogue records (source, status, count):")
    for source, state, count in status["records"]:
        print(f"  {source} {state}: {count}")
    print("latest import runs (source, status, file, started, finished, inserted/updated/unchanged/stale/rejected):")
    for row in status["runs"]:
        source, state, label, started, finished, *counts = row
        ended = f"{finished:%Y-%m-%d %H:%M}" if finished else "-"
        print(f"  {source} {state} {label} {started:%Y-%m-%d %H:%M} {ended} {'/'.join(str(c) for c in counts)}")
    return EXIT_OK


def run_exploit_import_command(args: argparse.Namespace, source: str, *, engine_factory=_verified_engine) -> int:
    from app.modules.sbom.catalogue.exploit import (
        EPSS_SUFFIXES, KEV_SUFFIXES, MAX_EPSS_BYTES, MAX_KEV_BYTES, ExploitFileRejected, parse_epss, parse_kev, read_input,
        store_epss, store_kev,
    )
    try:
        database, override, operator = resolve_target(args, dry_run=args.dry_run)
        expected = None if args.dry_run else check_expected_system_id(args.expect_system_id)
    except TargetRefused as exc:
        print(f"refused: {exc.code}", file=sys.stderr)
        return EXIT_REFUSED
    path = Path(args.file)
    try:
        data = read_input(path, KEV_SUFFIXES if source == "kev" else EPSS_SUFFIXES,
                          MAX_KEV_BYTES if source == "kev" else MAX_EPSS_BYTES)
        result = parse_kev(data) if source == "kev" else parse_epss(data)
    except ExploitFileRejected as exc:
        print(f"refused: {exc.code}", file=sys.stderr)
        return EXIT_REFUSED
    print(f"{source} {'DRY RUN (nothing written)' if args.dry_run else 'import'}: valid {len(result.rows)}, "
          f"rejected {sum(result.rejected.values())}")
    for code, n in sorted(result.rejected.items()):
        print(f"  rejected {code}: {n}")
    force = source == "kev" and bool(getattr(args, "force_kev_catalogue", False))
    for code in result.catalogue_problems:      # KEV-1: file-level problems (catalogue ordering is checked at store time)
        print(f"  catalogue problem {code}: {'FORCED by --force-kev-catalogue' if force else 'the import will be refused'}")
    if args.dry_run:
        return EXIT_OK
    from app.modules.sbom.catalogue.sql_store import ImportBusy, SqlCatalogueStore
    try:
        engine = engine_factory(database, expected, **factory_kwargs(override))
        with SqlCatalogueStore(engine).lock():
            store_args = dict(file_label=file_label(path), file_sha256=hashlib.sha256(data).hexdigest(), file_size=len(data))
            if source == "kev":
                counts = store_kev(engine, result, force=force, **store_args)
            else:
                counts = store_epss(engine, result, **store_args)
    except (TargetRefused, ExploitFileRejected) as exc:
        print(f"refused: {exc.code}", file=sys.stderr)
        return EXIT_REFUSED
    except ImportBusy:
        print("refused: import_already_running", file=sys.stderr)
        return EXIT_REFUSED
    if override:
        audit_protected_write(engine, "catalogue.protected_import", database=database, operator=operator, outcome="success",
                              metadata={"source": source, "file_sha256": store_args["file_sha256"],
                                        "file_size": store_args["file_size"], "forced": force,
                                        **{k: v for k, v in counts.items() if isinstance(v, (int, str, bool))}})
    print("  " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    return EXIT_OK


def run_rescore_command(args: argparse.Namespace, *, engine_factory=_verified_engine) -> int:
    from app.modules.sbom.catalogue.exploit import rescore
    from app.modules.sbom.catalogue.sql_store import ImportBusy, SqlCatalogueStore
    try:
        database, override, operator = resolve_target(args)
        expected = check_expected_system_id(args.expect_system_id)
        engine = engine_factory(database, expected, **factory_kwargs(override))
        with SqlCatalogueStore(engine).lock():
            counts = rescore(engine, only_missing=not args.all)
    except TargetRefused as exc:
        print(f"refused: {exc.code}", file=sys.stderr)
        return EXIT_REFUSED
    except ImportBusy:
        print("refused: import_already_running", file=sys.stderr)
        return EXIT_REFUSED
    if override:
        audit_protected_write(engine, "catalogue.protected_rescore", database=database, operator=operator, outcome="success",
                              metadata={"all": bool(args.all), **{k: v for k, v in counts.items() if isinstance(v, (int, str, bool))}})
    print("rescore-cvss: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    return EXIT_OK


def add_parsers(sub) -> None:
    """Register the three commands on app/cli.py's sub-parser."""
    for source, help_text in (("osv", "Import an offline OSV file (.json or .zip) into the vulnerability catalogue"),
                              ("nvd", "Import an offline NVD CVE JSON 2.0 file (.json or .json.gz) into the catalogue")):
        p = sub.add_parser(f"import-{source}", help=help_text)
        p.add_argument("--file", required=True)
        p.add_argument("--database", required=True, help="Exact target database name (vapt360 and vapt360_test are refused unless the audited override is given)")
        p.add_argument("--expect-system-id", help="PostgreSQL cluster system identifier the target must have "
                                                  "(required unless --dry-run)")
        p.add_argument("--dry-run", action="store_true", help="Parse and validate only; no database connection")
        if source == "osv":
            p.add_argument("--max-records", type=int, default=None)
        add_target_arguments(p)
        p.set_defaults(func=lambda a, s=source: run_import_command(a, s))
    for source, help_text in (("kev", "Import an offline CISA KEV catalogue JSON file (exploitation intelligence)"),
                              ("epss", "Import an offline FIRST EPSS scores CSV (.csv or .csv.gz)")):
        p = sub.add_parser(f"import-{source}", help=help_text)
        p.add_argument("--file", required=True)
        p.add_argument("--database", required=True, help="Exact target database name (vapt360 and vapt360_test are refused unless the audited override is given)")
        p.add_argument("--expect-system-id", help="PostgreSQL cluster system identifier (required unless --dry-run)")
        p.add_argument("--dry-run", action="store_true", help="Parse and validate only; no database connection")
        if source == "kev":
            p.add_argument("--force-kev-catalogue", action="store_true",
                           help="Import even if the catalogue is older than the current one, its declared count does not "
                                "match, its version is missing/unorderable or entries were rejected (recorded on the run "
                                "as forced:<code>; absent CVEs ARE marked removed). Default: refuse.")
        add_target_arguments(p)
        p.set_defaults(func=lambda a, s=source: run_exploit_import_command(a, s))
    r = sub.add_parser("rescore-cvss", help="Calculate CVSS base scores from stored vectors (kept apart from source scores)")
    r.add_argument("--database", required=True)
    r.add_argument("--expect-system-id", required=True)
    r.add_argument("--all", action="store_true", help="Recalculate every CVSS row, not only rows never evaluated")
    add_target_arguments(r)
    r.set_defaults(func=run_rescore_command)
    s = sub.add_parser("vulnerability-source-status", help="Show catalogue record counts and recent import runs")
    s.add_argument("--database", required=True)
    s.add_argument("--expect-system-id", required=True)
    add_target_arguments(s)
    s.set_defaults(func=run_status_command)
