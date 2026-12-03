"""CLI handlers for the catalogue importers (checkpoint 2A.3), registered in app/cli.py.

    python -m app.cli import-osv --file PATH --database NAME --expect-system-id ID [--dry-run] [--max-records N]
    python -m app.cli import-nvd --file PATH --database NAME --expect-system-id ID [--dry-run]
    python -m app.cli vulnerability-source-status --database NAME --expect-system-id ID
    python -m app.cli import-kev  --file known_exploited_vulnerabilities.json --database NAME --expect-system-id ID [--dry-run]
    python -m app.cli import-epss --file epss_scores-YYYY-MM-DD.csv[.gz]       --database NAME --expect-system-id ID [--dry-run]
    python -m app.cli rescore-cvss --database NAME --expect-system-id ID [--all]
      (Phase 2 completion: exploitation intelligence and calculated CVSS; same target safety and import lock)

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
    TargetRefused, check_catalogue_present, check_expected_system_id, check_requested_database, read_identity,
    target_url, verify_identity,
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


def _verified_engine(database: str, expected_system_id: str):
    engine = _engine(database)
    with engine.connect() as conn:
        verify_identity(database, expected_system_id, read_identity(conn))
        check_catalogue_present(conn)
        conn.rollback()
    return engine


def run_import_command(args: argparse.Namespace, source: str, *, limits: ImportLimits = DEFAULT_LIMITS,
                       engine_factory=_verified_engine) -> int:
    try:
        database = check_requested_database(args.database)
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
            store = SqlCatalogueStore(engine_factory(database, expected))
            with store.lock():
                summary = run_import(store=store, **common)
        except TargetRefused as exc:
            print(f"refused: {exc.code}", file=sys.stderr)
            return EXIT_REFUSED
        except ImportBusy:
            print("refused: import_already_running", file=sys.stderr)
            return EXIT_REFUSED
    print_summary(summary)
    return EXIT_OK if summary.status == "completed" else EXIT_FAILED


def run_status_command(args: argparse.Namespace, *, engine_factory=_verified_engine) -> int:
    try:
        database = check_requested_database(args.database)
        expected = check_expected_system_id(args.expect_system_id)
        from app.modules.sbom.catalogue.sql_store import SqlCatalogueStore
        status = SqlCatalogueStore(engine_factory(database, expected)).status()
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
        database = check_requested_database(args.database)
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
    if args.dry_run:
        return EXIT_OK
    from app.modules.sbom.catalogue.sql_store import ImportBusy, SqlCatalogueStore
    try:
        engine = engine_factory(database, expected)
        with SqlCatalogueStore(engine).lock():
            store = store_kev if source == "kev" else store_epss
            counts = store(engine, result, file_label=file_label(path), file_sha256=hashlib.sha256(data).hexdigest(),
                           file_size=len(data))
    except TargetRefused as exc:
        print(f"refused: {exc.code}", file=sys.stderr)
        return EXIT_REFUSED
    except ImportBusy:
        print("refused: import_already_running", file=sys.stderr)
        return EXIT_REFUSED
    print("  " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    return EXIT_OK


def run_rescore_command(args: argparse.Namespace, *, engine_factory=_verified_engine) -> int:
    from app.modules.sbom.catalogue.exploit import rescore
    from app.modules.sbom.catalogue.sql_store import ImportBusy, SqlCatalogueStore
    try:
        database = check_requested_database(args.database)
        expected = check_expected_system_id(args.expect_system_id)
        engine = engine_factory(database, expected)
        with SqlCatalogueStore(engine).lock():
            counts = rescore(engine, only_missing=not args.all)
    except TargetRefused as exc:
        print(f"refused: {exc.code}", file=sys.stderr)
        return EXIT_REFUSED
    except ImportBusy:
        print("refused: import_already_running", file=sys.stderr)
        return EXIT_REFUSED
    print("rescore-cvss: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    return EXIT_OK


def add_parsers(sub) -> None:
    """Register the three commands on app/cli.py's sub-parser."""
    for source, help_text in (("osv", "Import an offline OSV file (.json or .zip) into the vulnerability catalogue"),
                              ("nvd", "Import an offline NVD CVE JSON 2.0 file (.json or .json.gz) into the catalogue")):
        p = sub.add_parser(f"import-{source}", help=help_text)
        p.add_argument("--file", required=True)
        p.add_argument("--database", required=True, help="Exact target database name (vapt360 and vapt360_test are refused)")
        p.add_argument("--expect-system-id", help="PostgreSQL cluster system identifier the target must have "
                                                  "(required unless --dry-run)")
        p.add_argument("--dry-run", action="store_true", help="Parse and validate only; no database connection")
        if source == "osv":
            p.add_argument("--max-records", type=int, default=None)
        p.set_defaults(func=lambda a, s=source: run_import_command(a, s))
    for source, help_text in (("kev", "Import an offline CISA KEV catalogue JSON file (exploitation intelligence)"),
                              ("epss", "Import an offline FIRST EPSS scores CSV (.csv or .csv.gz)")):
        p = sub.add_parser(f"import-{source}", help=help_text)
        p.add_argument("--file", required=True)
        p.add_argument("--database", required=True, help="Exact target database name (vapt360 and vapt360_test are refused)")
        p.add_argument("--expect-system-id", help="PostgreSQL cluster system identifier (required unless --dry-run)")
        p.add_argument("--dry-run", action="store_true", help="Parse and validate only; no database connection")
        p.set_defaults(func=lambda a, s=source: run_exploit_import_command(a, s))
    r = sub.add_parser("rescore-cvss", help="Calculate CVSS base scores from stored vectors (kept apart from source scores)")
    r.add_argument("--database", required=True)
    r.add_argument("--expect-system-id", required=True)
    r.add_argument("--all", action="store_true", help="Recalculate every CVSS row, not only rows never evaluated")
    r.set_defaults(func=run_rescore_command)
    s = sub.add_parser("vulnerability-source-status", help="Show catalogue record counts and recent import runs")
    s.add_argument("--database", required=True)
    s.add_argument("--expect-system-id", required=True)
    s.set_defaults(func=run_status_command)
