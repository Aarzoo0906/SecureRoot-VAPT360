"""Operator CLI for container scanning (Phase 3), registered in app/cli.py.

    python -m app.cli container-profile --enable|--disable --database NAME --expect-system-id ID

The seeded `container-image-sbom` scan profile is disabled by default and no API can enable it: an operator does,
deliberately, after configuring the worker (Syft image, registry allowlist, scratch volume, egress proxy). Same
target safety as the catalogue importers: protected database names are refused, the cluster identity must match,
nothing is created or migrated, the change is audited (platform event), output is fixed text only.
"""
from __future__ import annotations

import argparse
import sys

from app.modules.sbom.catalogue.commands import add_target_arguments, factory_kwargs, resolve_target
from app.modules.sbom.catalogue.target import (
    TargetRefused, check_expected_system_id, read_identity, target_url, verify_identity,
)

PROFILE_KEY = "container-image-sbom"
EXIT_OK, EXIT_FAILED, EXIT_REFUSED = 0, 1, 2


def _engine(database: str, expected: str, allow_protected: bool = False):
    from sqlalchemy import create_engine
    from sqlalchemy.pool import NullPool
    engine = create_engine(target_url(database), poolclass=NullPool)
    with engine.connect() as conn:
        verify_identity(database, expected, read_identity(conn), allow_protected=allow_protected)
        conn.rollback()
    return engine


def run_profile_command(args: argparse.Namespace, *, engine_factory=_engine) -> int:
    try:
        database, override, operator = resolve_target(args)
        expected = check_expected_system_id(args.expect_system_id)
        engine = engine_factory(database, expected, **factory_kwargs(override))
    except TargetRefused as exc:
        print(f"refused: {exc.code}", file=sys.stderr)
        return EXIT_REFUSED
    from sqlalchemy import text
    from sqlalchemy.orm import Session

    from app.services import audit_service
    enable = bool(args.enable)
    with Session(engine) as db:
        row = db.execute(text("SELECT id, is_enabled FROM scan_profiles WHERE key = :k FOR UPDATE"), {"k": PROFILE_KEY}).first()
        if row is None:
            print("failed: profile_not_found (apply migration e5a7c9b1d3f4 first)", file=sys.stderr)
            return EXIT_FAILED
        if row.is_enabled == enable:
            print(f"unchanged: {PROFILE_KEY} is already {'enabled' if enable else 'disabled'}")
            return EXIT_OK
        db.execute(text("UPDATE scan_profiles SET is_enabled = :e, updated_at = now() WHERE id = :i"),
                   {"e": enable, "i": row.id})
        audit_service.record(db, "container.profile_enabled" if enable else "container.profile_disabled",
                             outcome="success", detail=f"scan profile {PROFILE_KEY} {'enabled' if enable else 'disabled'} by operator CLI",
                             metadata={"profile_id": str(row.id), "profile_key": PROFILE_KEY, "database": database,
                                       "protected_override": override, "operator": operator or ""})
        db.commit()
    engine.dispose()
    print(f"{PROFILE_KEY}: {'enabled' if enable else 'disabled'}")
    return EXIT_OK


def add_parsers(sub) -> None:
    p = sub.add_parser("container-profile", help="Enable or disable the container image scan profile (operator)")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--enable", action="store_true")
    group.add_argument("--disable", action="store_true")
    p.add_argument("--database", required=True, help="Exact target database name (vapt360 and vapt360_test are refused)")
    p.add_argument("--expect-system-id", required=True, help="PostgreSQL cluster system identifier the target must have")
    add_target_arguments(p)
    p.set_defaults(func=run_profile_command)
