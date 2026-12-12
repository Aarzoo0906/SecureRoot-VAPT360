"""Operational commands. Run from backend/ with the venv active:

    python -m app.cli create-admin --email admin@example.com --full-name "Site Admin" --organization <slug>
    python -m app.cli create-super-admin --email ops@example.com --full-name "Platform Operator"

create-admin provisions an ORGANISATION admin in the organisation named by
--organization (required; there is no default organisation since 2026-11-26).
The normal way to onboard a client is the Super Admin console: create the
organisation, then invite its first Organisation Admin. create-super-admin
provisions a platform operator, who belongs to no organisation and cannot see
tenant assessment data. Both are audited as `user.created` (created_via=cli).

The password is prompted (never taken from argv, so it does not land in shell
history), or read from stdin with --password-stdin for automation.
"""
import argparse
import getpass
import sys

from pydantic import ValidationError

from app.db.session import SessionLocal
from app.models.enums import UserRole
from app.schemas.auth import RegisterRequest
from app.services import auth_service


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("Password: ")
    second = getpass.getpass("Confirm password: ")
    if first != second:
        sys.exit("Passwords do not match.")
    return first


def _organization_id(db, slug: str | None):
    """The organisation for an organisation account. Required: there is no
    fallback to the internal SecureRoot organisation (2026-11-26)."""
    if slug is None:
        return None   # only valid for a super admin (no organisation)
    from sqlalchemy import select
    from app.models.organization import Organization
    org_id = db.scalar(select(Organization.id).where(Organization.slug == slug))
    if org_id is None:
        sys.exit(f"No organisation with slug '{slug}'.")
    return org_id


def create_admin(args: argparse.Namespace) -> int:
    password = _read_password(args.password_stdin)
    try:
        # Reuse the API's validation rules so CLI-created accounts meet policy.
        data = RegisterRequest(email=args.email, full_name=args.full_name, password=password)
    except ValidationError as exc:
        for err in exc.errors():
            print(f"invalid {err['loc'][0]}: {err['msg']}", file=sys.stderr)
        return 2

    with SessionLocal() as db:
        try:
            user = auth_service.register_user(
                db,
                email=data.email,
                full_name=data.full_name,
                password=data.password,
                role=args.role,
                organization_id=_organization_id(db, getattr(args, "organization", None)),
                created_via="cli",
            )
        except auth_service.EmailAlreadyRegistered:
            print("An account with this email already exists.", file=sys.stderr)
            return 1
    print(f"Created {user.role.value} {user.email} ({user.id})")
    return 0


def purge_retention(args: argparse.Namespace) -> int:
    """Retention (2026-11-23). Dry run unless --apply. Report PDFs past
    `expires_at`: content cleared, history row kept. APKs older than
    MOBILE_ARTIFACT_RETENTION_DAYS and not used by a queued/running job:
    deleted through the audited service. Prints counts only."""
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import select

    from app.core.config import get_settings
    from app.models.enums import ScanStatus
    from app.models.mobile_artifact import MobileArtifact
    from app.models.report import Report
    from app.models.scan_job import ScanJob
    from app.services import audit_service, mobile_artifact_service
    from app.services.exceptions import ConflictError

    now = datetime.now(UTC)
    cutoff = now - timedelta(days=get_settings().mobile_artifact_retention_days)
    with SessionLocal() as db:
        reports = list(db.scalars(select(Report).where(Report.status == "completed", Report.expires_at <= now)))
        busy = select(ScanJob.artifact_id).where(ScanJob.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
                                                 ScanJob.artifact_id.is_not(None))
        apks = list(db.scalars(select(MobileArtifact.id).where(MobileArtifact.created_at < cutoff,
                                                               MobileArtifact.id.notin_(busy))))
        print(f"reports past retention: {len(reports)}; APKs past retention: {len(apks)}"
              f"{'' if args.apply else ' (dry run; use --apply)'}")
        if not args.apply:
            return 0
        for r in reports:
            r.status, r.content = "expired", None
            audit_service.record(db, "report.expired", outcome="success", detail=f"report {r.reference} content expired",
                                 project_id=r.project_id, metadata={"report_id": r.reference})
        db.commit()
        deleted = 0
        for artifact_id in apks:
            try:
                mobile_artifact_service.delete_artifact(db, artifact_id, None)
                deleted += 1
            except ConflictError:
                db.rollback()
        print(f"expired {len(reports)} report(s); deleted {deleted} APK(s)")
    return 0


def main(argv: list[str] | None = None) -> int:
    # Operator commands run on the server by an operator and act across
    # organisations (bootstrap, retention). They connect as the configured
    # login (the table owner) and never assume the API's RLS role, even when
    # DB_SESSION_ROLE is set for the API in backend/.env.
    from app.core.config import get_settings
    get_settings().db_session_role = None
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("create-admin", help="Provision an administrator account")
    p.add_argument("--email", required=True)
    p.add_argument("--full-name", required=True)
    p.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read the password from the first line of stdin instead of prompting",
    )
    p.add_argument("--organization", required=True,
                   help="Slug of the organisation the administrator belongs to (required; no default)")
    p.set_defaults(func=create_admin, role=UserRole.ADMIN)

    s = sub.add_parser("create-super-admin", help="Provision a platform super admin (no organisation)")
    s.add_argument("--email", required=True)
    s.add_argument("--full-name", required=True)
    s.add_argument("--password-stdin", action="store_true",
                   help="Read the password from the first line of stdin instead of prompting")
    s.set_defaults(func=create_admin, role=UserRole.SUPER_ADMIN)

    r = sub.add_parser("purge-retention", help="Apply report and APK retention (dry run unless --apply)")
    r.add_argument("--apply", action="store_true")
    r.set_defaults(func=purge_retention)

    # Phase 2A (2026-12-01): offline vulnerability catalogue importers (operator-supplied files only).
    from app.modules.sbom.catalogue.commands import add_parsers as add_catalogue_parsers
    add_catalogue_parsers(sub)
    # Phase 3 (2026-12-04): enabling the container scan profile is an operator decision.
    from app.modules.container.commands import add_parsers as add_container_parsers
    add_container_parsers(sub)
    # 2026-12-12: the notification dispatcher is an operator-run command.
    from app.modules.notifications.commands import add_parsers as add_notification_parsers
    add_notification_parsers(sub)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
