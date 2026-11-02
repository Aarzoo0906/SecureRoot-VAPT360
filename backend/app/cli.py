"""Operational commands. Run from backend/ with the venv active:

    python -m app.cli create-admin --email admin@example.com --full-name "Site Admin"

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
                role=UserRole.ADMIN,
            )
        except auth_service.EmailAlreadyRegistered:
            print("An account with this email already exists.", file=sys.stderr)
            return 1
    print(f"Created admin {user.email} ({user.id})")
    return 0


def main(argv: list[str] | None = None) -> int:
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
    p.set_defaults(func=create_admin)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
