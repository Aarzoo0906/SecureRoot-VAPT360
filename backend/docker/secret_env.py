"""Container entrypoint helper: load secrets from mounted files, then exec the real command.

    python -I /srv/vapt360/docker/secret_env.py -- <command> [args...]

Why: app/core/config.py reads DATABASE_URL and JWT_SECRET_KEY from the environment only (ZAP, MobSF and SMTP
already support *_FILE). Putting those values into the compose environment makes them visible to anyone who can run
`docker inspect`. This helper reads them from Docker secret files at start-up and places them in the environment of
the exec'd process only (they never appear in the container configuration or on a command line).

Supported variables (all optional; nothing happens when none is set):
  JWT_SECRET_KEY_FILE      -> JWT_SECRET_KEY (refused if JWT_SECRET_KEY is also set)
  DATABASE_PASSWORD_FILE   -> inserted, URL-encoded, as the password of DATABASE_URL. DATABASE_URL must then be
                              given WITHOUT a password, e.g. postgresql+psycopg://vapt360_api_login@postgres:5432/vapt360

Errors name the variable, never a value or the URL. Standard library only; run with `python -I`.
"""
from __future__ import annotations

import os
import sys
from urllib.parse import quote, urlsplit, urlunsplit

MAX_SECRET_BYTES = 4096


def _fail(message: str) -> None:
    print(f"secret_env: {message}", file=sys.stderr)
    raise SystemExit(64)


def _read_secret(variable: str, path: str) -> str:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_SECRET_BYTES + 1)
    except OSError:
        _fail(f"{variable} is set but the file cannot be read")
    if len(raw) > MAX_SECRET_BYTES:
        _fail(f"{variable} points to a file larger than {MAX_SECRET_BYTES} bytes")
    try:
        value = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        _fail(f"{variable} points to a file that is not UTF-8 text")
    if not value or any(c in value for c in "\r\n\x00"):
        _fail(f"{variable} points to an empty or multi-line file")
    return value


def database_url_with_password(url: str, password: str) -> str:
    """Return `url` with `password` (percent-encoded) as its password. The URL must carry a user and no password."""
    parts = urlsplit(url)
    if not parts.scheme.startswith("postgresql"):
        _fail("DATABASE_URL is not a PostgreSQL URL")
    if parts.password is not None:
        _fail("DATABASE_URL already contains a password; remove it when DATABASE_PASSWORD_FILE is used")
    if not parts.username or not parts.hostname:
        _fail("DATABASE_URL must name a user and a host when DATABASE_PASSWORD_FILE is used")
    host = parts.hostname if ":" not in parts.hostname else f"[{parts.hostname}]"
    port = f":{parts.port}" if parts.port else ""
    netloc = f"{quote(parts.username, safe='')}:{quote(password, safe='')}@{host}{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def apply(environ: dict[str, str]) -> dict[str, str]:
    """Return a copy of `environ` with the file-based secrets resolved (pure apart from reading the files)."""
    env = dict(environ)
    jwt_file = env.pop("JWT_SECRET_KEY_FILE", "")
    if jwt_file:
        if env.get("JWT_SECRET_KEY"):
            _fail("set either JWT_SECRET_KEY or JWT_SECRET_KEY_FILE, not both")
        env["JWT_SECRET_KEY"] = _read_secret("JWT_SECRET_KEY_FILE", jwt_file)
    db_file = env.pop("DATABASE_PASSWORD_FILE", "")
    if db_file:
        url = env.get("DATABASE_URL", "")
        if not url:
            _fail("DATABASE_PASSWORD_FILE is set but DATABASE_URL is not")
        env["DATABASE_URL"] = database_url_with_password(url, _read_secret("DATABASE_PASSWORD_FILE", db_file))
    return env


def main(argv: list[str]) -> None:
    if argv[:1] == ["--"]:
        argv = argv[1:]
    if not argv:
        _fail("no command given (usage: secret_env.py -- <command> [args...])")
    env = apply(dict(os.environ))
    try:
        os.execvpe(argv[0], argv, env)
    except OSError:
        _fail(f"cannot execute {argv[0]!r}")


if __name__ == "__main__":
    main(sys.argv[1:])
