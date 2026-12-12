"""Container healthcheck for the scan worker.

    python -m app.workers.healthcheck [--max-age SECONDS]

Exit 0 when the worker's health file exists, says `healthy` (or
`starting`/`shutting_down`, which are still alive), and was written within
`--max-age` seconds (default WORKER_STALE_SECONDS). Exit 1 otherwise.

The worker rewrites the file only after a *successful* database heartbeat,
so a fresh file also proves the worker can reach PostgreSQL. The check
opens no connection itself and prints nothing beyond a one-word reason:
no paths, ids or settings.
"""
from __future__ import annotations

import argparse
import json
import sys
import time

ALIVE_STATES = ("starting", "healthy", "shutting_down")


def check(path: str, max_age: float, now: float | None = None) -> tuple[bool, str]:
    try:
        with open(path, encoding="utf-8") as fh:
            payload = json.loads(fh.read(4096))
    except (OSError, ValueError):
        return False, "missing"
    if not isinstance(payload, dict) or payload.get("state") not in ALIVE_STATES:
        return False, "not-running"
    ts = payload.get("ts")
    if not isinstance(ts, (int, float)):
        return False, "invalid"
    age = (now if now is not None else time.time()) - ts
    if age > max_age:
        return False, "stale"
    return True, "ok"


def main(argv: list[str] | None = None) -> int:
    from app.core.config import get_settings

    settings = get_settings()
    parser = argparse.ArgumentParser(description="AutoInspect worker healthcheck")
    parser.add_argument("--max-age", type=float, default=float(settings.worker_stale_seconds))
    args = parser.parse_args(argv)
    if not settings.worker_health_file:
        print("unconfigured")
        return 1
    ok, reason = check(settings.worker_health_file, args.max_age)
    print(reason)
    return 0 if ok else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
