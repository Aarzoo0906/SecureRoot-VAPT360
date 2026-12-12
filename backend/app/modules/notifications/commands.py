"""Operator CLI for notifications, registered in app/cli.py.

    python -m app.cli notify-dispatch [--loop SECONDS]

Sends pending notifications once, or every SECONDS (10-3600) until stopped. It connects as the configured login
(the table owner), like the other operator commands, because it works across organisations. Output is counts only.
"""
from __future__ import annotations

import argparse
import sys
import time

EXIT_OK, EXIT_REFUSED = 0, 2


def run_dispatch(args: argparse.Namespace) -> int:
    from app.core.config import get_settings
    from app.db.session import SessionLocal
    from app.modules.notifications.dispatcher import dispatch_pending

    if not get_settings().feature_notifications_enabled:
        print("refused: notifications are disabled (FEATURE_NOTIFICATIONS_ENABLED)", file=sys.stderr)
        return EXIT_REFUSED
    if args.loop is not None and not 10 <= args.loop <= 3600:
        print("refused: --loop takes 10 to 3600 seconds", file=sys.stderr)
        return EXIT_REFUSED
    while True:
        with SessionLocal() as db:
            result = dispatch_pending(db)
        print(f"sent {result.sent}, failed {result.failed}, skipped {result.skipped}", flush=True)
        if args.loop is None:
            return EXIT_OK
        try:
            time.sleep(args.loop)
        except KeyboardInterrupt:
            return EXIT_OK


def add_parsers(sub) -> None:
    p = sub.add_parser("notify-dispatch", help="Send pending notifications to the configured channels")
    p.add_argument("--loop", type=int, default=None, metavar="SECONDS", help="Keep running, dispatching every SECONDS")
    p.set_defaults(func=run_dispatch)
