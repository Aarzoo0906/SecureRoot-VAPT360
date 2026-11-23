"""Cooperative cancellation for the job a worker is executing.

The worker creates one `CancelToken` per job and makes it current with
`active(token)` around `adapter.run()`. A shutdown signal calls
`token.cancel(reason)`. Code that waits on a scanner checks the current
token:

* `ProcessRunner` polls it while the child runs and, once cancelled, stops
  the whole process tree with the Day 28 `_kill_tree` path, then raises
  `ExecutionInterrupted`.
* HTTP-API adapters (ZAP) check it in their polling loop.

A context variable (not a global) keeps tokens per thread/context, so tests
and any future concurrent execution cannot cancel each other.
"""
from __future__ import annotations

import threading
from contextlib import contextmanager
from contextvars import ContextVar


class CancelToken:
    def __init__(self) -> None:
        self._event = threading.Event()
        self.reason: str | None = None

    def cancel(self, reason: str) -> None:
        if not self._event.is_set():
            self.reason = reason
            self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def wait(self, timeout: float) -> bool:
        return self._event.wait(timeout)

    def raise_if_cancelled(self) -> None:
        if self.cancelled:
            from app.scanners.errors import ExecutionInterrupted  # noqa: PLC0415 - avoids an import cycle
            raise ExecutionInterrupted(f"execution interrupted: {self.reason or 'cancelled'}")


_current: ContextVar[CancelToken | None] = ContextVar("vapt360_cancel_token", default=None)


def current_token() -> CancelToken | None:
    return _current.get()


@contextmanager
def active(token: CancelToken):
    reset = _current.set(token)
    try:
        yield token
    finally:
        _current.reset(reset)


def check_cancelled() -> None:
    """Raise ExecutionInterrupted if the current job has been cancelled."""
    token = _current.get()
    if token is not None:
        token.raise_if_cancelled()
