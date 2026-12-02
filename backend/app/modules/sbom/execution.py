"""Bounded execution of SBOM parsing and storage (checkpoint 3B).

Parsing a document near the 20 MiB cap takes ~10-15 s and a few hundred MiB
(checkpoint 3A measurements), so it must neither block the event loop nor
run without bound. There is no worker for this in the platform and none is
added: the work runs in Starlette's threadpool behind a process-wide
semaphore.

* `concurrency` (default 1) imports run at a time; up to `max_waiting`
  (default 2) more wait for a slot. Anything beyond that, or a wait longer
  than `wait_seconds`, is refused at once with ParserBusy (HTTP 503 with
  Retry-After), so queued requests cannot pile up in memory.
* Limits are per API process: N uvicorn workers allow N imports at a time.
"""
from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any, TypeVar

from starlette.concurrency import run_in_threadpool

T = TypeVar("T")


class ParserBusy(Exception):
    """No import slot is available right now; the client should retry later."""


class BoundedExecutor:
    def __init__(self, concurrency: int = 1, max_waiting: int = 2, wait_seconds: float = 60.0) -> None:
        if concurrency < 1 or max_waiting < 0 or wait_seconds <= 0:
            raise ValueError("invalid executor bounds")
        self.concurrency, self.max_waiting, self.wait_seconds = concurrency, max_waiting, wait_seconds
        self._slots = threading.BoundedSemaphore(concurrency)
        self._lock = threading.Lock()
        self._admitted = 0

    def _run_in_slot(self, fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        if not self._slots.acquire(timeout=self.wait_seconds):
            raise ParserBusy()
        try:
            return fn(*args, **kwargs)
        finally:
            self._slots.release()

    async def run(self, fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        with self._lock:
            if self._admitted >= self.concurrency + self.max_waiting:
                raise ParserBusy()
            self._admitted += 1
        try:
            return await run_in_threadpool(self._run_in_slot, fn, *args, **kwargs)
        finally:
            with self._lock:
                self._admitted -= 1

    @property
    def admitted(self) -> int:
        return self._admitted


executor = BoundedExecutor()
