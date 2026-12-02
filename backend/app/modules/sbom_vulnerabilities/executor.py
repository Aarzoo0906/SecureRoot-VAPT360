"""Bounded background executor for analyses (Phase 2A, checkpoint 2A.4).

Separate from the SBOM import executor, so an analysis never blocks uploads.
Per API process: ONE analysis runs and at most TWO wait; a request beyond
that is refused at once (HTTP 503). A slot is reserved BEFORE the analysis
row is created and released when the work ends (or when the request gives
up), so the bounded thread pool can never accumulate an unbounded queue.

The work runs in a worker thread and must open (and close) its own database
session; nothing request-scoped is ever passed in.
"""
from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

log = logging.getLogger("vapt360.sbom.vulnerabilities")


class AnalysisCapacityExceeded(Exception):
    """No slot is free; the client should retry later."""


class Reservation:
    def __init__(self, owner: "AnalysisExecutor") -> None:
        self._owner, self._released = owner, False

    def release(self) -> None:
        if not self._released:
            self._released = True
            self._owner._release()


class AnalysisExecutor:
    def __init__(self, concurrency: int = 1, max_waiting: int = 2) -> None:
        if concurrency < 1 or max_waiting < 0:
            raise ValueError("invalid executor bounds")
        self.capacity = concurrency + max_waiting
        self._pool = ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="sbom-vuln-analysis")
        self._lock = threading.Lock()
        self._admitted = 0

    @property
    def admitted(self) -> int:
        return self._admitted

    def reserve(self) -> Reservation:
        with self._lock:
            if self._admitted >= self.capacity:
                raise AnalysisCapacityExceeded()
            self._admitted += 1
        return Reservation(self)

    def _release(self) -> None:
        with self._lock:
            self._admitted -= 1

    def submit(self, reservation: Reservation, fn: Callable[..., Any], *args: Any) -> None:
        """Run `fn(*args)` in the pool; the reservation is released when it ends, whatever happens."""
        def run() -> None:
            try:
                fn(*args)
            except Exception:                  # fn records its own failure; never let the pool thread die silently
                log.exception("vulnerability analysis worker raised")
            finally:
                reservation.release()
        try:
            self._pool.submit(run)
        except RuntimeError:                   # pool shut down (process exit)
            reservation.release()
            raise


executor = AnalysisExecutor()
