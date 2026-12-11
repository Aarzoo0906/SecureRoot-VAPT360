"""Lease keeper: renews a running job's lease while the adapter executes.

Why a thread
------------
`adapter.run()` is synchronous and may take as long as the execution
timeout (hours). The lease, on the other hand, is deliberately short so a
dead worker is noticed quickly. The keeper runs in its own thread and
renews the lease every `interval` seconds, independent of the adapter.

Ownership
---------
Renewal is a single conditional UPDATE (`scan_job_service.renew_lease`):
`... WHERE id = :job AND status = 'running' AND worker_id = :me`. If zero
rows match, this worker no longer owns the job (another worker recovered it
after a missed lease, or it was cancelled). The keeper then sets `lost`
and stops; the worker must not record a result for a job it lost.

Transactions
------------
Each tick uses its own short session/transaction supplied by `renew`, so
the heartbeat never shares a connection with the worker's main session and
never holds a lock across the adapter run. Database errors are logged and
retried on the next tick; `consecutive_failures` lets the worker decide
whether to abandon a run whose lease it cannot keep.
"""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable

log = logging.getLogger("vapt360.worker.heartbeat")


class LeaseKeeper:
    def __init__(
        self,
        renew: Callable[[], bool],
        *,
        interval_seconds: float,
        max_consecutive_failures: int = 3,
        name: str = "lease-keeper",
        on_lost: Callable[[str], None] | None = None,
        max_silence_seconds: float | None = None,
    ) -> None:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        self._renew = renew
        self.interval = interval_seconds
        self.max_consecutive_failures = max_consecutive_failures
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name=name, daemon=True)
        self.renewals = 0
        self.consecutive_failures = 0
        self.lost = False          # ownership lost: renew() returned False
        self.unhealthy = False     # renew() kept raising (DB unreachable)
        # P1-4 (2026-12-11): a worker that loses its lease must STOP, not just remember it. `on_lost(reason)` is
        # called once (the worker cancels the running scanner's token). `max_silence_seconds` (= the lease
        # length): when renewal has failed for that long the lease has certainly expired and another worker
        # may recover the job, so ownership is treated as lost even though the database never said so.
        self._on_lost = on_lost
        self.max_silence_seconds = max_silence_seconds
        self._last_success = time.monotonic()

    # -- lifecycle -------------------------------------------------------
    def start(self) -> "LeaseKeeper":
        self._thread.start()
        return self

    def stop(self, timeout: float | None = None) -> None:
        self._stop.set()
        self._thread.join(timeout if timeout is not None else self.interval * 2 + 1)

    def __enter__(self) -> "LeaseKeeper":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    @property
    def running(self) -> bool:
        return self._thread.is_alive()

    # -- loop -----------------------------------------------------------
    def _declare_lost(self, reason: str) -> None:
        self.lost = True
        log.error("%s", reason)
        if self._on_lost is not None:
            try:
                self._on_lost(reason)
            except Exception:  # noqa: BLE001 - the keeper must still stop
                log.exception("lease-lost callback failed")

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                ok = self._renew()
            except Exception:  # DB hiccup: never kill the keeper, count and retry
                self.consecutive_failures += 1
                log.exception("lease renewal failed (%s consecutive)", self.consecutive_failures)
                if self.consecutive_failures >= self.max_consecutive_failures:
                    self.unhealthy = True
                if (self.max_silence_seconds is not None
                        and time.monotonic() - self._last_success >= self.max_silence_seconds):
                    self._declare_lost("lease could not be renewed for longer than the lease itself; "
                                       "stopping the job (another worker may recover it)")
                    return
                continue
            self.consecutive_failures = 0
            self.unhealthy = False
            if not ok:
                self._declare_lost("lease renewal refused: job is no longer owned by this worker")
                return
            self._last_success = time.monotonic()
            self.renewals += 1


class WorkerHeartbeat:
    """Periodic liveness beat for the worker *process* (not a job).

    Calls `beat()` every `interval` seconds on its own daemon thread. `beat`
    owns its session/transaction (the worker supplies it). Exceptions are
    logged and counted, never fatal: a database outage must not kill the
    thread, and missed beats are exactly what stale detection is for.
    """

    def __init__(self, beat: Callable[[], None], *, interval_seconds: float, name: str = "worker-heartbeat") -> None:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        self._beat = beat
        self.interval = interval_seconds
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name=name, daemon=True)
        self.beats = 0
        self.failures = 0

    def start(self) -> "WorkerHeartbeat":
        self._thread.start()
        return self

    def stop(self, timeout: float | None = None) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout if timeout is not None else self.interval + 5)

    @property
    def running(self) -> bool:
        return self._thread.is_alive()

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self._beat()
                self.beats += 1
            except Exception:  # noqa: BLE001 - never kill the liveness thread
                self.failures += 1
                log.exception("worker heartbeat failed (%s so far)", self.failures)
