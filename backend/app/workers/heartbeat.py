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
    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                ok = self._renew()
            except Exception:  # DB hiccup: never kill the keeper, count and retry
                self.consecutive_failures += 1
                log.exception("lease renewal failed (%s consecutive)", self.consecutive_failures)
                if self.consecutive_failures >= self.max_consecutive_failures:
                    self.unhealthy = True
                continue
            self.consecutive_failures = 0
            self.unhealthy = False
            if not ok:
                self.lost = True
                log.error("lease renewal refused: job is no longer owned by this worker")
                return
            self.renewals += 1
