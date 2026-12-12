"""Scan worker: claims queued jobs, revalidates authorization, runs the
adapter, records the outcome and an audit trail.

Run it on its own:

    python -m app.workers.scan_worker --once          # register, process one job, stop
    python -m app.workers.scan_worker --worker-id w1  # poll until SIGTERM/SIGINT

It is never started by the API process. Real scanners run only where their
executables are allowlisted (the worker image); elsewhere they answer
`adapter_unavailable` and nothing is executed.

Process lifecycle (operational readiness milestone)
--------------------------------------------------
1. register in `worker_instances` (state `starting`, random instance token);
2. recover expired leases and mark stale workers;
3. state `healthy`, heartbeat thread started, health file written;
4. loop: claim -> revalidate -> execute -> ingest -> finish (all ownership-checked);
5. on SIGTERM/SIGINT: stop claiming, cancel the running scanner (process
   tree stopped), fail the job with a safe reason while still owning it,
   then `shutting_down` -> `stopped`.

Every status change of a job goes through `scan_job_service.finish_owned_job`
or `lock_owned_job`, whose SQL repeats the ownership predicate (running,
this worker, unexpired lease). A worker that lost its lease changes nothing.
"""
from __future__ import annotations

import argparse
from contextlib import nullcontext
import json
import logging
import os
import re
import signal
import tempfile
import threading
import time
import uuid

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db import rls
from app.models.asset import Asset
from app.models.enums import AssetType, ScanModule, ScanStatus
from app.models.scan_job import ScanJob
from app.scanners.registry import AdapterRegistry, UnknownAdapter, registry as default_registry
from app.scanners.schemas import AdapterResult, ExecutionStatus, ScanTarget
from app.services import audit_service, finding_service, scan_job_service, scope_service, worker_registry_service
from app.services.exceptions import NotFoundError, ScanNotAuthorized
from app.services.scan_profile_service import get_profile
from app.workers import cancellation
from app.workers.heartbeat import LeaseKeeper, WorkerHeartbeat
from app.workers.log_redaction import configure_worker_logging

log = logging.getLogger("vapt360.worker")
LEASE_LOST_REASON = "lease lost: this worker no longer owns the job"

USER_CANCEL_REASON = "cancelled by user"
# Phase 3 / SEC-1: target attributes that only this worker sets, from the organisation's registry record.
REGISTRY_AUTH_ATTRIBUTES = ("registry_auth", "registry_auth_ref", "registry_auth_org", "registry_auth_host")
WORKER_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


# C-01: bounded back-off after a failed loop iteration (poll interval doubled per consecutive failure, at most 60 s).
MAX_ITERATION_BACKOFF_SECONDS = 60.0


def iteration_backoff(poll_interval: float, failures: int) -> float:
    return min(MAX_ITERATION_BACKOFF_SECONDS, max(poll_interval, 0.5) * (2 ** min(max(failures, 1) - 1, 10)))


def new_worker_id() -> str:
    """Random, host-independent identity (no hostname, no address)."""
    return f"worker-{uuid.uuid4().hex[:12]}"


class ScanWorker:
    def __init__(
        self,
        worker_id: str | None = None,
        *,
        registry: AdapterRegistry | None = None,
        session_factory=None,
        lease_seconds: int | None = None,
        heartbeat_seconds: float | None = None,
        poll_interval: float | None = None,
        lease_renewer=None,
        liveness_session_factory=None,
        stale_seconds: int | None = None,
        health_file: str | None = None,
        shared_session: Session | None = None,
        cancel_checker=None,
    ) -> None:
        settings = get_settings()
        self.worker_id = worker_id or settings.worker_id or new_worker_id()
        if not WORKER_ID_PATTERN.match(self.worker_id):
            raise ValueError("worker id must be 1-64 characters: letters, digits, '.', '_' or '-'")
        self.instance_id = uuid.uuid4()
        self.registry = registry if registry is not None else default_registry
        # C-01: claim only jobs of modules this worker has adapters for (implemented or planned, so an unimplemented
        # adapter still fails its job with adapter_unavailable as before); other modules wait for a capable worker.
        self.claim_modules: frozenset[ScanModule] = frozenset(self.registry.supported_modules())
        self.lease_seconds = lease_seconds or settings.worker_lease_seconds
        self.heartbeat_seconds = heartbeat_seconds or settings.worker_heartbeat_seconds
        if self.heartbeat_seconds * 2 > self.lease_seconds:
            raise ValueError("heartbeat interval must be at most half the lease duration")
        self.stale_seconds = stale_seconds or settings.worker_stale_seconds
        self.poll_interval = poll_interval or settings.worker_poll_interval_seconds
        self.health_file = health_file if health_file is not None else settings.worker_health_file
        self.retention_days = settings.worker_registry_retention_days
        self.version = settings.app_version
        # Tests pass one transactional session for everything; it must never
        # be closed by the worker's `with` blocks.
        self._shared_session = shared_session
        if shared_session is not None:
            session_factory = lambda: shared_session  # noqa: E731
        if session_factory is None:
            from app.db.session import SessionLocal
            session_factory = SessionLocal
        self.session_factory = session_factory
        if liveness_session_factory is None and shared_session is None:
            # Liveness sessions work in the queue scope (worker under RLS).
            base = session_factory
            liveness_session_factory = lambda: rls.worker_session(base)  # noqa: E731
        # Liveness writes (registration, heartbeat, state) use their own
        # short sessions so they never share a transaction with job work.
        self._liveness_factory = liveness_session_factory or session_factory
        # Renewal runs on the keeper thread with its own connection. Tests
        # inject a renewer bound to their transactional session.
        self._lease_renewer_factory = lease_renewer or self._default_lease_renewer
        # Polled with every lease renewal: has a user asked to stop the job?
        self._cancel_checker = cancel_checker or self._default_cancel_checker
        self._stop = threading.Event()
        self.state = "starting"
        self.shutdown_reason: str | None = None
        self.registered = False
        self.registration_lost = False
        self._current_job_id: uuid.UUID | None = None
        self._active_token: cancellation.CancelToken | None = None
        self._heartbeat: WorkerHeartbeat | None = None

    def _default_lease_renewer(self, job_id: uuid.UUID):
        from app.db.session import SessionLocal

        def renew() -> bool:
            with rls.worker_session(SessionLocal) as session:
                return scan_job_service.renew_lease(
                    session, job_id, self.worker_id, lease_seconds=self.lease_seconds
                )

        return renew

    @staticmethod
    def _default_cancel_checker(job_id: uuid.UUID) -> bool:
        from app.db.session import SessionLocal

        with rls.worker_session(SessionLocal) as session:
            return scan_job_service.cancel_requested(session, job_id)

    def _lease_renewer(self, job_id: uuid.UUID):
        """Renew the lease; on success also look for a user cancellation and,
        if there is one, cancel the running scanner (process tree stopped by
        ProcessRunner, ZAP spider stopped by the adapter)."""
        renew = self._lease_renewer_factory(job_id)

        def renew_and_check() -> bool:
            owned = renew()
            if owned:
                token = self._active_token
                try:
                    if token is not None and not token.cancelled and self._cancel_checker(job_id):
                        token.cancel(USER_CANCEL_REASON)
                except Exception:  # noqa: BLE001 - a failed check must not cost the lease
                    log.exception("cancel check failed for job %s", job_id)
            return owned

        return renew_and_check

    # ------------------------------------------------------------ liveness
    def _liveness(self, fn, *args, **kwargs):
        session = self._liveness_factory()
        if session is self._shared_session:
            return fn(session, *args, **kwargs)
        with session:
            return fn(session, *args, **kwargs)

    def _sweep_scratch(self) -> None:
        """P1-4: delete image work directories left by a crashed predecessor (older than the longest run)."""
        settings = get_settings()
        if not settings.container_scan_work_dir:
            return
        try:
            from app.scanners.container.syft_image import sweep_stale_work_dirs
            removed = sweep_stale_work_dirs(settings.container_scan_work_dir,
                                            older_than_seconds=settings.execution_max_duration_seconds + 600)
            if removed:
                log.warning("removed %s stale container-scan work director%s", removed, "y" if removed == 1 else "ies")
        except Exception:  # noqa: BLE001 - housekeeping must never stop the worker
            log.exception("scratch sweep failed")

    def start(self) -> None:
        """Register, recover what a dead predecessor left behind, go healthy
        and start the heartbeat. Raises WorkerIdInUse for a duplicate id."""
        if self.stale_seconds <= self.heartbeat_seconds * 2:
            raise ValueError("WORKER_STALE_SECONDS must exceed two heartbeat intervals")
        reg = self._liveness(
            worker_registry_service.register, self.worker_id, self.instance_id,
            version=self.version, stale_seconds=self.stale_seconds, retention_days=self.retention_days,
        )
        self.registered = True
        log.info("worker %s registered%s", self.worker_id, " (takeover)" if reg.took_over else "")
        self._sweep_scratch()
        with self._session() as db:
            self.recover_stale_jobs(db)
        self.detect_stale_workers()
        if self._stop.is_set():
            return  # a signal arrived during startup: never go healthy
        self.state = "healthy"
        self._liveness(worker_registry_service.set_state, self.worker_id, self.instance_id, "healthy")
        self._write_health_file()
        self._heartbeat = WorkerHeartbeat(self.beat, interval_seconds=self.heartbeat_seconds,
                                          name=f"heartbeat-{self.worker_id[:20]}").start()

    def beat(self) -> None:
        """One heartbeat: refresh the registry row, then the health file. If
        this process no longer owns its registration (taken over or marked
        stopped), it shuts down rather than run unregistered."""
        if not self.registered or self.state not in ("starting", "healthy", "shutting_down"):
            return
        ok = self._liveness(
            worker_registry_service.heartbeat, self.worker_id, self.instance_id,
            state=self.state, current_job_id=self._current_job_id,
        )
        if not ok:
            self.registration_lost = True
            log.error("worker %s lost its registration; shutting down", self.worker_id)
            self.request_shutdown("registration lost")
            return
        self._write_health_file()

    def detect_stale_workers(self) -> list[str]:
        if not self.registered:
            return []
        try:
            return self._liveness(worker_registry_service.mark_stale_workers,
                                  detector_worker_id=self.worker_id, stale_seconds=self.stale_seconds)
        except Exception:  # noqa: BLE001 - liveness bookkeeping must not stop job work
            log.exception("stale worker detection failed")
            return []

    def _write_health_file(self) -> None:
        if not self.health_file:
            return
        payload = json.dumps({"state": self.state, "ts": time.time()})
        directory = os.path.dirname(self.health_file) or "."
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".health-")
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(payload)
            os.replace(tmp, self.health_file)
        except OSError:
            log.exception("could not write the health file")
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def _remove_health_file(self) -> None:
        if self.health_file:
            try:
                os.unlink(self.health_file)
            except OSError:
                pass

    # ------------------------------------------------------------ shutdown
    def request_shutdown(self, reason: str = "shutdown requested") -> None:
        """Signal-safe: in-memory only. Stops claiming and cancels the
        running scanner; the main thread does the database work."""
        if self.shutdown_reason is None:
            self.shutdown_reason = reason
        if self.state in ("starting", "healthy"):
            self.state = "shutting_down"
        self._stop.set()
        token = self._active_token
        if token is not None:
            token.cancel(f"worker shutdown ({self.shutdown_reason})")

    # Backwards-compatible name used by earlier code and tests.
    def stop(self) -> None:
        self.request_shutdown("stop requested")

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    def finish(self) -> None:
        """Final bookkeeping: shutting_down -> stopped. Never raises."""
        if self._heartbeat is not None:
            self._heartbeat.stop()
        self._remove_health_file()
        if not self.registered or self.registration_lost:
            self.state = "stopped"
            return
        try:
            self._liveness(worker_registry_service.set_state, self.worker_id, self.instance_id, "shutting_down")
            self._liveness(worker_registry_service.set_state, self.worker_id, self.instance_id, "stopped")
            with self._session() as db:
                audit_service.record(
                    db, "worker.stopped", outcome="success",
                    detail=f"worker stopped ({self.shutdown_reason or 'normal exit'})",
                    worker_id=self.worker_id, metadata={"reason": self.shutdown_reason or "normal exit"},
                )
                db.commit()
        except Exception:  # noqa: BLE001 - stale detection covers a failed final write
            log.exception("could not record the worker stop")
        self.state = "stopped"

    # ------------------------------------------------------------------ loop
    def _session(self):
        session = self.session_factory()
        if session is self._shared_session:
            rls.set_context(session, organization_id=None, scope="worker")
            return nullcontext(session)
        return rls.preset_context(session, organization_id=None, scope="worker")

    def run_forever(self) -> None:
        self.start()
        log.info("worker %s started (poll %ss, lease %ss, heartbeat %ss)",
                 self.worker_id, self.poll_interval, self.lease_seconds, self.heartbeat_seconds)
        try:
            last_stale_check = 0.0
            failures = 0
            while not self._stop.is_set():
                try:
                    with self._session() as db:
                        self.recover_stale_jobs(db)
                        processed = self.run_once(db)
                    if time.monotonic() - last_stale_check >= self.stale_seconds:
                        self.detect_stale_workers()
                        last_stale_check = time.monotonic()
                    failures = 0
                except Exception as exc:  # noqa: BLE001 - C-01: one bad iteration must not end (or crash-loop) the worker
                    failures += 1
                    self._current_job_id = None
                    # Fixed text only: the exception may carry row data. A job claimed in this iteration keeps its
                    # lease and is recovered by the existing lease-expiry path (recover_stale_jobs).
                    log.error("worker iteration failed (%s); backing off", type(exc).__name__)
                    self._stop.wait(iteration_backoff(self.poll_interval, failures))
                    continue
                if not processed:
                    self._stop.wait(self.poll_interval)
        finally:
            self.finish()
        log.info("worker %s stopped", self.worker_id)

    def run_lifecycle_once(self) -> tuple[uuid.UUID, str] | None:
        """`--once`: the full lifecycle around a single claim."""
        self.start()
        try:
            with self._session() as db:
                self.recover_stale_jobs(db)
                job = self.run_once(db)
                status = job.status.value if job is not None else None
                job_id = job.id if job is not None else None
            return (job_id, status) if job_id else None
        finally:
            self.finish()

    def run_once(self, db: Session) -> ScanJob | None:
        """Claim and fully process one job. Returns the job or None if the
        queue was empty or the worker is shutting down (no new claims)."""
        if self._stop.is_set():
            return None
        job = scan_job_service.claim_next_job(db, self.worker_id, lease_seconds=self.lease_seconds,
                                              modules=self.claim_modules)
        if job is None:
            return None
        self._current_job_id = job.id
        # From here on the job is processed in its own organisation (RLS).
        job_org = rls.job_organization(db, job.id)
        rls.set_context(db, organization_id=job_org, scope="tenant")
        org_token = rls.set_job_org(job_org)
        try:
            audit_service.record(
                db, "scan_job.claimed", outcome="success", detail="job claimed by worker",
                worker_id=self.worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
                metadata={"lease_seconds": self.lease_seconds, "module": job.module.value, "scanner": job.scanner},
            )
            db.commit()
            self.process_job(db, job)
        finally:
            self._current_job_id = None
            rls.reset_job_org(org_token)
            # Back to the queue scope from the next transaction on (no SQL
            # here: the lease keeper may still be finishing on this session).
            rls.preset_context(db, organization_id=None, scope="worker")
            if self.registered and not self.registration_lost:
                try:
                    self._liveness(worker_registry_service.record_job_finished, self.worker_id, self.instance_id)
                except Exception:  # noqa: BLE001
                    log.exception("could not record job completion in the registry")
        return job

    # ------------------------------------------------------------- one job
    def process_job(self, db: Session, job: ScanJob) -> ScanJob:
        """Everything after the claim. The job must be RUNNING and owned by
        this worker, which rules out duplicate execution."""
        if job.status is not ScanStatus.RUNNING or job.worker_id != self.worker_id:
            raise RuntimeError("job is not running under this worker")
        try:
            target, adapter = self._revalidate(db, job)
            if target is None:
                return job  # already failed with an audit record
            if self._stop.is_set():
                self._fail(db, job, "execution.interrupted",
                           f"worker shutting down before execution ({self.shutdown_reason})", "failure",
                           job_outcome="interrupted", reason="worker_shutdown")
                return job
            if self._cancel_checker(job.id):
                self._cancel_before_execution(db, job)
                return job
            self._execute(db, job, adapter, target)
        except Exception as exc:  # worker crash protection: never leave a job running
            log.exception("worker error on job %s", job.id)
            self._fail(db, job, "worker.crashed", f"worker error: {type(exc).__name__}", "failure",
                       job_outcome="worker_error")
        return job

    def _cancel_before_execution(self, db: Session, job: ScanJob) -> None:
        job_id, project_id, asset_id = job.id, job.project_id, job.asset_id
        db.rollback()
        if scan_job_service.finish_owned_job(db, job_id, self.worker_id, ScanStatus.CANCELLED, outcome="cancelled",
                                             error_message="Cancelled by user before the scanner started"):
            audit_service.record(db, "scan_job.cancelled", outcome="success",
                                 detail="cancelled by user before the scanner started; nothing was executed",
                                 worker_id=self.worker_id, project_id=project_id, scan_job_id=job_id, asset_id=asset_id)
        db.commit()

    def _fail(self, db: Session, job: ScanJob, event: str, detail: str, outcome: str, *,
              job_outcome: str = "execution_failed", **meta) -> bool:
        """Fail the job only if this worker still owns it. Returns whether the
        failure was recorded; if not, only an ownership-lost audit is written.
        `outcome` is the audit outcome; `job_outcome` the job's recorded outcome."""
        job_id, project_id, asset_id = job.id, job.project_id, job.asset_id
        db.rollback()
        owned = scan_job_service.finish_owned_job(db, job_id, self.worker_id, ScanStatus.FAILED, error_message=detail,
                                                  outcome=job_outcome)
        if owned:
            audit_service.record(
                db, event, outcome=outcome, detail=detail, worker_id=self.worker_id,
                project_id=project_id, scan_job_id=job_id, asset_id=asset_id, metadata=meta,
            )
        else:
            audit_service.record(
                db, "worker.lease_lost", outcome="failure",
                detail="ownership lost before the failure could be recorded; job state left to its owner",
                worker_id=self.worker_id, project_id=project_id, scan_job_id=job_id, asset_id=asset_id,
                metadata={"intended_event": event},
            )
        db.commit()
        return owned

    def _revalidate(self, db: Session, job: ScanJob):
        """Authorization is checked again *now*, under the project lock, and
        the decision must name the same authorization and approval revision
        the job was queued with. Never consults asset.is_in_scope."""
        from app.services.project_service import lock_project

        lock_project(db, job.project_id)
        asset = db.get(Asset, job.asset_id)
        if asset is None or asset.project_id != job.project_id:
            self._fail(db, job, "authorization.revalidation", "asset no longer exists in the job's project", "denied",
                       job_outcome="scope_rejected")
            return None, None
        try:
            decision = scope_service.validate_asset_for_scan(db, asset.id, job.module)
        except ScanNotAuthorized as exc:
            self._fail(db, job, "authorization.revalidation", f"not authorized: {exc.detail}", "denied",
                       job_outcome="scope_rejected", reason=exc.reason)
            return None, None
        except NotFoundError as exc:
            self._fail(db, job, "authorization.revalidation", exc.detail, "denied", job_outcome="scope_rejected")
            return None, None

        if decision.authorization_id != job.authorization_id or decision.approval_id != job.scope_approval_id:
            self._fail(
                db, job, "authorization.mismatch",
                "authorization or approval changed since the job was queued; re-queue the job",
                "denied", job_outcome="scope_rejected",
                queued_authorization_id=str(job.authorization_id), current_authorization_id=str(decision.authorization_id),
                queued_approval_id=str(job.scope_approval_id), current_approval_id=str(decision.approval_id),
            )
            return None, None

        # Address-based exclusions, DNS layer (Day 2): a host-name target is
        # resolved now, immediately before execution, and every answer must lie
        # outside the project's excluded ranges. Unresolvable fails closed. No
        # lookup happens when the project has no address exclusions.
        try:
            pinned_addresses = scope_service.validate_resolved_target(db, asset)
        except ScanNotAuthorized as exc:
            self._fail(db, job, "authorization.revalidation", f"not authorized: {exc.detail}", "denied",
                       job_outcome="scope_rejected", reason=exc.reason)
            return None, None

        try:
            profile = get_profile(db, job.profile_id) if job.profile_id else None
        except NotFoundError:
            profile = None
        if profile is None or not profile.is_enabled or profile.scanner_adapter != job.scanner:
            self._fail(db, job, "scan_job.failed", "scan profile missing, disabled or changed", "failure",
                       job_outcome="invalid_configuration")
            return None, None
        try:
            adapter = self.registry.get(job.scanner)
        except UnknownAdapter:
            self._fail(db, job, "scan_job.failed", f"adapter '{job.scanner}' is not registered", "failure",
                       job_outcome="adapter_unavailable")
            return None, None
        if not adapter.capabilities.implemented:
            self._fail(db, job, "scan_job.failed", f"adapter '{job.scanner}' is registered but not implemented", "failure",
                       job_outcome="adapter_unavailable", reason="adapter_unavailable")
            return None, None

        registry_attributes: dict[str, str] = {}
        if asset.asset_type is AssetType.CONTAINER_IMAGE:
            # Phase 3: the organisation must have registered (and kept enabled) the image's registry; the adapter
            # additionally requires the operator allowlist. Only the auth MODE and the credential reference NAME are
            # passed on; the credential itself is read from the operator's secret file by the adapter.
            from app.services import container_registry_lookup
            registry_record = container_registry_lookup.registry_for_asset(db, asset)
            if registry_record is None:
                self._fail(db, job, "authorization.revalidation",
                           "the image's registry is not registered and enabled for this organisation", "denied",
                           job_outcome="scope_rejected", reason="registry_not_allowed")
                return None, None
            # SEC-1: the credential's organisation and registry host come from this server-side lookup only.
            registry_attributes = {"registry_auth": registry_record.auth_mode,
                                   "registry_auth_ref": registry_record.credential_ref or "",
                                   "registry_auth_org": str(registry_record.organization_id),
                                   "registry_auth_host": registry_record.host}

        audit_service.record(
            db, "authorization.revalidated", outcome="success",
            detail=f"authorization {decision.authorization_reference} approval v{decision.approval_version} still valid",
            worker_id=self.worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=asset.id,
            metadata={"authorization_id": str(decision.authorization_id), "approval_id": str(decision.approval_id)},
        )
        db.commit()
        attributes = dict(asset.attributes or {})
        for key in REGISTRY_AUTH_ATTRIBUTES:     # SEC-1: never taken from stored asset data, only from the lookup above
            attributes.pop(key, None)
        if job.artifact_id is not None:
            # Day 2 mobile: the job's own uploaded binary, never chosen by the adapter.
            attributes["artifact_id"] = str(job.artifact_id)
        attributes.update(registry_attributes)
        if pinned_addresses:
            # Day 2: the addresses validated against the exclusions above; the
            # Nmap adapter scans exactly these instead of resolving again.
            attributes["pinned_addresses"] = ",".join(pinned_addresses)
        target = ScanTarget(
            asset_id=asset.id, project_id=asset.project_id, asset_type=asset.asset_type,
            target=asset.target, attributes=attributes,
        )
        return target, adapter

    def _execute(self, db: Session, job: ScanJob, adapter, target: ScanTarget) -> AdapterResult:
        audit_service.record(
            db, "execution.started", outcome="success", detail=f"adapter {adapter.capabilities.scanner_id} started",
            worker_id=self.worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
            metadata={"synthetic": adapter.capabilities.synthetic, "timeout_seconds": int(job.config.get("max_duration_minutes", 60)) * 60},
        )
        db.commit()
        job_id, project_id, asset_id = job.id, job.project_id, job.asset_id

        token = cancellation.CancelToken()
        self._active_token = token
        if self._stop.is_set():  # a signal between the check above and here
            token.cancel(f"worker shutdown ({self.shutdown_reason})")

        # Keep the lease alive for as long as the adapter runs *and* for the
        # ingestion and completion that follow. One keeper per execution.
        keeper = LeaseKeeper(
            self._lease_renewer(job_id),
            interval_seconds=self.heartbeat_seconds,
            name=f"lease-{str(job_id)[:8]}",
            # P1-4: losing the lease stops the scanner (process tree) instead of letting it run to completion
            # and then discarding the result; the result is still discarded by _record_result.
            on_lost=lambda reason: token.cancel(LEASE_LOST_REASON),
            max_silence_seconds=self.lease_seconds,
        )
        try:
            with keeper:
                with cancellation.active(token):
                    result: AdapterResult = adapter.run(job_id, target, job.config)
                return self._record_result(db, job, result, keeper, token)
        finally:
            self._active_token = None

    def _record_result(self, db: Session, job: ScanJob, result: AdapterResult,
                       keeper: LeaseKeeper, token: cancellation.CancelToken) -> AdapterResult:
        job_id, project_id, asset_id = job.id, job.project_id, job.asset_id
        ids = dict(worker_id=self.worker_id, project_id=project_id, scan_job_id=job_id, asset_id=asset_id)

        if keeper.lost or not scan_job_service.renew_lease(db, job_id, self.worker_id, lease_seconds=self.lease_seconds):
            # Recovered, cancelled or expired while executing: the outcome is
            # unknown to the system of record; never overwrite the owner.
            self._discard_lost(db, job, result, keeper, "lease was lost during execution; result discarded")
            return result

        # Adapter-reported run facts first (flat, already secret-free by
        # schema), then the worker's own keys, which take precedence.
        meta = dict(result.metadata)
        meta.update({
            "status": result.status.value, "synthetic": result.synthetic,
            "finding_count": result.summary.total if result.summary else 0,
            "scanner_version": result.scanner_version,
            "duration_seconds": round((result.finished_at - result.started_at).total_seconds(), 3),
        })
        if result.inventory is not None:
            meta.update(result.inventory.summary())

        # Row lock with the full ownership predicate: from here until commit
        # nobody can recover, cancel or reassign the job, and if ownership is
        # already gone nothing below runs.
        if scan_job_service.lock_owned_job(db, job_id, self.worker_id) is None:
            self._discard_lost(db, job, result, keeper, "ownership lost before the result was recorded; result discarded")
            return result

        if result.status is ExecutionStatus.SUCCEEDED:
            # Ingestion shares the transaction with the COMPLETED update, so a
            # failure rolls back findings, occurrences and status together.
            try:
                stats = finding_service.ingest_result(db, job, result)
                if result.container_image is not None:
                    # Phase 3: the image SBOM and its verified digests, in the same transaction as the completion.
                    from app.services import container_result_service
                    image_meta = container_result_service.record(db, job, result, worker_id=self.worker_id)
                    meta.update(image_meta)
            except Exception as exc:
                log.exception("finding ingestion failed for job %s", job_id)
                keeper.stop()   # we are about to fail the job ourselves; no "renewal refused" noise
                self._fail(db, job, "findings.ingestion_failed",
                           f"finding ingestion failed: {type(exc).__name__}", "failure", job_outcome="ingestion_failed",
                           scanner=result.scanner_id, finding_count=meta["finding_count"])
                return result
            if keeper.lost:
                self._discard_lost(db, job, result, keeper, "lease was lost during ingestion; result discarded")
                return result
            audit_service.record(
                db, "findings.ingested", outcome="success",
                detail=(f"{stats.created_count} new, {stats.updated_count} updated, {stats.occurrence_count} occurrence(s)"
                        f"{', synthetic result not stored' if result.synthetic else ''}"),
                metadata=stats.as_metadata(), **ids,
            )
            meta.update({"findings_created": stats.created_count, "findings_updated": stats.updated_count,
                         "findings_persisted": stats.created_count + stats.updated_count})
            partial_reasons = partial_result_reasons(result.metadata, stats.skipped_reasons)
            meta["partial_reasons"] = ",".join(partial_reasons)
            job_outcome = "partial" if partial_reasons else "succeeded"
            if not scan_job_service.finish_owned_job(db, job_id, self.worker_id, ScanStatus.COMPLETED,
                                                     outcome=job_outcome):
                self._discard_lost(db, job, result, keeper, "ownership lost before completion; result discarded")
                return result
            audit_service.record(
                db, "execution.completed", outcome="success",
                detail=(f"{'synthetic ' if result.synthetic else ''}execution completed with "
                        f"{meta['finding_count']} finding(s)" + (f" (PARTIAL: {', '.join(partial_reasons)})" if partial_reasons else "")),
                metadata=meta, **ids,
            )
        else:
            interrupted = result.status is ExecutionStatus.INTERRUPTED
            user_cancel = interrupted and token.reason == USER_CANCEL_REASON
            if user_cancel:
                event, new_status, job_outcome = "scan_job.cancelled", ScanStatus.CANCELLED, "cancelled"
                message = "Cancelled by user while running; the scanner was stopped and no result was recorded"
            elif interrupted:
                event, new_status, job_outcome = "execution.interrupted", ScanStatus.FAILED, "interrupted"
                message = f"execution interrupted: {token.reason or 'worker shutdown'}; no result recorded"
            else:
                event = "execution.timed_out" if result.status is ExecutionStatus.TIMED_OUT else "execution.failed"
                new_status, job_outcome = ScanStatus.FAILED, result.status.value
                message = f"{result.error.category.value}: {result.error.detail}"
            if not scan_job_service.finish_owned_job(db, job_id, self.worker_id, new_status, error_message=message,
                                                     outcome=job_outcome):
                self._discard_lost(db, job, result, keeper, "ownership lost before the failure was recorded")
                return result
            audit_service.record(
                db, event, outcome="success" if user_cancel else "failure",
                detail=message if interrupted else result.error.detail,
                metadata={**meta, "error_category": result.error.category.value}, **ids,
            )
        db.commit()
        return result

    def _discard_lost(self, db: Session, job: ScanJob, result: AdapterResult, keeper: LeaseKeeper, detail: str) -> None:
        """Throw away everything this transaction wrote for a job we no longer
        own and record only the fact. The owner's state is left untouched."""
        job_id, project_id, asset_id = job.id, job.project_id, job.asset_id
        db.rollback()
        audit_service.record(
            db, "worker.lease_lost", outcome="failure", detail=detail,
            worker_id=self.worker_id, project_id=project_id, scan_job_id=job_id, asset_id=asset_id,
            metadata={"adapter_status": result.status.value, "renewals": keeper.renewals},
        )
        db.commit()

    # ------------------------------------------------------------ recovery
    def recover_stale_jobs(self, db: Session) -> list[ScanJob]:
        """Running jobs whose lease expired belong to a worker that died.
        They are failed, never silently retried: an operator re-queues after
        checking why the worker stopped. Bounded per pass and audited."""
        recovered = scan_job_service.recover_expired_jobs(db)
        for job, dead_worker in recovered:
            # Each recovery is audited in the job's organisation (RLS).
            rls.set_context(db, organization_id=rls.job_organization(db, job.id), scope="tenant")
            audit_service.record(
                db, "worker.recovery", outcome="failure",
                detail=f"lease held by worker {dead_worker} expired; job marked failed",
                worker_id=self.worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
                metadata={"dead_worker_id": dead_worker, "reason": "lease_expired"},
            )
            db.flush()
        rls.set_context(db, organization_id=None, scope="worker")
        if recovered:
            db.commit()
        return [job for job, _ in recovered]


def partial_result_reasons(adapter_meta: dict, skipped: dict[str, int]) -> list[str]:
    """Why a successful run is only partial: output cut at the size limit,
    alerts or findings above the per-run cap, or findings over the ingestion
    cap. A partial run is COMPLETED with outcome `partial`, never `succeeded`."""
    reasons = [key for key in ("output_truncated", "results_truncated", "alerts_truncated", "analysis_incomplete")
               if adapter_meta.get(key)]
    if skipped.get("over_cap"):
        reasons.append("ingestion_cap_reached")
    return reasons


def install_signal_handlers(worker: ScanWorker) -> list[int]:
    """SIGTERM (docker stop) and SIGINT (Ctrl+C) request a graceful
    shutdown. Returns the signals actually installed."""
    installed = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        def handler(signum, _frame, _worker=worker):
            name = signal.Signals(signum).name
            if _worker.stopping:
                log.warning("%s received again; shutdown already in progress", name)
            _worker.request_shutdown(name)
        try:
            signal.signal(sig, handler)
            installed.append(sig)
        except (ValueError, OSError):  # not on the main thread / unsupported platform
            pass
    return installed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AutoInspect by SecureRoot scan worker")
    parser.add_argument("--worker-id", default=None)
    parser.add_argument("--once", action="store_true", help="register, process at most one job, stop")
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args(argv)
    configure_worker_logging(args.log_level)   # quiet HTTP client loggers + redacting formatter (signed URLs)

    # P1-5: scanner children (same user) must not read this process's environment or memory.
    from app.workers.execution import make_process_non_dumpable
    if make_process_non_dumpable():
        log.info("worker process marked non-dumpable (scanner children cannot read its environment)")
    # P0-1: never claim a job with a login that could bypass row-level security.
    from app.core.config import get_settings
    from app.db.runtime_security import UnsafeDatabaseRuntime, verify_runtime_database_security
    from app.db.session import engine
    try:
        verify_runtime_database_security(engine, get_settings(), component="worker")
    except UnsafeDatabaseRuntime as exc:
        log.critical("%s", exc)
        return 3

    worker = ScanWorker(args.worker_id)
    install_signal_handlers(worker)
    try:
        if args.once:
            outcome = worker.run_lifecycle_once()
            print(f"processed {outcome[0]} -> {outcome[1]}" if outcome else "queue empty")
            return 0
        worker.run_forever()
    except worker_registry_service.WorkerIdInUse as exc:
        log.error("%s", exc)
        return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
