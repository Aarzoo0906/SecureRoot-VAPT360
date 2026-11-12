"""Scan worker: claims queued jobs, revalidates authorization, runs the
adapter, records the outcome and an audit trail.

Run it on its own:

    python -m app.workers.scan_worker --once          # process one job
    python -m app.workers.scan_worker --worker-id w1  # poll forever

It is never started by the API process. Today the only implemented adapter
is the synthetic mock, so a real profile's job fails fast with
`adapter_unavailable` and nothing is executed.
"""
from __future__ import annotations

import argparse
import logging
import signal
import socket
import threading
import time
import uuid
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.asset import Asset
from app.models.enums import ScanStatus
from app.models.scan_job import ScanJob
from app.scanners.registry import AdapterRegistry, UnknownAdapter, registry as default_registry
from app.scanners.schemas import AdapterResult, ExecutionStatus, ScanTarget
from app.services import audit_service, finding_service, scan_job_service, scope_service
from app.services.authorization_service import utcnow
from app.services.exceptions import ScanNotAuthorized
from app.services.scan_profile_service import get_profile
from app.services.exceptions import NotFoundError
from app.workers.heartbeat import LeaseKeeper

log = logging.getLogger("vapt360.worker")

TERMINAL_FOR_STATUS: dict[ExecutionStatus, ScanStatus] = {
    ExecutionStatus.SUCCEEDED: ScanStatus.COMPLETED,
}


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
    ) -> None:
        settings = get_settings()
        self.worker_id = worker_id or f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
        self.registry = registry if registry is not None else default_registry
        self.lease_seconds = lease_seconds or settings.worker_lease_seconds
        self.heartbeat_seconds = heartbeat_seconds or settings.worker_heartbeat_seconds
        if self.heartbeat_seconds * 2 > self.lease_seconds:
            raise ValueError("heartbeat interval must be at most half the lease duration")
        self.poll_interval = poll_interval or settings.worker_poll_interval_seconds
        if session_factory is None:
            from app.db.session import SessionLocal
            session_factory = SessionLocal
        self.session_factory = session_factory
        # Renewal runs on the keeper thread with its own connection. Tests
        # inject a renewer bound to their transactional session.
        self._lease_renewer_factory = lease_renewer or self._default_lease_renewer
        self._stop = threading.Event()

    def _default_lease_renewer(self, job_id: uuid.UUID):
        from app.db.session import SessionLocal

        def renew() -> bool:
            with SessionLocal() as session:
                return scan_job_service.renew_lease(
                    session, job_id, self.worker_id, lease_seconds=self.lease_seconds
                )

        return renew

    def _lease_renewer(self, job_id: uuid.UUID):
        return self._lease_renewer_factory(job_id)

    # ------------------------------------------------------------------ loop
    def stop(self) -> None:
        self._stop.set()

    def run_forever(self) -> None:
        log.info("worker %s started (poll %ss, lease %ss)", self.worker_id, self.poll_interval, self.lease_seconds)
        while not self._stop.is_set():
            with self.session_factory() as db:
                self.recover_stale_jobs(db)
                processed = self.run_once(db)
            if not processed:
                self._stop.wait(self.poll_interval)
        log.info("worker %s stopped", self.worker_id)

    def run_once(self, db: Session) -> ScanJob | None:
        """Claim and fully process one job. Returns the job or None if the
        queue was empty."""
        job = scan_job_service.claim_next_job(db, self.worker_id, lease_seconds=self.lease_seconds)
        if job is None:
            return None
        audit_service.record(
            db, "scan_job.claimed", outcome="success", detail="job claimed by worker",
            worker_id=self.worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
            metadata={"lease_seconds": self.lease_seconds, "module": job.module.value, "scanner": job.scanner},
        )
        db.commit()
        self.process_job(db, job)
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
            self._execute(db, job, adapter, target)
        except Exception as exc:  # worker crash protection: never leave a job running
            log.exception("worker error on job %s", job.id)
            self._fail(db, job, "worker.crashed", f"worker error: {type(exc).__name__}", "failure")
        return job

    def _fail(self, db: Session, job: ScanJob, event: str, detail: str, outcome: str, **meta) -> None:
        db.rollback()
        job = db.get(ScanJob, job.id)
        if job.status is ScanStatus.RUNNING:
            scan_job_service.transition(db, job, ScanStatus.FAILED, error_message=detail)
        audit_service.record(
            db, event, outcome=outcome, detail=detail, worker_id=self.worker_id,
            project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id, metadata=meta,
        )
        db.commit()

    def _revalidate(self, db: Session, job: ScanJob):
        """Authorization is checked again *now*, under the project lock, and
        the decision must name the same authorization and approval revision
        the job was queued with. Never consults asset.is_in_scope."""
        from app.services.project_service import lock_project

        lock_project(db, job.project_id)
        asset = db.get(Asset, job.asset_id)
        if asset is None or asset.project_id != job.project_id:
            self._fail(db, job, "authorization.revalidation", "asset no longer exists in the job's project", "denied")
            return None, None
        try:
            decision = scope_service.validate_asset_for_scan(db, asset.id, job.module)
        except ScanNotAuthorized as exc:
            self._fail(db, job, "authorization.revalidation", f"not authorized: {exc.detail}", "denied", reason=exc.reason)
            return None, None
        except NotFoundError as exc:
            self._fail(db, job, "authorization.revalidation", exc.detail, "denied")
            return None, None

        if decision.authorization_id != job.authorization_id or decision.approval_id != job.scope_approval_id:
            self._fail(
                db, job, "authorization.mismatch",
                "authorization or approval changed since the job was queued; re-queue the job",
                "denied",
                queued_authorization_id=str(job.authorization_id), current_authorization_id=str(decision.authorization_id),
                queued_approval_id=str(job.scope_approval_id), current_approval_id=str(decision.approval_id),
            )
            return None, None

        try:
            profile = get_profile(db, job.profile_id) if job.profile_id else None
        except NotFoundError:
            profile = None
        if profile is None or not profile.is_enabled or profile.scanner_adapter != job.scanner:
            self._fail(db, job, "scan_job.failed", "scan profile missing, disabled or changed", "failure")
            return None, None
        try:
            adapter = self.registry.get(job.scanner)
        except UnknownAdapter:
            self._fail(db, job, "scan_job.failed", f"adapter '{job.scanner}' is not registered", "failure")
            return None, None
        if not adapter.capabilities.implemented:
            self._fail(db, job, "scan_job.failed", f"adapter '{job.scanner}' is registered but not implemented", "failure", reason="adapter_unavailable")
            return None, None

        audit_service.record(
            db, "authorization.revalidated", outcome="success",
            detail=f"authorization {decision.authorization_reference} approval v{decision.approval_version} still valid",
            worker_id=self.worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=asset.id,
            metadata={"authorization_id": str(decision.authorization_id), "approval_id": str(decision.approval_id)},
        )
        db.commit()
        target = ScanTarget(
            asset_id=asset.id, project_id=asset.project_id, asset_type=asset.asset_type,
            target=asset.target, attributes=asset.attributes,
        )
        return target, adapter

    def _execute(self, db: Session, job: ScanJob, adapter, target: ScanTarget) -> AdapterResult:
        audit_service.record(
            db, "execution.started", outcome="success", detail=f"adapter {adapter.capabilities.scanner_id} started",
            worker_id=self.worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
            metadata={"synthetic": adapter.capabilities.synthetic, "timeout_seconds": int(job.config.get("max_duration_minutes", 60)) * 60},
        )
        db.commit()

        # Keep the lease alive for as long as the adapter runs *and* for the
        # ingestion and completion that follow: a large result can take a
        # while to store, and a lease that lapsed meanwhile would let another
        # worker fail the job under us. The keeper renews on its own thread
        # and connection; if it ever finds the job no longer owned by this
        # worker it stops and flags `lost`. One keeper per execution.
        keeper = LeaseKeeper(
            self._lease_renewer(job.id),
            interval_seconds=self.heartbeat_seconds,
            name=f"lease-{str(job.id)[:8]}",
        )
        with keeper:
            result: AdapterResult = adapter.run(job.id, target, job.config)

            if keeper.lost or not scan_job_service.renew_lease(
                db, job.id, self.worker_id, lease_seconds=self.lease_seconds
            ):
                # Another worker recovered the job (or it was cancelled) while we
                # were executing. Its outcome is unknown to the system of record;
                # do not overwrite whatever state the owner has set.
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
            if result.status is ExecutionStatus.SUCCEEDED:
                # Ingestion runs only now: the lease was just re-confirmed, and it
                # shares the transaction with the COMPLETED transition below, so a
                # failure rolls back findings, occurrences and status together and
                # the job is failed instead of completed with partial data.
                # Synthetic results are counted and never stored.
                try:
                    stats = finding_service.ingest_result(db, job, result)
                except Exception as exc:
                    log.exception("finding ingestion failed for job %s", job.id)
                    keeper.stop()   # we are about to fail the job ourselves; no "renewal refused" noise
                    self._fail(db, job, "findings.ingestion_failed",
                               f"finding ingestion failed: {type(exc).__name__}", "failure",
                               scanner=result.scanner_id, finding_count=meta["finding_count"])
                    return result
                if keeper.lost:
                    # Ownership went away while findings were being written:
                    # nothing of this transaction may reach the database.
                    self._discard_lost(db, job, result, keeper, "lease was lost during ingestion; result discarded")
                    return result
                audit_service.record(
                    db, "findings.ingested", outcome="success",
                    detail=(f"{stats.created_count} new, {stats.updated_count} updated, {stats.occurrence_count} occurrence(s)"
                            f"{', synthetic result not stored' if result.synthetic else ''}"),
                    worker_id=self.worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
                    metadata=stats.as_metadata(),
                )
                meta.update({"findings_created": stats.created_count, "findings_updated": stats.updated_count,
                             "findings_persisted": stats.created_count + stats.updated_count})
                scan_job_service.transition(db, job, ScanStatus.COMPLETED)
                audit_service.record(
                    db, "execution.completed", outcome="success",
                    detail=f"{'synthetic ' if result.synthetic else ''}execution completed with {meta['finding_count']} finding(s)",
                    worker_id=self.worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id, metadata=meta,
                )
            else:
                event = "execution.timed_out" if result.status is ExecutionStatus.TIMED_OUT else "execution.failed"
                scan_job_service.transition(db, job, ScanStatus.FAILED, error_message=f"{result.error.category.value}: {result.error.detail}")
                audit_service.record(
                    db, event, outcome="failure", detail=result.error.detail,
                    worker_id=self.worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
                    metadata={**meta, "error_category": result.error.category.value},
                )
            if keeper.lost:
                self._discard_lost(db, job, result, keeper, "lease was lost before completion; result discarded")
                return result
            db.commit()
        return result

    def _discard_lost(self, db: Session, job: ScanJob, result: AdapterResult, keeper: LeaseKeeper, detail: str) -> None:
        """Throw away everything this transaction wrote for a job we no longer
        own and record only the fact. The owner's state is left untouched."""
        db.rollback()
        audit_service.record(
            db, "worker.lease_lost", outcome="failure", detail=detail,
            worker_id=self.worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
            metadata={"adapter_status": result.status.value, "renewals": keeper.renewals},
        )
        db.commit()

    # ------------------------------------------------------------ recovery
    def recover_stale_jobs(self, db: Session) -> list[ScanJob]:
        """Running jobs whose lease expired belong to a worker that died.
        They are failed, never silently retried: an operator re-queues after
        checking why the worker stopped."""
        stale = list(db.scalars(
            select(ScanJob)
            .where(ScanJob.status == ScanStatus.RUNNING, ScanJob.lease_expires_at < utcnow())
            .with_for_update(skip_locked=True)
        ))
        for job in stale:
            dead_worker = job.worker_id
            scan_job_service.transition(db, job, ScanStatus.FAILED, error_message="worker lease expired; execution outcome unknown")
            audit_service.record(
                db, "worker.recovery", outcome="failure",
                detail=f"lease held by worker {dead_worker} expired; job marked failed",
                worker_id=self.worker_id, project_id=job.project_id, scan_job_id=job.id, asset_id=job.asset_id,
                metadata={"dead_worker_id": dead_worker, "lease_expired_at": job.lease_expires_at.isoformat() if job.lease_expires_at else None},
            )
        if stale:
            db.commit()
        return stale


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SecureRoot VAPT360 scan worker")
    parser.add_argument("--worker-id", default=None)
    parser.add_argument("--once", action="store_true", help="process at most one job and exit")
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args(argv)
    logging.basicConfig(level=args.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    worker = ScanWorker(args.worker_id)
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: worker.stop())
        except (ValueError, OSError):  # not on main thread / unsupported platform
            pass
    if args.once:
        with worker.session_factory() as db:
            worker.recover_stale_jobs(db)
            job = worker.run_once(db)
        print(f"processed {job.id} -> {job.status.value}" if job else "queue empty")
        return 0
    worker.run_forever()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
