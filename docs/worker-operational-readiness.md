# Worker Operational Readiness

**Date:** 2026-11-16 · **Baseline:** `main` @ `5c5dc7c` plus uncommitted Day 21–28 work · **New migration:** `b5d2f8a1c3e7` (not applied to the development database)

**Status:** implemented and tested against the guarded test database. **The worker is not operational yet**, because:
- the worker image has not been rebuilt;
- no worker container has been started;
- the development database has not been migrated.

§9 gives the exact steps for each.

---

## 1. Worker architecture

```
API (host) ── POST /scan-jobs ──► scan_jobs (queued)            GET /workers/status ◄── UI banner (60 s poll)
                                        │                                ▲
worker process ── claim (SKIP LOCKED) ──┘                                │
  ├─ main thread: revalidate → execute (CancelToken) → lock_owned_job → ingest → finish_owned_job
  ├─ LeaseKeeper thread: renew job lease (ownership + unexpired predicate)
  ├─ WorkerHeartbeat thread: worker_instances heartbeat → health file
  └─ signal handlers (SIGTERM / SIGINT): request_shutdown()  (in-memory only)
```

The PostgreSQL-backed queue is unchanged. No Redis or Celery was added.

**New components:**

| Component | File | Role |
|---|---|---|
| `worker_instances` table | `app/models/worker_instance.py`, migration `b5d2f8a1c3e7` | One row per worker id: random `instance_id` token, state, timestamps, current job, processed count |
| Registry service | `app/services/worker_registry_service.py` | register, heartbeat, set_state, mark_stale_workers, status_summary. Uses the **database clock** only |
| Ownership primitives | `app/services/scan_job_service.py` | `lock_owned_job`, `finish_owned_job`, `recover_expired_jobs`, `fail_jobs_of_previous_instance`; `renew_lease` now refuses an expired lease |
| Cancellation | `app/workers/cancellation.py`; `execution.py`; `zap_baseline.py` | per-job `CancelToken` (context variable). `ProcessRunner` polls it every 0.5 s and stops the process tree through the existing Day 28 `_kill_tree`. ZAP's polling loop also honours it |
| Error category | `ExecutionInterrupted` → `execution_interrupted` / status `interrupted` | the shutdown outcome, distinct from timeout or failure |
| Heartbeat thread | `app/workers/heartbeat.py` (`WorkerHeartbeat`) | periodic beat; errors counted, never fatal |
| Healthcheck | `app/workers/healthcheck.py` | container check on the health file; no DB call, prints one word |
| Status API | `app/api/routes/workers.py`, `app/schemas/worker.py` | `GET /api/v1/workers/status` |
| UI | `hooks/useWorkerStatus.ts`, `utils/workerStatus.ts`, `components/layout/WorkerStatusBanner.tsx`, `services/workers.ts` | banner on every signed-in page |

## 2. Startup sequence (`ScanWorker.start`)

1. **Identity.**
   - `--worker-id`, then `WORKER_ID`, then a random `worker-<12 hex>`.
   - **Never derived from the hostname** (previously `<hostname>-<hex>`).
   - Validated as 1–64 characters of `[A-Za-z0-9._-]`.
2. **Register.** `INSERT … ON CONFLICT (worker_id) DO UPDATE … WHERE state IN ('stopped','stale') OR last_heartbeat_at < now − WORKER_STALE_SECONDS`.
   - A fresh row with the same id refuses the start (`WorkerIdInUse`, exit code 2) and leaves the row untouched.
   - A **takeover** of a dead id fails any RUNNING jobs still recorded under that id (`worker restarted; execution outcome unknown`, audited `worker.recovery` with reason `worker_restarted`).
   - `stopped`/`stale` rows older than `WORKER_REGISTRY_RETENTION_DAYS` (7) are pruned.
   - Audited as `worker.registered`.
3. **Recover.** Expired job leases are failed (§7), and stale workers are marked (§4).
4. **Go healthy.** State `healthy`, health file written, heartbeat thread started.
   - If a signal arrived during startup, the worker never goes healthy.
5. **Loop.**
   - Recovery runs every poll.
   - Stale-worker detection runs every `WORKER_STALE_SECONDS`.
   - Claims stop as soon as shutdown is requested.

## 3. Heartbeat mechanism

- **Interval:** every `WORKER_HEARTBEAT_SECONDS` (30 s), on its own thread with its own short session.
- **The update:** `UPDATE worker_instances SET last_heartbeat_at = now(), state = :my_state, current_job_id = :job WHERE worker_id = :id AND instance_id = :token AND state <> 'stopped'`.
- **Repairs a stale mark.** A worker that was only frozen (DB outage, paused VM) clears a `stale` mark another worker set.
- **Lost registration.** Zero rows updated means this process was taken over or stopped. It then sets `registration_lost` and shuts itself down rather than run unregistered.
- **Health file.** Rewritten (atomic replace) only after a successful database beat.
- **Job lease.** Renewed separately by `LeaseKeeper`, as before. It is now also refused once the lease has expired.

## 4. Liveness thresholds

| Setting | Default | Rule |
|---|---|---|
| `WORKER_HEARTBEAT_SECONDS` | 30 | ≤ lease / 2 (existing check) |
| `WORKER_STALE_SECONDS` | 90 | must exceed 2 × heartbeat (checked at start) |
| `WORKER_LEASE_SECONDS` | 900 | unchanged |
| `WORKER_REGISTRY_RETENTION_DAYS` | 7 | prune stopped/stale rows |
| Status window | 24 h | the summary considers workers seen in the last 24 h, else only the most recent |

**Effective state:** an active row (starting, healthy, shutting_down) whose heartbeat is older than the threshold is reported **stale**, even before any worker persists the mark.

**Overall status:**

| Status | Condition |
|---|---|
| `operational` | at least one healthy worker |
| `stale` | no healthy worker, and the most recent worker died without stopping |
| `unavailable` | none of the above (no workers ever, all stopped, or only starting) |

## 5. Shutdown lifecycle

| Step | Behaviour |
|---|---|
| Signal | `SIGTERM` (`docker stop`) or `SIGINT` (Ctrl+C) runs `request_shutdown(<signal name>)`: in-memory only, safe in a handler |
| Stop claiming | `run_once` returns without claiming; queued jobs stay queued for the next worker |
| Running scanner | the current job's `CancelToken` is cancelled. `ProcessRunner` notices within 0.5 s, runs `_kill_tree` (process group, or `taskkill /T` on Windows) and raises `ExecutionInterrupted`; partial output is discarded. ZAP stops its spider and removes its context |
| Job state | `finish_owned_job(FAILED, "execution interrupted: worker shutdown (SIGTERM); no result recorded")` releases the lease, **only if still owned**. Audited `execution.interrupted`. Not retried |
| Before execution | a job claimed just before the signal is failed with `worker shutting down before execution` |
| Worker state | heartbeat thread stopped, health file removed, `shutting_down`, then `stopped` (`stopped_at`). Audited `worker.stopped`, with the reason |
| Errors | each final write is wrapped. If one fails, the row simply goes stale and is detected (§4) |
| Grace | Compose `stop_grace_period: 45s` covers the 10 s kill grace plus final writes. A SIGKILL after that leaves a stale row and an expiring lease, both recovered |

## 6. Job ownership rules

Every worker-driven status change carries the full predicate in SQL: `status = 'running' AND worker_id = :me AND lease_expires_at > now`.

| Operation | Function | If ownership is gone |
|---|---|---|
| Renew lease | `renew_lease` | returns False; `LeaseKeeper.lost` |
| Before ingestion | `lock_owned_job` (`SELECT … FOR UPDATE`) | returns None; result discarded, `worker.lease_lost` |
| Complete or fail | `finish_owned_job` (conditional UPDATE, releases the lease) | returns False; transaction rolled back (**no findings persisted**), `worker.lease_lost` |
| Revalidation and crash failures | `ScanWorker._fail`, via `finish_owned_job` | job left to its owner; only `worker.lease_lost` (`intended_event`) is recorded |

**Effect:** a worker without a live lease cannot complete or fail a job, ingest findings, overwrite another worker's result, or release another worker's lease. The row lock taken before ingestion means recovery (SKIP LOCKED) cannot fail a job while its owner is finalising it.

## 7. Recovery mechanism

- `recover_expired_jobs`, called at startup and on every poll:
  - selects RUNNING jobs with `lease_expires_at < now`, oldest first, **at most 50 per pass**, `FOR UPDATE SKIP LOCKED`;
  - fails each with a conditional UPDATE that repeats the expiry predicate, so a lease renewed in between is never overwritten;
  - audits each as `worker.recovery` (`dead_worker_id`, reason `lease_expired`).
- **No automatic retry.** An operator re-queues with *Rerun* (Day 26) after checking why the worker stopped.
- **Stale workers** are marked by any live worker (`worker.stale_detected`, at most 50 per pass, never itself).
- **A restarted worker taking over its old id** fails that id's orphaned RUNNING jobs immediately.

## 8. Healthcheck (Compose)

```yaml
command: ["python", "-m", "app.workers.scan_worker"]
init: true                     # tini: signal forwarding and zombie reaping
stop_grace_period: 45s
healthcheck:
  test: ["CMD", "python", "-m", "app.workers.healthcheck"]
  interval: 30s, timeout: 10s, retries: 3, start_period: 60s
environment:
  WORKER_STALE_SECONDS: 90
  WORKER_HEALTH_FILE: /tmp/vapt360-worker.health   # tmpfs
```

- **Healthy** when the file says starting, healthy or shutting_down and is no older than `WORKER_STALE_SECONDS`.
- **Unchanged restrictions:** user `vapt`, read-only root, `cap_drop: ALL`, `no-new-privileges`, pids, memory and CPU limits, the three `internal` networks.
- **Nothing added:** no privileged mode, no Docker socket, no published port.

## 9. Manual operational verification (not yet performed)

All of this needs explicit approval. Run it in order.

**1. Back up the development database, then migrate it** (adds `worker_instances` only):
```powershell
docker exec vapt360-postgres pg_dump -U vapt360 -d vapt360 -Fc --no-owner > D:\VAPT360-db-backups\vapt360-dev-pre-b5d2f8a1c3e7-<timestamp>.dump
cd D:\SecureRoot-VAPT360\backend
venv\Scripts\python.exe -m alembic upgrade head
venv\Scripts\python.exe -m alembic current     # expect b5d2f8a1c3e7 (head)
venv\Scripts\python.exe -m alembic check
```

**2. Build the worker image.** Needs network for apt, PyPI and the checksum-verified Nuclei release:
```powershell
cd D:\SecureRoot-VAPT360
docker compose --profile worker build worker
```

**3. Smoke test with one claim, on an empty queue.** Use `--no-deps` so PostgreSQL is not recreated; the running container differs from the Compose file (audit H5):
```powershell
docker compose --profile worker run --rm --no-deps worker python -m app.workers.scan_worker --once
# expected: "queue empty"; worker_instances row in state "stopped"
```

**4. Start the worker:**
```powershell
docker compose --profile worker up -d --no-deps worker
docker inspect vapt360-worker --format "{{.State.Health.Status}}"   # healthy after <= 60 s
```

**5. Check the UI and API.**
- The banner shows "Background worker operational."
- `GET /api/v1/workers/status` shows `operational` and `healthy_workers: 1`. Admins also see the worker id.

**6. Run the offline OpenAPI job.** Synthetic data only; no network is used:
1. As admin, create a lab client and project, then an `api` asset `https://api.lab.example`.
2. Add the analyst as a member.
3. As analyst, import a synthetic specification, for example the `OFFLINE_SPEC` in `tests/test_worker_operational.py`.
4. As admin, create an authorization, include the asset in scope and approve it.
5. As analyst, queue the profile **"API - OpenAPI specification checks (offline)"**.
6. **Expect:**
   - the job goes `queued` → `running` → `completed` within seconds, and `worker_id` is the container's worker id;
   - findings with scanner `openapi-checks` appear;
   - the audit chain shows `scan_job.claimed`, `authorization.revalidated`, `execution.started`, `findings.ingested`, `execution.completed`.

**7. Graceful stop:**
- Run `docker stop vapt360-worker`.
- The container exits within 45 s, the registry row becomes `stopped`, `worker.stopped` is recorded with reason `SIGTERM`, and the banner switches to "No background worker is currently available…" within about a minute.

**8. Optional abrupt-stop check:**
- Run `docker kill vapt360-worker`.
- After 90 s the banner reads "Worker heartbeat is stale…". The next worker start marks the row stale and recovers any expired lease.

## 10. Test results (guarded test database `vapt360_test`, migrated to `b5d2f8a1c3e7` with approval)

| Check | Result |
|---|---|
| `tests/test_worker_operational.py` (new) | **33 passed** |
| Full backend suite | **1,096 passed, 0 failed** (previously 1,063) |
| `alembic check` (test DB) | No new upgrade operations detected |
| `compileall`, `pip check` | OK |
| Frontend `npm test` | **274 passed** (previously 260) |
| `tsc -b --noEmit`, `npm run lint`, `npm run build` | exit 0 |

**New backend tests:**
- **Registration and identity:** registration without host data; random identity; heartbeat timestamp, state and current job; the heartbeat thread survives errors; stale threshold validation.
- **Detection:** unavailable, healthy, stale, repaired and stopped states; stale persisted by another worker with an audit event; pruning.
- **Duplicate ids:** duplicate live id refused; takeover fails orphaned jobs and locks out the old process.
- **Shutdown:** idle shutdown; no claims while shutting down; real **SIGINT and SIGTERM** handlers; **shutdown during execution of a real process tree** (grandchild killed, job failed `execution interrupted: worker shutdown (SIGTERM)`, lease released); runner cancellation; per-context tokens; healthcheck contract.
- **Ownership:** expired lease, wrong worker, reassignment and cancellation all rejected; owner releases its lease; lease expiring during ingestion discards everything; a lost worker cannot fail the job.
- **Recovery:** bounded and expiry-only; recovery after an unexpected termination.
- **Concurrency on real connections:** 4 workers claim 3 jobs with no duplicates; recovery cannot take a job its owner holds locked; racing finalisations, of which exactly one wins.
- **API:** 401 unauthenticated; viewer and analyst see the summary only, admins the list; no host, URL or token fields; read-only.
- **End to end:** the **offline OpenAPI job's full lifecycle on the real worker path**, with sockets disabled.

**New frontend tests:**
- banner messages for every state;
- polling policy: 60 s, back-off to 5 min, paused while the tab is hidden, never stacking requests or timers;
- shell wiring, and the queued-job wording;
- service URL.

**Test-safety fix found during this work:**
- Under pytest, `app.db.session.SessionLocal` (and the `/health/db` engine) were still bound to `DATABASE_URL`, the development database. Any code that opened its own session in a test would have used it.
- It happened once during this work. The first run of the offline test made the adapter's default document loader issue **one read-only `SELECT`** (current specification of a test asset) against the development database. It returned nothing, and nothing was written.
- `tests/conftest.py` now binds both to the test engine for the whole session (autouse), and the offline test injects an in-transaction loader.

## 11. Known limitations

1. **Not operational until §9 is done:** image rebuild, development migration, container start, offline job verification.
2. **No user-initiated cancellation of a running job.** Shutdown stops a running job; users can still cancel only queued jobs.
3. **Interrupted jobs are not retried.** Re-queue them with Rerun.
4. **SIGKILL, OOM or host loss** cannot be handled in-process. Detection relies on the stale threshold (90 s) and lease expiry (900 s). A job held by a killed worker stays RUNNING until its lease expires, unless the same worker id restarts and takes over first.
5. **Clocks.** Liveness uses the database clock. Job leases still use the worker's clock (unchanged design), so large clock skew between worker hosts and the database would distort lease expiry.
6. **Banner latency.** The banner reflects status within one poll (≤ 60 s), and up to 5 min while the API itself is failing.
7. **Scanners still lack a network path.** Nmap reachability, ZAP isolation and lab targets are separate audit items, not addressed here.
8. **Windows.** `SIGTERM` delivery on Windows is limited (tested via `signal.raise_signal`). The container deployment is Linux, where `docker stop` sends SIGTERM through tini.
