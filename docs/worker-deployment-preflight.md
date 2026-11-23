# Worker Deployment Preflight Review

**Date:** 2026-11-16 · **Type:** read-only review · **Baseline:** `main` @ `5c5dc7c` plus uncommitted work

**Verdict: ready to deploy, with three cautions.**
1. Every Compose command for the worker **must use `--no-deps`**. Otherwise PostgreSQL is recreated (§9).
2. **C: has 5.4 GB free** and holds Docker Desktop's disk (§6).
3. The migration must be applied **before** the new worker starts, or the worker crash-loops at registration (§3).

**How the review stayed read-only:**
- Nothing was migrated, backed up, built, started, stopped or recreated, and no scanner ran.
- Read-only actions taken:
  - one read-only SQL transaction;
  - `docker inspect`, `docker system df` and `docker compose config` (parse only);
  - `docker exec vapt360-postgres` for `pg_dump --version` and `df` only.
- This report is the only file written.

---

## 1. Development database identity

| Item | Value |
|---|---|
| Configured by | `backend/.env` `DATABASE_URL`; no shell override |
| Endpoint | `127.0.0.1:5433`, database **`vapt360`**, role `vapt360` (password not read out) |
| Server | `vapt360-postgres`, PostgreSQL 16.15, Compose project `secureroot-vapt360` |
| Not the test DB | `TEST_DATABASE_URL` points at `vapt360_test`, which is a separate database |
| Contents | 1 admin user, 0 projects, 0 scan jobs, 9,407 kB |

## 2. Current revision

- `alembic_version` = **`a9c3e1f7d2b4`**.
- `worker_instances` table: **absent**.

## 3. Migration `b5d2f8a1c3e7`

File: `backend/alembic/versions/2026_11_16_1500-b5d2f8a1c3e7_worker_instances.py`.

**Upgrade:**
- `CREATE TABLE worker_instances` with these columns:
  - `id` UUID PK, default `gen_random_uuid()`, built into PostgreSQL 16
  - `worker_id` varchar(100), **UNIQUE** `uq_worker_instances_worker_id`
  - `instance_id` UUID
  - `state` varchar(16), **CHECK** `ck_worker_instances_state_values`: starting, healthy, shutting_down, stopped, stale
  - `version` varchar(40), nullable
  - `started_at`, `last_heartbeat_at`, timestamptz, default `now()`
  - `stopped_at`, nullable
  - `current_job_id`, **FK** `fk_worker_instances_current_job_id_scan_jobs`, ON DELETE SET NULL
  - `jobs_processed` int, default 0, **CHECK** `>= 0`
- `CREATE INDEX ix_worker_instances_last_heartbeat_at`.

**Downgrade:** drops the index, then the table.

**Assessment:**
- No existing table is altered and no data moves. No locks are taken on existing tables beyond the brief FK reference check on `scan_jobs`.
- The rendered SQL was checked offline earlier, and `alembic check` on the test database reported no drift.
- **Dependency:** the new code needs this table.
  - Worker: `register()` fails on a missing table, and the worker exits and restarts in a loop (`restart: unless-stopped`).
  - API: `GET /workers/status` returns 500.
  - Apply the migration first.

## 4. Migration chain

- `alembic heads` returns **`b5d2f8a1c3e7`**, a single head.
- History: `… → f4a1c9e7b2d6 → a9c3e1f7d2b4 → b5d2f8a1c3e7`.
- **Pending on development:** exactly one revision, `b5d2f8a1c3e7`.

## 5. Backup procedure (existing, used for the Day 28 migration)

- Method: `docker exec vapt360-postgres pg_dump -U vapt360 -d vapt360 -Fc --no-owner`, redirected to a new timestamped file.
- Verification:
  - size is non-zero;
  - SHA-256 recorded;
  - `pg_restore --list` succeeds;
  - a full archive read with `pg_restore -f /dev/null` succeeds;
  - spot checks on `alembic_version` and `users`.
- Tool version: `pg_dump` 16.15 inside the container, matching the server.
- Existing backup: `D:\VAPT360-db-backups\vapt360-dev-pre-a9c3e1f7d2b4-20261116-104717.dump` (59,202 bytes). It is kept, and the new file gets a new name.

## 6. Disk space and backup destination

| Location | Free | Note |
|---|---|---|
| `D:` (backup destination `D:\VAPT360-db-backups\`, outside the repo) | 15 GB of 66 GB | Ample; a dump is about 60 kB |
| `C:` | **5.4 GB of 172 GB (97 % used)** | Holds Docker Desktop's disk `%LOCALAPPDATA%\Docker\wsl\disk\docker_data.vhdx` (32.1 GB). The build adds roughly 0.4–0.6 GB of layers plus pip and apt downloads |
| Docker | images 10.5 GB, build cache **18.5 GB (16.2 GB reclaimable)** | Pruning the build cache would free space inside the VHDX but does not shrink the file on C: |

**Recommendation:** proceed. Free a few GB on C: first if possible, because a full C: would stall Docker Desktop. Any pruning needs your separate approval; it was not done.

## 7. Worker Dockerfile and build context

- **Context:** `./backend`. `.dockerignore` excludes `.env`, `.env.*`, `venv/`, `tests/`, `.pytest_cache/`, `__pycache__` and `*.pyc`, so no secrets and no tests go into the image.
- **Steps:**
  1. `python:3.12-slim`, already local (`sha256:b18b261e…`, 2026-10-28). Compose does not pull it unless `--pull` is given.
  2. apt install `nmap`; needs the Debian mirror.
  3. Nuclei 3.11.1 zip from GitHub, **SHA-256-verified**; needs network.
  4. Vetted templates, checked against the manifest. **Verified locally just now: 7 of 7 OK, count matches.**
  5. Non-root `vapt` user.
  6. `pip install -r requirements.txt` (all pinned); needs PyPI.
  7. `COPY app`, `alembic`, `alembic.ini`.
  8. `USER vapt`, then `CMD python -m app.workers.scan_worker`.
- **Network needed at build time:** Debian, GitHub releases and PyPI. Nothing at runtime.

## 8. Will the image contain the current code?

The image is built by copying `app/` from the working tree, so a rebuild includes every uncommitted change below. **The existing image (built 2026-11-05) contains none of them**, so it must be rebuilt.

| Capability | Source file | Last modified | In the current image? | In the rebuild? |
|---|---|---|---|---|
| OpenAPI checks adapter | `app/scanners/api/openapi_checks.py` | 2026-11-12 | no | yes |
| D28-1 process-tree kill | `app/workers/execution.py` (`_kill_tree`, `_reap_group`) | 2026-11-16 | no | yes |
| Worker heartbeat | `app/workers/heartbeat.py` (`WorkerHeartbeat`) | 2026-11-16 | no | yes |
| Worker registry | `app/services/worker_registry_service.py`, `app/models/worker_instance.py` | 2026-11-16 | no | yes |
| Graceful shutdown | `app/workers/scan_worker.py`, `app/workers/cancellation.py` | 2026-11-16 | no | yes |
| Job ownership checks | `app/services/scan_job_service.py` | 2026-11-16 | no | yes |
| Healthcheck | `app/workers/healthcheck.py` | 2026-11-16 | no | yes |
| Migration file (not run by the worker) | `alembic/versions/…b5d2f8a1c3e7…` | 2026-11-16 | no | yes |

**Dependencies:**
- Every third-party import under `app/` maps to a pinned entry in `requirements.txt` (`argon2` comes from `argon2-cffi`).
- WeasyPrint, Jinja2 and pypdf are installed, but **the worker never imports them**. Only `api/routes/reports.py` imports the renderer, which imports WeasyPrint lazily. So the image's missing Pango and GTK libraries do not matter to the worker.
- `python-multipart` is not needed yet.

## 9. Compose: build and start without recreating PostgreSQL

| Service | Running config hash | Compose file hash | Effect of an `up` that includes it |
|---|---|---|---|
| `postgres` | `02fbf9ab…` | `119a60dc…` | **recreated** (drift: the running container is on the stale `vapt360_internal` network and was created from an older definition) |
| `zap` | `124fa3c4…` | `124fa3c4…` | unchanged |
| `egress-proxy` | `bcf549f7…` | `bcf549f7…` | unchanged |
| `worker` | — (no container) | `5775b8b6…` | created |

**Consequences:**
- `docker compose --profile worker build worker` builds only the worker image; containers are not touched.
- `up` and `run` **must use `--no-deps`**. Without it, Compose processes `depends_on: postgres`, sees the drift and recreates PostgreSQL. The data volume would survive, but the database would restart.
- With `--no-deps`:
  - the worker's `service_healthy` wait on PostgreSQL is skipped; acceptable, since PostgreSQL is running and healthy;
  - no `vapt360-worker` container exists, so there is no name conflict;
  - the worker joins `vapt360_db`, `vapt360_zap_control` and `vapt360_egress_control`. All three exist, are `internal`, carry Compose labels for this project, and expose the aliases the worker uses: `postgres`, `zap`, `egress-proxy`.

## 10. Does the healthcheck reflect heartbeat success?

**Yes, with one documented gap.**
- **When the file is written:**
  - at startup, only after registration and recovery have succeeded against the database;
  - after every heartbeat, only when the `UPDATE worker_instances …` succeeded and matched this process's `instance_id`.
- **Failures leave it unwritten:**
  - a database outage raises inside `beat()`;
  - a lost registration returns before writing.
- **Result:** the file ages, and after `WORKER_STALE_SECONDS` (90 s) the check reports `stale`. Docker marks the container unhealthy after 3 failed checks, about 90–180 s.
- **Shutdown:** `finish()` deletes the file, so the check fails immediately.
- **Startup:** `start_period: 60s` covers registration.
- **The check itself:**
  - it opens no DB connection and prints one word, with no paths or ids;
  - `/tmp` is a tmpfs with mode 1777, so the `vapt` user can write the file atomically;
  - `app/workers/__init__.py` holds only a docstring, so the check stays light.
- **Gap:** the heartbeat runs on its own thread. A main thread that is *hung* (not crashed) while the heartbeat thread lives would still look healthy. Long scans are expected to keep the main thread busy, so this is by design. Job progress is guarded separately by the lease and its recovery.

## 11. Does the smoke test start dependencies?

`docker compose --profile worker run --rm --no-deps worker python -m app.workers.scan_worker --once`:
- **Starts nothing else.** `--no-deps` skips `depends_on`. The worker has no other dependencies; `egress-proxy` and `zap` are not dependencies, only shared networks.
- **Container name:** `run` ignores `container_name` and creates a one-off `secureroot-vapt360-worker-run-<id>`. `--rm` removes it on exit.
- **What it does:** registers, recovers (nothing to recover), claims nothing (the queue is empty), stops, and prints `queue empty`.
- **What it leaves behind:** one `worker_instances` row in state `stopped`, and audit events `worker.registered` and `worker.stopped`. These are its only database writes.

## 12. Missing packages or environment variables

| Item | Status |
|---|---|
| Root `.env` (read by Compose) | defines `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` (set; URL-safe characters), `POSTGRES_PORT`, `ZAP_API_KEY` (set, 44 chars), `ZAP_ALLOW_PRIVATE_TARGETS`. Values not displayed |
| Worker environment (Compose) | `DATABASE_URL` assembled from the above, plus `WORKER_*`, `EXECUTION_*`, `SCANNER_EXECUTABLES`, `NUCLEI_TEMPLATES_DIR`, `SCANNER_EGRESS_PROXY_URL`, `ZAP_*`, and the new `WORKER_STALE_SECONDS` and `WORKER_HEALTH_FILE`. **Nothing missing** |
| Not needed by the worker | `JWT_SECRET_KEY` (optional field), `TEST_DATABASE_URL` |
| Optional | `WORKER_ID` (random when unset; fine), `WORKER_REGISTRY_RETENTION_DAYS` (default 7) |
| Packages | none missing (§8) |
| Host API | **not running** (nothing listening on 8000), nor the frontend dev server. Start the API **after** the migration so it serves `/api/v1/workers/status` from the new code |

---

## A. Backup command

```powershell
$ts = Get-Date -Format "yyyyMMdd-HHmmss"
$f  = "D:\VAPT360-db-backups\vapt360-dev-pre-b5d2f8a1c3e7-$ts.dump"
if (Test-Path $f) { throw "backup file exists" }
cmd /c "docker exec vapt360-postgres pg_dump -U vapt360 -d vapt360 -Fc --no-owner > `"$f`""
Get-Item $f | Select-Object FullName, Length
Get-FileHash $f -Algorithm SHA256
cmd /c "docker exec -i vapt360-postgres pg_restore --list < `"$f`"" | Select-String "alembic_version|worker_instances"
cmd /c "docker exec -i vapt360-postgres pg_restore -f /dev/null < `"$f`"" ; "full read exit=$LASTEXITCODE"
```

`cmd /c` with `>` keeps the dump byte-exact. Windows PowerShell 5.1's own `>` would re-encode binary output. Expected result: the listing includes `alembic_version` but not `worker_instances`, and the full read exits 0.

## B. Migration command

```powershell
cd D:\SecureRoot-VAPT360\backend
venv\Scripts\python.exe -m alembic current          # expect a9c3e1f7d2b4 (head is b5d2f8a1c3e7)
venv\Scripts\python.exe -m alembic upgrade head
venv\Scripts\python.exe -m alembic current          # expect b5d2f8a1c3e7 (head)
venv\Scripts\python.exe -m alembic check            # expect "No new upgrade operations detected."
```

## C. Worker image build command

```powershell
cd D:\SecureRoot-VAPT360
docker tag secureroot-vapt360-worker:latest secureroot-vapt360-worker:pre-readiness-20261116   # keep the old image for rollback
docker compose --profile worker build worker
docker image inspect secureroot-vapt360-worker:latest --format "{{.Created}} {{.Size}}"
```

## D. Worker smoke-test command

```powershell
cd D:\SecureRoot-VAPT360
docker compose --profile worker run --rm --no-deps worker python -m app.workers.healthcheck   # expect "missing", exit 1 (no worker in this one-off container)
docker compose --profile worker run --rm --no-deps worker nmap --version
docker compose --profile worker run --rm --no-deps worker python -m app.workers.scan_worker --once   # expect "queue empty"
```

The first line only proves that the module imports inside the image. It must report `missing`, because no worker has written a health file in that one-off container.

## E. Worker startup command

```powershell
cd D:\SecureRoot-VAPT360
docker compose --profile worker up -d --no-deps worker
docker ps --filter name=vapt360-worker --format "{{.Names}} {{.Status}}"
docker inspect vapt360-worker --format "{{.State.Health.Status}}"     # "healthy" within about 60 s
docker logs vapt360-worker --tail 20                                    # "registered", "started"; no secrets are logged
```

## F. Verification and rollback

**Verification, in order:**
1. **Database.** `alembic current` reports `b5d2f8a1c3e7 (head)` and `alembic check` reports no drift. Read-only queries should show:
   - `worker_instances` exists, with its constraints and index;
   - users and projects unchanged (1 admin, 0 projects).
2. **Smoke test** (D). The output is `queue empty`. One `worker_instances` row ends in state `stopped`, with audit events `worker.registered` and `worker.stopped`.
3. **Startup** (E). The container is `healthy`, and its `worker_instances` row is `healthy` with a heartbeat under 30 s old.
4. **API.** Start the host API, then sign in. `GET /api/v1/workers/status` returns `operational`, and the banner shows "Background worker operational."
5. **Offline OpenAPI job.** Synthetic data only, following `docs/worker-operational-readiness.md` §9 step 6. The job goes queued → running → completed, `openapi-checks` findings appear, and the audit chain is complete.
6. **Graceful stop.** `docker stop vapt360-worker` exits within 45 s. The row becomes `stopped` with a `worker.stopped` event (reason `SIGTERM`), and the banner turns to "No background worker is currently available…" within about 60 s. Restart with E.

**Rollback:**

| Situation | Action |
|---|---|
| Worker misbehaves | `docker compose --profile worker stop worker`, then `docker compose --profile worker rm -f worker` (worker only; nothing else is touched). Queued jobs stay queued. A running job is failed by the graceful path or, after a kill, recovered when its lease expires |
| Revert to the old image | `docker tag secureroot-vapt360-worker:pre-readiness-20261116 secureroot-vapt360-worker:latest`. **Do not run the old image against the migrated database alongside new workers.** It ignores `worker_instances` and the ownership predicates, so prefer no worker over the old one |
| Undo the schema | Stop the worker **first**. Then `cd backend` and `venv\Scripts\python.exe -m alembic downgrade a9c3e1f7d2b4`, which drops `worker_instances` only, then `alembic current` to confirm `a9c3e1f7d2b4`. While the table is gone, the new API's `/workers/status` returns 500 |
| Restore the backup (last resort) | `cmd /c "docker exec -i vapt360-postgres pg_restore -U vapt360 -d vapt360 --clean --if-exists --no-owner < D:\VAPT360-db-backups\<file>.dump"`, then `alembic current` |
| PostgreSQL recreated by mistake (`up` without `--no-deps`) | The data is in the named volume `vapt360_postgres_data` and survives recreation. Confirm with `alembic current` and row counts. The recreated container drops the stale `vapt360_internal` network and keeps its port binding |
