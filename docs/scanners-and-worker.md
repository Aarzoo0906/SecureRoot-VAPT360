# Scanners and the scan worker

What each scanner adapter does, how a scan job moves from the queue to
stored findings, and how the worker is isolated, deployed and verified.
Taken from the code as of 2026-11-25. Paths are relative to `backend/`
unless they start with `docs/`, `infra/` or `docker-compose.yml`.

Primary sources: `app/scanners/registry.py` and the adapters,
`app/workers/scan_worker.py`, `execution.py`, `heartbeat.py`,
`cancellation.py`, `healthcheck.py`, `app/services/scan_job_service.py`,
`scope_service.py`, `scan_profile_service.py`, `worker_registry_service.py`,
`report_import_service.py`, `app/db/rls.py`, `app/core/config.py`,
`docker-compose.yml`, migrations `7de083dd1c5c`, `e8f3b0d5c2a4`,
`a1d4c7e2b9f3`, `f9b2d6e4a8c3`. For finding storage after a scan see
[vulnerability-management.md](vulnerability-management.md).

---

## 1. Supported scanners

Registered in `build_default_registry()` (`app/scanners/registry.py`). All
seven are `implemented=True`. Execution modes (`ExecutionMode`):
`subprocess` (allowlisted executable started with an argv list),
`http_api` (the worker calls a local tool API), `import` (nothing is
started on the network).

| Adapter id | Module | Mode | Asset types | What it does | Safety limits (from the adapter) |
| --- | --- | --- | --- | --- | --- |
| `nmap-discovery` (`network/nmap.py`) | network | subprocess | `ip_address`, `network_range`, `domain`, `host` | Host discovery and open TCP ports; optional light service detection. Open ports go to the job's network inventory; only legacy plaintext services (tcp 21, 23, 512, 513, 514) become findings | TCP connect scan only (`-sT`, `-n`); no scripts; ports `top-100`, `top-1000` or a custom list of at most 1024 ports (never `-p-`); timing `-T2` (rate 50) or `-T3` (rate 200); `--max-retries 2`; ranges at most /24 (IPv4) or /120 (IPv6); private/reserved destinations only inside `SCANNER_LAB_NETWORKS`; host names resolved once by the platform (at most 8 addresses) and scanned as IP literals |
| `zap-baseline` (`web/zap_baseline.py`, `zap_client.py`, `zap_results.py`) | web | http_api | `web_application` | Bounded spider plus passive scan in the internal ZAP daemon; no active scan component is called | Spider confined to the approved origin (`subtreeOnly`); depth 1-5 (default 3), children 1-50 (default 10), spider 1-10 min (default 2); POST form submission disabled; at most 2000 alerts (default 500); ZAP >= 2.14; each job in a fresh ZAP session, reset afterwards; one ZAP job at a time (advisory lock); private targets refused unless `ZAP_ALLOW_PRIVATE_TARGETS` or a lab network |
| `nuclei-api` (`api/nuclei.py`, `nuclei_results.py`) | api | subprocess | `api` | Fixed template set `baseline-headers`: `http-missing-security-headers.yaml`, `tech-detect.yaml`, `options-method.yaml` (vendored nuclei-templates v10.5.1, Nuclei 3.11.1 pinned) | No user-chosen templates, tags, headers or flags; `-omit-raw`, `-no-interactsh`, `-disable-unsigned-templates`, `-duc`, `-retries 0`, `-c 1`, `-bulk-size 1`; rate 1-5 req/s (default 2); per-request timeout 1-10 s; at most 500 findings (default 100); run capped at 15 min; refuses to run without `SCANNER_EGRESS_PROXY_URL` and always passes `-proxy`; `tls-baseline` set is disabled; private targets refused unless `SCANNER_ALLOW_PRIVATE_TARGETS` or a lab network |
| `openapi-checks` (`api/openapi_checks.py`) | api | import | `api` | 12 declarative checks over the asset's current imported OpenAPI document (plaintext servers, origin mismatch, missing/undeclared/disabled security, Basic auth, API key in query, OAuth implicit flow, deprecated operations, missing operationId/responses, redacted secrets) | No network access at all; document at most 2 MiB; at most 500 findings; findings describe the document, not the live API. Queued and run by the worker like a scan |
| `mobsf-static` (`mobile/mobsf.py`, `mobsf_client.py`, `mobsf_report.py`) | mobile | http_api | `mobile_application` | Static analysis of the job's uploaded Android APK by the internal MobSF v4.6.4 service | Android only; SHA-256 of the stored APK verified before upload, MobSF's MD5 compared after; only MobSF `v4.6.x` accepted; dynamic analyzer never called; scan deleted from MobSF afterwards (also on failure); one MobSF job at a time (advisory lock); a failed analysis step marks the run `analysis_incomplete` (outcome `partial`); at most 500 findings |
| `greenbone-import` (`imports/greenbone.py`) | network | import | `ip_address`, `network_range`, `domain`, `host` | Parses an uploaded Greenbone/OpenVAS XML report export | Import only, never queued (section 3); strict UTF-8; DOCTYPE/ENTITY refused; at most 5000 results; results for other hosts, excluded ranges or QoD below 70 dropped and counted |
| `mock` (`mock.py`) | web | import | all | Synthetic results for tests | `synthetic=True`; `create_profile` refuses it unless explicitly allowed; ingestion stores nothing from a synthetic result |

Notes:

* Configuration is a closed schema per adapter (`validate_config`).
  Unknown keys and secret-looking keys are refused.
* Per-job timeout: `max_duration_minutes * 60` from the job config
  (`ScannerAdapter.prepare`), further capped by the adapter (Nuclei 15 min,
  Nmap by `EXECUTION_MAX_DURATION_SECONDS`, MobSF per-request
  `MOBSF_REQUEST_TIMEOUT_SECONDS`, default 900).
* Wait for the shared tool: ZAP lock at most 600 s, MobSF lock at most
  1800 s; then the job ends `timed_out`.

---

## 2. Scan profiles

Profiles are seeded by migrations and read-only over HTTP
(`GET /api/v1/scan-profiles`). Only profiles of the four active modules are
listed (`scan_profile_service.list_profiles`).

| Key | Module | Adapter | Seeded config | Migration |
| --- | --- | --- | --- | --- |
| `network-discovery` | network | `nmap-discovery` | `max_duration_minutes 60`, `port_set top-100`, `timing polite`, `host_discovery true`, `service_detection false` | `7de083dd1c5c` |
| `web-passive` | web | `zap-baseline` | `max_duration_minutes 60`, `mode passive`, `max_depth 3`, `follow_redirects true` | `7de083dd1c5c` |
| `api-passive` | api | `nuclei-api` | `max_duration_minutes 60`, `mode passive`, `spec_source asset_attribute`, `max_requests_per_second 5` | `7de083dd1c5c` |
| `api-openapi-checks` | api | `openapi-checks` | `max_duration_minutes 5`, `checks baseline` | `e8f3b0d5c2a4` |
| `mobile-static` | mobile | `mobsf-static` | `max_duration_minutes 60`, `analysis static`, `include_third_party_libraries false` | `7de083dd1c5c` |

Migration `7de083dd1c5c` also seeded `public-cloud-cis-l1` (prowler) and
`private-cloud-cis` (kubescape). Migration `a1d4c7e2b9f3` deletes them, or
disables them where historical jobs still reference them. Their adapters are
no longer registered.

Queueing a job (`scan_profile_service.assert_profile_usable`) refuses a
disabled profile, an asset type the adapter and module do not both support,
an import adapter ("reports are imported, not queued") and an unimplemented
adapter. `config_overrides` are merged onto the profile config and validated
by the adapter.

---

## 3. Greenbone import (no worker)

`POST /api/v1/projects/{project_id}/assets/{asset_id}/imports/greenbone`
(`app/api/routes/imports.py`, `app/services/report_import_service.py`):

* analyst or admin with WRITE on the project; rate-limited
  (`REPORT_IMPORT`);
* `Content-Type` must be `application/xml` or `text/xml` (otherwise 415);
  body read with a cap of `IMPORT_MAX_BYTES` (default and maximum 10 MiB);
* synchronous in the API process: the project is locked, the asset must be
  in the project and of a supported type, and
  `scope_service.validate_asset_for_scan(asset, network)` must pass, exactly
  as for a scan (otherwise 409 `Scan not authorized (<reason>)`);
* the report is parsed in-process; nothing is executed or fetched; the file
  is not stored (its SHA-256 and size are kept in the job config);
* one transaction creates a `completed` ScanJob with `profile_id` NULL (so it
  can never be claimed or rerun), ingests through
  `finding_service.ingest_result`, and records `scan_job.imported` and
  `findings.ingested`; outcome `partial` when anything was dropped, skipped
  or failed, else `succeeded`;
* a parser error gives 422 `report rejected: ...`.

---

## 4. Job lifecycle

### 4.1 Statuses

`ScanStatus`: `queued`, `running`, `completed`, `failed`, `cancelled`.
Allowed moves (`scan_job_service.TRANSITIONS`):

| From | To |
| --- | --- |
| `queued` | `running`, `cancelled`, `failed` |
| `running` | `completed`, `failed`, `cancelled` |
| `completed`, `failed`, `cancelled` | none (terminal) |

### 4.2 Outcomes

`scan_jobs.outcome` (`JOB_OUTCOMES` in `app/models/scan_job.py`):
`succeeded`, `partial`, `timed_out`, `interrupted`, `cancelled`,
`target_unreachable`, `scope_rejected`, `execution_failed`,
`adapter_unavailable`, `invalid_configuration`, `unsupported_target`,
`parsing_failed`, `invalid_output`, `unsupported_version`, `lease_expired`,
`worker_restarted`, `worker_error`, `ingestion_failed`.

`partial` means `completed` with one of: `output_truncated`,
`results_truncated`, `alerts_truncated`, `analysis_incomplete`, or the
ingestion cap of 500 findings reached (`partial_result_reasons`).

### 4.3 From request to result

1. **Create** (`POST /projects/{id}/scan-jobs`, analyst/admin, WRITE on the
   project, rate-limited). Under a project row lock: asset in project,
   profile usable, config validated, APK required for `mobsf-static`,
   `validate_asset_for_scan` passes. The job is inserted `queued` with the
   authorization id and scope approval id of that decision, then submitted
   to the queue (`QUEUE_BACKEND=database`) and `scan_job.queued` is
   recorded. A queue submission failure marks the job `failed` (503).
2. **Claim** (`claim_next_job`): the oldest `queued` row by `queued_at`,
   selected with `FOR UPDATE SKIP LOCKED LIMIT 1`, moved to `running` with
   `worker_id`, `heartbeat_at` and `lease_expires_at = now + lease`.
   Concurrent workers skip each other's rows. `scan_job.claimed`.
3. **Revalidate** (`_revalidate`), under the project lock:
   * asset still in the project;
   * `validate_asset_for_scan` passes now;
   * the decision names the **same** authorization and approval as at
     queue time, otherwise `authorization.mismatch` (outcome
     `scope_rejected`, "re-queue the job");
   * for host-name targets in a project with address exclusions, the name is
     resolved now and every address must lie outside the excluded ranges;
     unresolvable fails closed (`exclusion_check_unresolved`). The checked
     addresses are pinned for Nmap;
   * profile still exists, enabled, same adapter; adapter registered and
     implemented.
   Success: `authorization.revalidated`. Failure: `authorization.revalidation`
   (outcome `scope_rejected`) or `scan_job.failed`.
4. **Cancellation check** before start (section 6).
5. **Execute**: `execution.started`; `adapter.run()` under a `CancelToken`
   while a `LeaseKeeper` renews the lease.
6. **Record** (`_record_result`): lease renewed once more, then the job row is
   locked with the full ownership predicate (`lock_owned_job`).
   * succeeded: `ingest_result` in the same transaction ->
     `findings.ingested` -> job `completed` (outcome `succeeded` or
     `partial`) -> `execution.completed`;
   * user cancel while running: `cancelled`, `scan_job.cancelled`;
   * worker shutdown: `failed`, outcome `interrupted`, `execution.interrupted`;
   * timeout: `failed`, outcome `timed_out`, `execution.timed_out`;
   * other adapter error: `failed`, outcome = the adapter status, `execution.failed`.
7. Any unexpected exception in the worker: `failed`, outcome `worker_error`,
   `worker.crashed`.

Authorization rules applied by `validate_asset_for_scan`
(`scope_service.evaluate_asset`): explicit exclusions win; address-range
exclusions win; the authorization must be active and inside its validity
window; a current (not invalidated) scope approval must list the asset as
included **with the same target**; the module must support the asset type.
Any change to an authorization, its scope entries or (K10, 2026-11-23,
`app/services/asset_service.py`) the target of an asset that appears in any
authorization's scope invalidates the current approval
(`authorization.approval_invalidated`); queued jobs then fail revalidation
until the scope is re-approved and the job is re-queued.

---

## 5. Leases, heartbeats and recovery

### 5.1 Settings

| Setting | Default in `app/core/config.py` | Default in `docker-compose.yml` (worker) | Rule |
| --- | --- | --- | --- |
| `WORKER_LEASE_SECONDS` | 900 (60-28800) | `${WORKER_LEASE_SECONDS:-900}` | heartbeat must be at most half the lease (checked at start) |
| `WORKER_POLL_INTERVAL_SECONDS` | 5.0 (0.5-300) | `${WORKER_POLL_INTERVAL_SECONDS:-5}` | sleep when the queue is empty |
| `WORKER_HEARTBEAT_SECONDS` | 30 (5-600) | `${WORKER_HEARTBEAT_SECONDS:-30}` | lease renewal and liveness beat interval |
| `WORKER_STALE_SECONDS` | 90 (15-3600) | `${WORKER_STALE_SECONDS:-90}` | must exceed two heartbeat intervals (checked at start) |
| `WORKER_MAX_CONCURRENCY` | 1 | not set | declared in settings but not read by the worker code; `ScanWorker` claims and processes one job at a time |
| `EXECUTION_MAX_DURATION_SECONDS` | 3600 | `3600` | subprocess ceiling |
| `EXECUTION_GRACE_SECONDS` | 10 | `10` | TERM-to-KILL grace |

### 5.2 Job lease

* `LeaseKeeper` (`heartbeat.py`) renews every `WORKER_HEARTBEAT_SECONDS` on
  its own thread and session, through `renew_lease`: one `UPDATE ... WHERE
  status='running' AND worker_id=:me AND lease_expires_at > now`. Zero rows
  means ownership is lost: the keeper sets `lost` and stops. An expired
  lease is lost even if nobody has recovered the job yet.
* The keeper runs through execution, ingestion and completion. If ownership
  is lost at any point before the commit, everything is rolled back and only
  `worker.lease_lost` is recorded.
* Every worker status write (`finish_owned_job`, `lock_owned_job`) repeats
  the ownership predicate, so two workers can never both finish a job.

### 5.3 Worker liveness (`worker_instances`)

* On start: register (`starting`), then expired-lease recovery, then stale
  worker detection, then `healthy`, heartbeat thread started, health file
  written. `worker.registered`.
* A worker id with a fresh heartbeat cannot be registered twice
  (`WorkerIdInUse`, exit code 2). Taking over a stopped or stale id fails that
  id's remaining `running` jobs with outcome `worker_restarted`
  (`worker.recovery`).
* Each beat updates `last_heartbeat_at` and rewrites the health file
  (`/tmp/vapt360-worker.health` in compose). If the registration was taken
  over, the worker shuts down.
* Stale detection (`mark_stale_workers`, at start and then every
  `WORKER_STALE_SECONDS`): active rows with a heartbeat older than
  `WORKER_STALE_SECONDS` are set `stale` (`worker.stale_detected`).
* `GET /api/v1/workers/status`: `operational`, `stale` or `unavailable`,
  with counts; the per-worker list only for `super_admin`.
* Container healthcheck: `python -m app.workers.healthcheck` passes when the
  health file says `starting`, `healthy` or `shutting_down` and is younger
  than `WORKER_STALE_SECONDS`.

### 5.4 Expired-lease recovery

`recover_expired_jobs` runs at start and before every claim attempt: up to
50 `running` jobs whose lease has expired (`FOR UPDATE SKIP LOCKED`) are set
`failed`, outcome `lease_expired`, message "worker lease expired; execution
outcome unknown", audit `worker.recovery` in the job's organisation. They
are **never retried automatically**; an operator re-queues (rerun) after
checking why the worker stopped.

---

## 6. Cancellation, shutdown and timeouts

* **User cancel** (`POST /scan-jobs/{id}/cancel`): admins any job, analysts
  only jobs they requested (403 otherwise). `queued` -> `cancelled` at once.
  `running` -> `cancel_requested_at` is set (`scan_job.cancel_requested`); the
  owning worker checks it with every lease renewal and cancels the token.
  If the request is seen before execution starts, the job is cancelled with
  nothing executed. Finished jobs: 409. Nothing from a cancelled run is
  ingested.
* **Shutdown** (SIGTERM/SIGINT): stop claiming, cancel the running
  scanner, fail the job (`interrupted`) while still owning it, then
  `shutting_down` -> `stopped` (`worker.stopped`). Compose gives
  `stop_grace_period: 45s`.
* **Subprocess stop** (`execution.py`): the child runs in its own process
  group; on timeout or cancellation the whole tree gets TERM, then KILL after
  `EXECUTION_GRACE_SECONDS`; leftover group members are killed after a
  normal exit. A cancelled run raises `ExecutionInterrupted` and returns no
  output.
* ZAP and MobSF poll the token in their wait loops and lock waits.

---

## 7. Audit events written by the scan path

| Event | Where |
| --- | --- |
| `scan_job.queued` | `scan_job_service._submit` |
| `scan_job.claimed` | worker, after claim |
| `authorization.revalidated` | worker, revalidation passed |
| `authorization.revalidation`, `authorization.mismatch` | worker, revalidation failed (audit outcome `denied`) |
| `scan_job.failed` | worker, profile or adapter unusable |
| `execution.started` | worker, before `adapter.run()` |
| `findings.ingested` | worker, after ingestion |
| `findings.ingestion_failed` | worker, ingestion raised |
| `execution.completed` | worker, job completed |
| `execution.failed`, `execution.timed_out`, `execution.interrupted` | worker, adapter did not succeed |
| `scan_job.cancel_requested`, `scan_job.cancelled` | API / worker |
| `worker.crashed`, `worker.lease_lost`, `worker.recovery` | worker |
| `worker.registered`, `worker.stale_detected`, `worker.stopped` | registry / worker |
| `scan_job.imported` | Greenbone import |
| `authorization.approval_invalidated` | asset target change (K10) |

Each completed job in the 2026-11-23 live run had the chain queued ->
claimed -> authorization.revalidated -> execution.started ->
findings.ingested -> execution.completed
(`docs/phase1-completion-report.md`, R5 and R8).

---

## 8. The worker under PostgreSQL row-level security

`app/db/rls.py`, migration `f9b2d6e4a8c3`:

* Compose sets `DB_SESSION_ROLE: vapt360_worker`. Every transaction begins
  with `SET LOCAL ROLE vapt360_worker` and the transaction-local settings
  `app.org_id` and `app.scope`. The role has `NOBYPASSRLS`.
* **Queue phase, scope `worker`.** Policies for this role and scope only:
  `SELECT` and `UPDATE` on `scan_jobs` of any organisation (claim, lease
  renewal, cancel check, recovery) and `INSERT` of audit events with
  `organization_id IS NULL`. Nothing else is visible. Liveness, lease
  renewal and cancel checks use their own sessions in this scope
  (`rls.worker_session`).
* **Job phase, scope `tenant`.** After a claim the worker resolves the job's
  organisation with `scan_job_organization(job)` (SECURITY DEFINER, returns
  one UUID, EXECUTE granted only to `vapt360_worker`) and switches the
  session to that organisation. The normal tenant isolation policies apply.
  After the job the session returns to scope `worker`.
* **Worker-side loaders** open their own session and must read in the job's
  organisation: `mobile_artifact_service.load_artifact_bytes` (APK) and
  `openapi_checks.load_current_document` (OpenAPI document) call
  `rls.preset_context(..., organization_id=rls.current_job_org(), scope="tenant")`.
  The OpenAPI loader lacked this until 2026-11-23 and failed with
  `adapter_unavailable` under the worker role (commit `183c6a9`; test
  `tests/test_rls.py::test_worker_side_loaders_read_in_the_current_job_organisation`).
* The worker role loses EXECUTE on `platform_org_stats()`.
* The worker does not use `access_service`; execution is authorized by the
  authorization and approval recorded on the job and re-checked at run time.

---

### 8.1 Database privileges of the worker (2026-11-26)

Migration `f1b3d5e7a9c2` reduced `vapt360_worker` to the tables and operations
its code uses (listed in `docs/security.md`, "Least privilege"). It can no
longer read or write user, invitation, session-token, organisation, client,
membership, report or comment tables. `tests/test_database_least_privilege.py`
runs the real worker pipeline (claim, lease, scope re-check, Nmap result
ingestion, audit, completion) under this role. A future worker feature that
needs another table must grant it in its own migration.

## 9. Security restrictions

Container and network (`docker-compose.yml`):

* worker: user `vapt`, read-only root, tmpfs `/tmp` 256 MB, `cap_drop: ALL`,
  `no-new-privileges`, `pids_limit 256`, memory `${WORKER_MEMORY_LIMIT:-1g}`,
  CPU `${WORKER_CPU_LIMIT:-1.0}`, `init: true`;
* worker networks `db`, `zap_control`, `egress_control`, `mobsf_control`,
  `scanner_lab`, all `internal: true`: no route to the internet;
* the worker gets an explicit environment list, not the API's env file; it
  is not given `JWT_SECRET_KEY`;
* only `egress-proxy` joins `scanner_egress`. Squid policy
  (`infra/egress-proxy/squid.conf`): ports 80/443 to public addresses,
  private and reserved ranges denied after the proxy resolves the name,
  plus one lab rule: destination `10.250.250.0/24` port 80, and every
  request *from* the lab subnet denied. Scanners use the alias
  `egress-proxy-control`, which exists only on `egress_control`;
* ZAP: on `zap_control` and `egress_control` only, all traffic through the
  proxy, no published port;
* MobSF: on `mobsf_control` only, no egress, no published port, API-only;
* PostgreSQL publishes only on `127.0.0.1`.

Application controls:

* `SCANNER_ALLOW_PRIVATE_TARGETS` (Nuclei) and `ZAP_ALLOW_PRIVATE_TARGETS`
  (ZAP) default `false` and are operator settings only. Compose fixes
  `SCANNER_ALLOW_PRIVATE_TARGETS: "false"`. Private lab addresses are
  reachable only when listed in `SCANNER_LAB_NETWORKS` (empty by default;
  loopback, link-local, multicast and unspecified ranges cannot be listed,
  `app/core/netpolicy.py`).
* `SCANNER_EXECUTABLES`: `name=/abs/path;...`, empty by default (nothing can
  start). Compose default `nmap=/usr/bin/nmap;nuclei=/usr/local/bin/nuclei`.
  Executables are resolved by name only; paths never come from callers.
* `execution.py`: `shell=False`; at most 128 argv tokens of at most 1024
  characters, no shell metacharacters; stdout/stderr bounded (5 MiB / 1 MiB
  defaults) and redacted; stdin `/dev/null`; private temporary working
  directory. The child environment is built from scratch: `PATH`, `LANG`,
  `HOME`, `TMPDIR`, `TEMP`, `TMP` (plus `SYSTEMROOT` on Windows); the only
  additions an adapter may pass are `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`,
  without credentials.
* ZAP and MobSF API keys are read from mounted secret files
  (`ZAP_API_KEY_FILE`, `MOBSF_API_KEY_FILE` -> `/run/secrets/...`); a key must
  be at least 32 characters and not a placeholder. Host-side secret files
  are outside the repository (`ZAP_API_KEY_HOST_FILE`,
  `MOBSF_API_KEY_HOST_FILE`).
* One ZAP job and one MobSF job at a time across all workers: session-level
  PostgreSQL advisory locks (`ZAP_LOCK_KEY = 0x5A415000`,
  `MOBSF_LOCK_KEY = 0x4D4F4246`) held on a dedicated connection; released if
  the worker dies.
* Capacity: the development host has 8 GB of RAM in total
  (`docs/infrastructure-recovery-20261119.md`). One worker processes one
  job at a time, and the 2026-11-23 live verification ran the scanners one
  after another. Run scans sequentially on this machine and do not start a
  second worker.

---

## 10. Worker image build and deployment

Read [worker-deployment-preflight.md](worker-deployment-preflight.md) first.
Every Compose command for the worker must use `--no-deps`; without it Compose
processes `depends_on: postgres` and may recreate PostgreSQL.

1. Check that nothing is `queued` or `running`.
2. Tag the current image for rollback, for example
   `docker tag secureroot-vapt360-worker:latest secureroot-vapt360-worker:pre-<change>-<date>`.
3. Offline rebuild (code only, from the repository root):

   ```
   docker buildx build --network none --pull=false -f infra/offline-refresh/Dockerfile.worker -t secureroot-vapt360-worker:latest backend
   ```

   `infra/offline-refresh/Dockerfile.worker` starts `FROM
   secureroot-vapt360-worker:pre-day2-20261117` (that local image must
   exist), replaces `app/`, `alembic/` and `alembic.ini`, sets the label
   `org.secureroot.vapt360.keyfile-support=1` and runs as `vapt`.
   Dependencies (Python packages, Nmap, Nuclei, templates) come from the
   base image unchanged.
4. Verify without starting a container:

   ```
   python infra/offline-refresh/verify_worker_image.py
   ```

   It exports the image and checks that every file under `backend/app`
   matches by SHA-256, key markers, the label, no secret-looking environment
   values, and user `vapt`. Exit 0 only if every check passes.
5. Start or recreate **only** the worker:

   ```
   docker compose --profile worker up -d --no-deps worker
   ```

6. Confirm: container healthy, a `worker.registered` event, and
   `GET /api/v1/workers/status` returns `operational`.
7. Rollback: tag the saved image back to `secureroot-vapt360-worker:latest`
   and repeat step 5.

The compose `build:` section points at `backend/Dockerfile.worker`; the
offline procedure above is the one used for the recorded deployments
(`docs/phase1-completion-report.md`, R8).

---

## 11. Live verification evidence

State as recorded on **2026-11-23**
(`docs/phase1-completion-report.md`, sections R5 and R8). All runs were
against the isolated lab targets only (`scanner_lab`, `10.250.250.0/24`),
one at a time, by the worker running as `vapt360_worker` under RLS.

| Scanner (profile) | Job | Result | Findings |
| --- | --- | --- | --- |
| Nmap (`network-discovery`) | `22610d0f` | succeeded | 2 |
| ZAP (`web-passive`) | `685bbee2` | succeeded | 34 |
| Nuclei (`api-passive`) | `cf2c49f8` | succeeded | 11 |
| OpenAPI (`api-openapi-checks`) | `1793c286` | succeeded after the loader fix was deployed (the earlier R5 attempt, before the fix, failed with `adapter_unavailable`) | 8 |
| MobSF (`mobile-static`) | `b08aa97c` | succeeded; K11 labels (`high`, `warning`, `info`, `low`) verified | 10 |
| Greenbone import | none | not run live; covered by `tests/test_report_imports.py` and the scope tests only | n/a |

The job ids are recorded in the verification log
`D:\VAPT360-recovery-20261123\logs\scan_verify.txt` and
`scan_verify_openapi.txt` (recovery evidence kept outside the repository);
`docs/phase1-completion-report.md` (R5, R8) records the same results and counts. Re-detections attached to existing findings (organisation
A's findings stayed at 65 while occurrences rose).

A single successful lab run per scanner shows the path works end to end in
that environment. It does not prove behaviour on real targets, large
outputs, truncation, timeouts, concurrent workers or other edge cases; those
rest on the automated tests.
