# Scanner, Worker and Infrastructure Operational Audit

**Date:** 2026-11-16 · **Type:** read-only audit · **Baseline:** `main` @ `5c5dc7c` plus uncommitted Day 21–28 work · **Development DB:** `a9c3e1f7d2b4`

**Evidence tags:**
- **[S]** source read
- **[R]** runtime state read without change (`docker ps/inspect`, read-only SQL)
- **[D]** stated in earlier project documentation, not re-verified here
- **[I]** inferred from source and tool behaviour, not runtime-verified

**How the audit stayed read-only:**
- No container was started, stopped or recreated. No worker or scanner ran, and no target was contacted.
- One read-only SQL transaction read scan-profile flags and scan-job counts on the development database.
- Settings were reported as set or unset only; no values were read out.
- This report is the only file written.

---

## 1. Executive summary

**Bottom line:** none of the real scanners (Nmap, ZAP, Nuclei) has run end-to-end in VAPT360 against a real target, and none can today.

| Area | State |
|---|---|
| Adapter, worker and ingestion code | Mature and well tested **in-process with fakes**: claim, lease, revalidation, bounded subprocess execution, normalization, transactional ingestion, audit |
| Real scanner execution | **Never performed** for Nmap, ZAP or Nuclei against any target [D, S]. Unit and E2E tests use stand-ins |
| Worker deployment | **No worker is running** [R]. The only worker image (`secureroot-vapt360-worker`, built 2026-11-05) **predates** Days 21–28 [R]. It lacks the `openapi-checks` adapter and the D28-1 process-tree fix, so it must be rebuilt |
| Nmap | **Cannot reach any target** under Compose: every worker network is `internal`, with no route and no DNS [S, D]. It also has **no private-address guard**, and an unreachable target probably **completes as "clean"** (§4) |
| ZAP | The daemon is up and healthy behind the egress proxy [R]. Adapter state is **not isolated between jobs** (global options, global passive queue, alerts selected and deleted by origin). No lab target is reachable, because the proxy denies every private destination |
| Nuclei | Pinned binary and checksum, vetted signed templates, fixed argv, proxy enforced [S]. **Never run against a target.** TLS templates disabled (correct) |
| MobSF | Lab-validated in isolation only. **No VAPT360 integration exists:** no upload, storage, Compose service, adapter, `python-multipart` or UI. Only a planned registry entry and a severity map |
| Frontend | Truthful about *implemented* versus *planned* adapters. It **cannot tell** whether a worker exists or a scanner is reachable: "Integrated" shows even though nothing can execute |

**The three most important blockers:**
1. There is no deployable, current worker, and the UI gives no signal when jobs can never run.
2. Nmap has no safe network path or private-target guard, and reports false "clean" results.
3. There is no authorized lab-target network on which ZAP, Nuclei or Nmap could be verified without the public internet.

**Recommended first task:** the worker operational baseline (§10, step 1).

---

## 2. Existing infrastructure architecture

```
 host (API, frontend, tests)
   └─ 0.0.0.0:5433 ──► vapt360-postgres ── nets: default(bridge), vapt360_db(internal), vapt360_internal(bridge, stale)
                              ▲
                     vapt360_db (internal)
                              │
  [vapt360-worker: profile "worker", NOT RUNNING]── vapt360_zap_control (internal) ──► vapt360-zap (running, healthy)
                              │                                                     │
                     vapt360_egress_control (internal) ◄────────────────────────────┘
                              │
                     vapt360-egress-proxy (Squid, running, healthy) ── vapt360_scanner_egress (bridge) ──► internet :80/:443 public only
```

| Service | Configured | Buildable | Running [R] | Health [R] | Network assumptions | Security notes | Missing |
|---|---|---|---|---|---|---|---|
| `postgres` (`postgres:16-alpine`) | yes | n/a (pulled) | Up 3 days | healthy | `default` to publish the port; `db` for the worker | **Published on `0.0.0.0:5433`**, reachable from the LAN (§9 H5). Also attached to a **stale non-internal `vapt360_internal`** network that Compose no longer defines. Root fs writable, no memory or CPU limits | Bind to `127.0.0.1`; drop the stale network; limits |
| `worker` (`Dockerfile.worker`) | yes, profile `worker` | yes, with internet (apt, PyPI, GitHub Nuclei release, checksum-verified) | **not created** | none defined | `db`, `zap_control`, `egress_control`, all `internal` | Strong: non-root `vapt`, read-only root, `cap_drop ALL`, `no-new-privileges`, pids 256, 1 GiB, 1 CPU; no JWT secret. **Image stale** (built 2026-11-05) | Healthcheck; `init: true`; `stop_grace_period`; liveness reporting |
| `zap` (`ghcr.io/zaproxy/zaproxy:stable`) | yes, profile `zap` | pulled | Up 3 days | healthy | `zap_control`, `egress_control`; outbound via `egress-proxy` | read-only, `cap_drop ALL`, 1.5 GiB, API key required (set [R]), `-silent`. **Tag `stable`, not digest-pinned** (running `sha256:9624669d…`, ZAP 2.17.0 [D]). `api.addrs` = `.*` (any source on its two internal networks) | Digest pin; per-job session handling (§5) |
| `egress-proxy` (Squid on `python:3.12-slim`) | yes, profiles `egress`/`zap`/`worker` | built (2026-11-05) | Up 3 days | healthy | sole member of `scanner_egress` | Default-deny; ports 80/443; all private, reserved, link-local and IPv6 special ranges and internal suffixes denied; no Via/XFF; non-root; read-only. A DNS-rebinding race is documented as residual [D] | A lab-only policy variant (§13) |
| MobSF | **no** | n/a | not running (lab container removed) | — | lab used `--network none` | Image `opensecurity/mobile-security-framework-mobsf@sha256:cf1465a3…` present locally [R] | Everything (§7) |

**Image pinning:**
- Nuclei: version and SHA-256 pinned.
- Templates: SHA-256 manifest, checked at build.
- `python:3.12-slim`: **tag only**.
- `nmap`: Debian package, **unpinned** (7.95 at last build).
- ZAP: **tag only**.
- Python requirements: 55 lines, all `==`-pinned.

**Restart policies:** `unless-stopped` everywhere. For the worker this restarts a crash loop, which is acceptable.

---

## 3. Worker lifecycle findings

Traced in `app/workers/scan_worker.py`, `heartbeat.py`, `execution.py`, `app/services/scan_job_service.py`, `queue.py`, `finding_service.py` and `app/scanners/base.py`.

| Stage | Implementation | Assessment |
|---|---|---|
| Queue | `scan_jobs` row is the system of record; `DatabaseQueue.submit` returns `db:<id>` once | Good. Redis/RQ is refused at startup |
| Claim | `SELECT … FOR UPDATE SKIP LOCKED LIMIT 1`, then `transition(RUNNING)` with lease and heartbeat, committed (`scan_job_service.py:220`) | Correct; no double claim |
| Authorization | `_revalidate`: project row lock; asset still in project; `validate_asset_for_scan`; decision must match the queued authorization **and** approval ids; profile enabled and unchanged; adapter registered and implemented | Strong. Membership deliberately not consulted (Day 28) |
| Adapter selection | Registry by `job.scanner`; planned adapters refused | Good |
| Invocation | `ScannerAdapter.run`: prepare → execute → parse; `AdapterError` becomes a typed result; programming errors propagate and are caught by `process_job` as `worker.crashed` | Good |
| Heartbeat | `LeaseKeeper` thread, own session, ownership-checked `UPDATE … WHERE status='running' AND worker_id=:me` | Good |
| Timeout | `ProcessRunner`: wall-clock timeout, then process-group terminate, grace, kill; Windows `taskkill /T` (D28-1); ZAP has a deadline loop | Good |
| Cancellation | **Queued only** (`cancel_scan_job`). A running job cannot be cancelled; the scanner process is never signalled | Gap (H4) |
| Result collection | Bounded stdout (5 MiB) and stderr; output redacted (`redact_text`) | Good |
| Normalization / ingestion | `ingest_result` upserts on `(asset, fingerprint)`, one occurrence per job, cap `MAX_FINDINGS_PER_JOB`, wrong asset or scanner skipped; same transaction as COMPLETED | Good, but see M3 and M5 |
| Audit | claimed, revalidated, execution.started/completed/failed/timed_out, findings.ingested, worker.recovery, worker.lease_lost | Complete |
| Recovery | `recover_stale_jobs`: RUNNING with expired lease becomes FAILED (never retried) | Correct, but **runs only inside a live worker loop** |

**Risk analysis:**

| Risk | Can it happen? | Detail |
|---|---|---|
| Jobs stuck in **queued** | **Yes, today** | No worker runs, and queued jobs have no TTL. The UI says "a worker will claim it" (`JobDetailDrawer.tsx:95`). Nothing reports worker absence |
| Jobs stuck in **running** | Yes | If the worker dies (or receives `docker stop` with a 10 s grace) mid-scan, the job stays RUNNING until the lease expires (900 s) **and** another worker loop runs recovery. The SIGTERM handler sets `_stop`, which is checked only between jobs |
| Duplicate scans | No | SKIP LOCKED claim plus ownership-checked renewal. No automatic retries, so no duplicates |
| Expired leases | Bounded | A DB outage longer than the lease lets recovery fail the job while the scanner continues; the result is then discarded (`worker.lease_lost`). `LeaseKeeper.unhealthy` is set but **never consumed** (M4) |
| Zombie processes | Low | The group is reaped after every run (`_reap_group`). The container has no `init`, so Python is PID 1; orphan grandchildren are unlikely with these tools (L3) |
| Lost findings | Partial | Ingestion is transactional (all or nothing). But Nuclei truncated output, ZAP `max_alerts` truncation and `over_cap` skips still produce **COMPLETED**, flagged only in metadata (M5) |
| Incorrect completion | Possible | (a) Nmap unreachable or unresolvable target probably completes with 0 hosts (§4, C2). (b) `transition()` commits internally, so the `keeper.lost` check after completion (`scan_worker.py:290`) cannot roll back. The status write is not conditioned on `worker_id` (M3, low probability because the lease was just renewed) |
| Secrets in errors / logs | Low | stdout and stderr redacted; ZAP key registered with redaction; `sanitize_error` (D27-1); worker has no JWT secret. `ZapClient` uses `urllib`, which honours `HTTP(S)_PROXY` environment variables on a host run (L-level) |

**Other notes:**
- After ingestion fails, `keeper.stop()` can wait up to `2×interval+1` s (61 s by default) if the keeper's renewal is blocked on the job row lock held by the main session (L1).
- The `scan_worker.py` module docstring ("the only implemented adapter is the synthetic mock") and the unused `TERMINAL_FOR_STATUS` are stale (L4).

---

## 4. Nmap findings (`app/scanners/network/nmap.py`, `nmap_xml.py`)

| Check | Result |
|---|---|
| Executable | `SCANNER_EXECUTABLES` allowlist, `nmap=/usr/bin/nmap` in Compose only; empty on host and in tests (unset [R]), so `adapter_unavailable` there |
| Arguments | Fixed builder: `-sT -n -T2/-T3 --max-rate 50/200 [-Pn] (--top-ports 100/1000 or -p ≤1024 ports) [-sV --version-intensity 2] --host-timeout --max-retries 2 -oX - <target>`. No scripts, no raw sockets, no `-p-` |
| Argv safety | `validate_arguments`: no shell metacharacters; `shell=False`; minimal environment |
| Target validation | IP, range (≤ /24 IPv4, ≤ /120 IPv6), or single hostname; scope and authorization enforced upstream |
| Timeout | `--host-timeout` from profile, plus runner wall clock (≤ `EXECUTION_MAX_DURATION_SECONDS`) |
| XML parsing | Size cap, entity declarations refused, host and port ceilings, truncation leads to failure. Good |
| **Network path** | **None.** The worker joins only `internal` networks; there is no route or DNS for external names [S, D: README §Verified matrix]. Nmap cannot use the HTTP proxy. **Nmap is not executable against any real target in the Compose deployment** |
| **Private-target guard** | **Missing.** ZAP and Nuclei refuse non-global addresses; Nmap does not. In the worker container the reachable hosts are exactly PostgreSQL, ZAP and the proxy (172.x). An approved private IP or range would scan VAPT360's own infrastructure. A hostname is resolved by Nmap itself, which allows **DNS rebinding** to internal addresses. Authorization-gated, but a missing defence layer (H1) |
| **False "clean"** [I] | Nmap exits 0 when a hostname fails to resolve ("Failed to resolve") or all hosts are down. The parser accepts 0 hosts, so the job **completes with 0 findings**. Nothing distinguishes "nothing open" from "never reached" |
| Inventory persistence | **Not persisted.** `NetworkInventory` (hosts, ports, services) is reduced to counts (`hosts_total/up/down`, `open_ports`, `services_identified`) in `execution.completed` audit metadata. Only five rule ports (21, 23, 512–514) become tentative findings. The UI says so (`NetworkExecutionSummary.tsx:43`). There is no inventory table |
| Error handling | Non-zero exit becomes `execution_failed` with the redacted first stderr line; timeout becomes `timed_out`; truncation becomes a parse failure |

---

## 5. ZAP findings (`app/scanners/web/zap_baseline.py`, `zap_client.py`, `zap_results.py`)

| Check | Result |
|---|---|
| Daemon availability | Running and healthy [R]. The worker reaches it at `http://zap:8080` over `zap_control`. Host and tests: `ZAP_API_URL`/`KEY` unset [R], so `adapter_unavailable` |
| API connectivity | GET-only JSON client; key in header; 30 s timeout; 10 MiB response cap; component allowlist (`core, context, spider, pscan, alert`); `ascan`, `script` and others forbidden |
| Proxy routing | ZAP's outbound traffic is set to `egress-proxy:3128`. ZAP has no other route. Squid enforces public-only 80/443 on the **resolved** IP |
| Context | `vapt360-<job>` context, origin-anchored include regex; spider `subtreeOnly` |
| Target validation | http(s) URL; private IPs and internal names refused unless `ZAP_ALLOW_PRIVATE_TARGETS`. Squid still denies them, so that switch **cannot** enable a lab target (the README troubleshooting text implies it can; L2) |
| Spider limits | depth ≤ 5, children ≤ 50, ≤ 10 min; AJAX spider disabled; daemon-level `spider.maxDuration=10`, `maxDepth=5` |
| Passive completion | waits for `pscan/recordsToScan == 0` until the deadline |
| Alert collection | `alert/view/alerts?baseurl=<origin>&count=max+1`; out-of-scope, false-positive and duplicate alerts dropped by the parser |
| Cleanup | best effort: `deleteAlerts(baseurl)`, `removeContext` |

**Weaknesses:**
- **Shared daemon state (H2).** Spider options are set **globally**. `recordsToScan` is **global**, so another job's traffic delays this one. Alerts are selected and deleted **by origin**, not by job: two jobs on the same origin, or leftovers from a failed cleanup, mix or delete each other's alerts. There is no `core/action/newSession`, so the site tree and history accumulate across jobs. Alerts are not tied to this job's spider message ids, which is the same freshness class of problem as the MobSF cache.
- **Concurrency:** nothing serializes ZAP jobs across workers.
- **No lab path** (H3): every private destination is denied by the proxy.
- **Network isolation:** no host-gateway weakness was found. ZAP has no published port, no `extra_hosts`, and is not on `db` or `scanner_egress`. Squid denies `host.docker.internal`, `gateway.docker.internal`, metadata and RFC 1918 addresses [D, 45-check matrix]. The proxy can reach the ZAP API on `egress_control`, but Squid refuses private destinations, so a scanned site cannot pivot through it.
- **Not runtime-verified:** the spider and passive scan have never run against a target from VAPT360.

---

## 6. Nuclei findings (`app/scanners/api/nuclei.py`, `nuclei_results.py`)

| Check | Result |
|---|---|
| Binary | v3.11.1, SHA-256-verified at build, `/usr/local/bin/nuclei`, allowlisted. **Not on the host** |
| Templates | nuclei-templates v10.5.1, 7 vendored files, manifest checked at build, read-only, `-disable-unsigned-templates` |
| Enabled | `baseline-headers`: missing-security-headers, tech-detect, options-method (3 GET/OPTIONS requests) |
| Disabled | `tls-baseline` (4 `ssl/*` templates): Nuclei's `ssl` protocol ignores `-proxy`, so it would return a false "clean". **Correctly kept disabled** |
| Proxy | fail-closed: refuses to run without `SCANNER_EGRESS_PROXY_URL`, always emits `-proxy` |
| Argv | fixed; only rate and timeout vary, within bounds; `FORBIDDEN_FLAGS` asserted absent; no interactsh, no update check, `-omit-raw` |
| Target | `api` assets only, via `approved_target_url`; private hosts refused unless `SCANNER_ALLOW_PRIVATE_TARGETS` (and Squid refuses anyway) |
| Output parsing | JSONL with off-origin filtering, dedup and `max_findings`; truncation flagged (`results_truncated`) **but the job still completes** (M5) |
| Timeout | hard ceiling of 15 min plus runner timeout |
| Ingestion | standard path |

**Not verified:** a run against a real target, and real JSONL output from the pinned binary through Squid. Earlier reports verified flag behaviour with the binary [D].

**Coverage gaps:**
- Nuclei is not offered for `web_application` assets.
- There is no TLS assessment anywhere in the platform (M8).

---

## 7. MobSF findings

**Present:**
- planned registry entry `mobsf-static` (refused at queue time)
- seeded `mobile-static` profile (enabled in DB, refused by `assert_profile_usable`)
- severity map (`severity.py:32`) and report label
- `AssetType.MOBILE_APPLICATION` / `ScanModule.MOBILE`
- frontend placeholder page
- three lab documents with decisions D0–D17
- pinned image present locally [R]

| # | Capability | State | Required design (from lab decisions) |
|---|---|---|---|
| 1 | Secure APK upload | **Not implemented**; `python-multipart` not installed [R] | streamed multipart, auth plus project WRITE |
| 2 | File type and content validation | Not implemented | ZIP structure, `AndroidManifest.xml` binary-AXML magic, `classes*.dex` magic, own bounded AXML reader (D2). **Never trust MobSF's `scan_type`** (U7) |
| 3 | File-size limits | Not implemented | request-body cap before buffering, per-file cap |
| 4 | ZIP entry-count and ratio protection | Not implemented | entry count, total uncompressed size, per-entry ratio, no traversal, absolute or symlink names, no nested archives |
| 5 | Project-scoped storage | Not implemented | content-addressed store outside web root, row with project, asset, SHA-256, MD5 and uploader; access via project membership |
| 6 | MobSF upload API | Not implemented | `X-Mobsf-Api-Key`, from a key **file** (`MOBSF_API_KEY_FILE`) |
| 7 | Scan initiation | Not implemented | D14: pre-delete → upload → `scan` **without** `re_scan` → `report_json` → delete, under an **MD5 advisory lock** |
| 8 | Report retrieval | Not implemented | `report_json`; HTTP 200 is not success |
| 9 | Freshness | Not implemented | require `md5 == stored md5`, `timestamp ≥ job start`, `version == v4.6.4` (D8), plus the **D15 completeness gate** on `logs` (silent JADX failure) |
| 10 | Normalization | Severity map only | tolerant parser over observed sections (manifest, code, certificate, binary) |
| 11 | Evidence references | Not implemented | file and line references to stored report sections; no raw source in findings |
| 12 | Deletion and retention | Not implemented | `delete_scan` must return `{"deleted":"yes"}`; cleanup failure flagged (D7); retention policy D12 |
| 13 | Errors and retries | Not implemented | no blind retries (the server continues after a client timeout); poll `report_json` |
| 14 | Cross-project protection | Not implemented | artifact access via `ensure_resource`; MD5 collisions across projects share one MobSF record, so the advisory lock and pre-delete are needed |

**Infrastructure missing:**
- Compose service with the pinned digest, read-only root, 5 tmpfs mounts and a named volume (D1, D10).
- Authenticated healthcheck and `stop_grace_period: 30s` (D16).
- Key printed at startup: needs a log restriction or derived image (D4).
- Default superuser (U12).
- **Internal-network egress and DNS re-verification (U1, blocking).**
- IPA stays disabled (D3).

---

## 8. Frontend integration findings

| Workflow | Backend reality | UI behaviour | Issue |
|---|---|---|---|
| Scan profiles | `adapter_implemented` from the registry | "Integrated" / "Planned" / "Not configured" | "Integrated" means *code exists*, not executable. `ScanProfiles.tsx:108` still says planned jobs "fail at the worker"; since Day 28 the server refuses to queue them (stale text) |
| Scan jobs / queue | queued forever without a worker | "a worker will claim it" | **No worker-availability signal** (M6) |
| Network assessment | Nmap has no network path | full wizard, "Integrated" | Presents Nmap as runnable |
| Web assessment | ZAP running, never exercised against a target | "Integrated" | Same |
| API assessment | Nuclei never exercised; openapi-checks offline, works in-process | "In Development" on the dashboard card; profiles show "Integrated" | Mixed signals |
| Mobile / cloud | planned | Placeholder page | Correct |
| Findings, detail, comments, history | real data paths, membership-filtered | — | Correct (no scanner data exists yet) |
| Rerun / comparison | real | — | Correct; reruns of planned adapters refused |
| PDF reports | real; 503 when WeasyPrint is unavailable | message shown | Correct |
| Dashboard | `overviewStats`, `recentScans` from `demoData.ts` | `DemoNotice` banner | Acceptable as labelled demo, but the dashboard is not backed by real data |

---

## 9. Blockers by severity

**Critical**
- **C1.** No current, deployable worker. The image predates Days 21–28 (no `openapi-checks`, no D28-1 fix) and is not running. Every queued job waits forever with no signal.
- **C2.** Nmap is not executable in Compose (no route, no DNS), and an unreachable or unresolvable target probably completes as "clean" [I].
- **C3.** MobSF is not integrated at all (§7).

**High**
- **H1.** Nmap has no private or internal target guard and resolves names itself (rebinding). Fix before giving Nmap any network.
- **H2.** ZAP job isolation: global options and passive queue, alerts by origin, no session reset or serialization, no alert freshness.
- **H3.** No authorized lab-target network. The production proxy correctly denies all private destinations, and the `*_ALLOW_PRIVATE_TARGETS` switches cannot override it, so ZAP, Nuclei and Nmap cannot be verified without public targets.
- **H4.** No running-job cancellation and no graceful shutdown; recovery needs another live worker; worker liveness is invisible.
- **H5.** PostgreSQL is published on all interfaces (`0.0.0.0:5433`), and the running container has drifted from Compose (stale `vapt360_internal`).

**Medium**
- **M1.** Nmap inventory not persisted (counts in audit only).
- **M2.** ZAP and Python base images tag-pinned only; the `nmap` package unpinned.
- **M3.** `transition()` commits internally and does not condition on `worker_id`, so the post-completion lost-lease check is ineffective.
- **M4.** `LeaseKeeper.unhealthy` is ignored.
- **M5.** Partial results (Nuclei truncation, ZAP `max_alerts`, ingestion `over_cap`) are recorded as COMPLETED.
- **M6.** The UI shows "Integrated" without executability, has no worker-status indicator, and carries stale profile text.
- **M7.** The worker service lacks a healthcheck, `init` and `stop_grace_period`.
- **M8.** No TLS checks anywhere (Nuclei TLS templates correctly disabled).

**Low**
- **L1.** Keeper join delay after ingestion failure.
- **L2.** Stale README references (`vapt360_internal`; ZAP private-target advice).
- **L3.** Python runs as PID 1.
- **L4.** Stale worker docstring and unused constant.
- **L5.** PostgreSQL container has no resource limits and a writable root.
- **L6.** Unimplemented profiles (mobile, prowler, kubescape) are `is_enabled=true`; queueing is refused, but the flag misleads.
- **L7.** `ZapClient` honours proxy environment variables.

---

## 10. Recommended implementation sequence

1. **Worker operational baseline (first task).**
   - Rebuild the worker image from the current tree. This needs approval for the build's network use.
   - Add a worker liveness record: a `worker_heartbeats` table or a `last_seen` row, with a migration.
   - Add an admin/analyst `GET /workers/status` endpoint and a UI banner when no worker has been seen.
   - Graceful SIGTERM: finish or abandon the current job and fail it explicitly instead of leaving it RUNNING.
   - Compose: healthcheck, `init: true`, `stop_grace_period`.
   - Make `transition` conditional (`WHERE status=:old AND worker_id=:me`), and act on `keeper.unhealthy`.
   - Verify with `--once` on an empty queue, then with the offline `openapi-checks` job (no network needed).
2. **Truthful readiness in the UI.** Derive "Executable" from the backend: worker seen, executable allowlisted, ZAP reachable, proxy healthy. Fix the stale texts.
3. **Lab network design** (approval required).
   - A separate opt-in `lab` profile with its own internal network.
   - A lab target container built locally from `python:3.12-slim`, serving deliberately weak headers and a plain listener.
   - A **separate** lab proxy policy that allows only the lab subnet. The production proxy stays unchanged.
   - An explicit environment switch that cannot be set from the API.
4. **Nmap hardening and execution.**
   - Global-address guard by default; lab subnets only through the lab switch.
   - The platform resolves the hostname once, checks it against scope, and passes the IP. Nmap keeps `-n`.
   - "No hosts up or unresolved" becomes `execution_failed`/`no_response`, not completed.
   - Attach the worker to the lab network only in the lab profile.
   - Then inventory persistence (new table and migration).
5. **ZAP isolation.** `core/action/newSession` per job (or one dedicated session per job), serialize ZAP jobs (advisory lock), restore options, take alerts from this job's message ids, pin the digest. Then a lab run.
6. **Nuclei lab run** through the lab proxy. Add a partial-result status (`completed_partial` or a flagged completion) shared with ZAP and ingestion caps.
7. **MobSF Phase B** (upload, validation, storage), then **C** (hardened Compose service, U1 re-verification), then **D** (adapter with the D14/D15 sequence), then **E** (UI).
8. Running-job cancellation (worker polls a cancel flag and kills the process group).

## 11. Files likely to require modification

| Step | Files |
|---|---|
| 1 | `backend/app/workers/scan_worker.py`, `heartbeat.py`; `backend/app/services/scan_job_service.py`; new `backend/app/models/worker_heartbeat.py`, migration, `backend/app/api/routes/workers.py`; `docker-compose.yml` (worker service only); `backend/Dockerfile.worker` (base digest); tests `test_worker.py`, `test_scan_jobs.py` |
| 2 | `frontend/src/pages/ScanProfiles.tsx`, `ScanJobs.tsx`, `NetworkAssessment.tsx`, `ScannerAssessment.tsx`, `components/scans/JobDetailDrawer.tsx`, `data/demoData.ts`, `services/scanProfiles.ts`; `backend/app/schemas/scan_profile.py` |
| 3 | `docker-compose.yml` (new `lab` profile), new `infra/lab-target/`, new `infra/egress-proxy/squid.lab.conf`, `backend/app/core/config.py` |
| 4 | `backend/app/scanners/network/nmap.py`, `nmap_xml.py`, `inventory.py`; new inventory model and migration; `finding_service.py` |
| 5 | `backend/app/scanners/web/zap_baseline.py`, `zap_client.py`, `zap_results.py` |
| 6 | `backend/app/scanners/api/nuclei_results.py`, `backend/app/scanners/schemas.py`, `scan_worker.py`, `app/models/enums.py` |
| 7 | new `backend/app/services/artifact_service.py`, `app/models/artifact.py`, `app/api/routes/artifacts.py`, `app/scanners/mobile/mobsf.py`, `apk_validation.py`; `requirements.txt` (`python-multipart`); `docker-compose.yml` (mobsf); frontend mobile page |

## 12. Dependencies and environment requirements

- Docker Desktop with Compose (present). Internet **only at build time**: apt for Debian packages, PyPI, and the GitHub Nuclei release, which is checksum-verified.
- No new paid services. `python-multipart` (Apache-2.0) is needed for uploads.
- MobSF image already local (pinned digest). Lab-target image buildable from the local `python:3.12-slim`, so nothing new is pulled.
- Settings:
  - set: `ZAP_API_KEY` and `POSTGRES_PORT` [R]
  - Compose-set: `SCANNER_EXECUTABLES`, `NUCLEI_TEMPLATES_DIR`, `SCANNER_EGRESS_PROXY_URL`
  - to add: `MOBSF_API_KEY_FILE`, a lab switch
- Resources: worker 1 GiB, ZAP 1.5 GiB, MobSF about 2 GiB (lab measurement; U4 open).

## 13. Safe test plan (isolated, authorized lab only)

| # | Test | Target | Pass criteria |
|---|---|---|---|
| 0 | Preconditions | — | Lab authorization record (synthetic client "Lab"), scope entry for the lab subnet only, approval, synthetic users; production proxy unchanged; lab profile off by default |
| 1 | Network isolation | throwaway container on the lab network | no route to the internet, other `vapt360_*` networks or the host gateway; DNS for external names fails |
| 2 | Worker baseline | none | `--once` → "queue empty"; liveness visible in the API and UI; SIGTERM fails the in-flight job explicitly |
| 3 | openapi-checks | synthetic spec | job COMPLETED, findings ingested, audit chain complete |
| 4 | Nmap | lab target (ports 80 and 23 open) | 2 open ports in inventory; Telnet finding; unreachable lab IP → **not** completed; private non-lab IP refused before execution |
| 5 | ZAP | lab web target via lab proxy | alerts only for the lab origin; two sequential jobs show no cross-contamination; cleanup verified; out-of-scope link not crawled |
| 6 | Nuclei | lab API target via lab proxy | headers, tech and options results; truncation flagged as partial |
| 7 | Negative | — | public URL, internal VAPT360 hosts, metadata IP and `host.docker.internal` all refused at adapter and proxy |
| 8 | MobSF (after Phase B–D) | synthetic lab APKs (the two built in Phase A2) | D14 sequence, freshness and D15 gate, `deleted: yes`; a fake-zip APK rejected before MobSF |

## 14. Readiness matrix

| Component | Implemented | Executable | Integration-tested | Security-tested | Remaining blockers |
|---|---|---|---|---|---|
| Job queue / claim / lease | Verified | Not verified (no running worker) | Verified (test DB, in-process) | Verified (duplicate claim, lost lease) | C1, H4, M3, M4 |
| ProcessRunner | Verified | Partially verified (Windows and fakes; not in the current image) | Verified (fake processes) | Verified (allowlist, argv, tree kill) | rebuild image (C1) |
| Worker container | Verified | Not verified (stale image, not running) | Partially verified (`--once`, empty queue, 4 Nov [D]) | Partially verified (hardening flags [S, D]) | C1, M7 |
| Nmap adapter | Verified | Not verified | Not verified (no real run) | Partially verified (argv, XML) | C2, H1, H3, M1 |
| ZAP adapter | Verified | Partially verified (daemon healthy, API version only) | Not verified (no spider or passive run) | Partially verified (component allowlist, proxy matrix) | H2, H3 |
| Nuclei adapter | Verified | Not verified | Not verified | Partially verified (argv, templates, proxy fail-closed) | H3, M5, M8 |
| OpenAPI checks | Verified | Partially verified (in-process; not in the deployed image) | Verified (E2E on test DB) | Verified (offline, no network) | C1 |
| Mock adapter | Verified | Verified (in-process) | Verified | n/a (synthetic, not stored) | — |
| Egress proxy | Verified | Verified (running, healthy) | Partially verified (45-check matrix, 5 Nov [D]) | Partially verified (rebinding race residual) | lab variant (H3) |
| Finding ingestion | Verified | Partially verified (no real scanner input) | Verified | Verified (wrong asset or scanner, synthetic skip) | M5 |
| MobSF integration | Not implemented | Not implemented | Not implemented | Not implemented | C3, U1 |
| Frontend scan workflows | Verified | Partially verified (queues jobs that cannot run) | Partially verified (unit tests; no browser walkthrough) | Partially verified (server is the boundary) | M6 |
| Scan history / rerun / compare | Verified | Verified (API) | Verified | Verified (project isolation) | — |
| PDF reports | Verified | Verified (host with GTK runtime) | Verified | Verified (escaping, redaction) | worker-produced data absent |
| Project isolation | Verified | Verified (dev DB migrated) | Verified | Verified | backfill pruning (policy) |

**Git at audit time:** `main` @ `5c5dc7c`; 0 staged; 130 working-tree entries (129 before this report, plus the report).

**Services:** nothing started, stopped or modified; DPDPA services untouched.
