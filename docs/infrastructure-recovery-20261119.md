# Infrastructure recovery: 2026-11-19 (SecureRoot VAPT360)

**Status: partially recovered.** The application tier (API, frontend, PostgreSQL)
is healthy, and the security code changes are complete and tested. Scanner
infrastructure recovery is **blocked**: a restart of the shared Docker
Desktop VM needs the owner's approval, because it also restarts other
projects' containers. **Target: INTERNAL MVP READY**, subject to the blocker
below and the documented acceptance checks. Not production-ready.

No secrets appear in this document.

## 1. Previous incidents
| When | What | Cause |
|---|---|---|
| 17 Nov ~15:20 IST | Docker unavailable | **Host reboot.** Windows `LastBootUpTime` is 17 Nov 15:22. Not a Docker crash. |
| 18 Nov 09:14 UTC → now | `vapt360-egress-proxy` unhealthy (failing streak > 139), container starts hang, `docker stats` unresponsive, WSL service calls time out | See §2 |

## 2. Confirmed cause (Docker VM)
* Inside Docker Desktop's VM, several tasks are in uninterruptible sleep, **all waiting for the kernel's network-configuration lock (`rtnl_lock`)**:

  | Task | Waiting in | Owner |
  |---|---|---|
  | `squid` | `dev_ifconf → rtnl_lock` | vapt360-egress-proxy |
  | `runc:[1:CHILD]` | `rtnl_lock` | a verification container that never started |
  | a `dockerd` thread | `rtnetlink_rcv_msg` | Docker daemon |
  | Node `libuv-worker` threads | `rtnl_dumpit` | another project's container, identified only by cgroup |

* CPU about 97% idle with load average about 9–15. Memory and I/O pressure stall values ≈ 0. **Not resource exhaustion.**
* **The lock holder could not be identified;** every visible task is a waiter.
* Unconfirmed contributing factors: a host sleep or resume (the VM uptime of about 9.6 h is shorter than the containers' 42 h) and host memory pressure (about 0.8 GB free of 8 GB).
* Tasks in this state cannot be killed. **Every operation that creates container networking (create, start, recreate) would hang the same way**, including recreating the proxy or worker.
* **Fix:** restart the Docker VM. **Blocked: it restarts other projects' containers (`unless-stopped`), so it needs the infrastructure owner's approval.** Not performed.

## 3. Recovery actions performed (all VAPT360-only, no container started or recreated)
| Action | Result |
|---|---|
| Read-only diagnosis | §2 |
| New worker image `9cb02b81ffa6` **verified statically** (`docker image save` and layer read; no container run) | Address-scope, DNS-check and Nmap-pinning code byte-identical to the repo (SHA-256 of all 4 files matches); the ZAP form-posting fix and the MobSF adapter present; nmap and nuclei present; user `vapt`; no secrets in the image environment |
| ZAP API key delivery redesigned (code and Compose, **not yet applied**) | See §5 |
| Settings errors hardened | `hide_input_in_errors=True`: a validation error can no longer echo a secret (found by a new test) |
| Scope enforcement acceptance matrix | §6 |
| Isolation re-check (live, where possible) | §7 |

## 4. Worker image refresh: PENDING (blocked by §2)
* Running: `4c66b78ffbc2` (healthy, heartbeat fresh). It has **no worker-side address check, DNS check or Nmap pinning**. The API's static rule still blocks overlapping targets at creation and rerun.
* Ready: `secureroot-vapt360-worker:latest` = `9cb02b81ffa6`, verified statically.
* Rollback tags kept: `pre-readiness-20261116` (`5f1ef961`), `pre-day2-20261117` (`18c610a7`), `pre-addrscope-20261118` (`4c66b78f`).
* `9cb02b81` also lacks secret-file support (`*_KEY_FILE`) and the Phase 1 code. **Neither existing image may be activated** with the current Compose file. A new offline build plus static verification comes first (§11 steps 5 and 6), and the rotation script refuses an image without the secret-file label.
* The worker is then activated **by the ZAP rotation script** (§5, §11 step 7), because it needs the ZAP secret file.

## 5. ZAP API key: rotation PREPARED, not executed
* **Exposure:** the old key was passed as a ZAP command-line argument (`-config api.key=…`) and so appeared in a process listing. It is also in the ZAP and worker container environments (visible to `docker inspect`). **Treat it as compromised.**
* **New delivery (applied in Compose and code; takes effect on recreation):**
  * A Compose secret `zap_api_key` (file `../VAPT360-secrets/zap_api_key`, outside the repo) is mounted read-only into ZAP and the worker.
  * ZAP: a startup shell reads the file into a variable (only the *path* is an argument of `cat`), writes `api.key=…` with the `printf` builtin into a 0600 file on ZAP's private tmpfs, and starts ZAP with `-configfile`. Support for `-configfile` in ZAP 2.17.0 was confirmed offline in `org/parosproxy/paros/CommandLine.class`. **No key appears in any command line or environment.**
  * The health check reads the secret file.
  * Worker: `ZAP_API_KEY_FILE` / `MOBSF_API_KEY_FILE` (new settings, file-only; plain variables still work as a fallback). Neither key is in the worker's environment any more.
* **Rotation script:** `infra/offline-refresh/rotate_zap_key.py`. Run it after §2 is fixed. It:
  * runs a preflight (no active jobs);
  * writes the new key to the secret file only;
  * removes the old `ZAP_API_KEY` line from `.env`;
  * recreates **only** `zap`, then **only** `worker` (`-p secureroot-vapt360 … up -d --no-deps --force-recreate <service>`);
  * verifies new key → 200 and old key refused, and that neither key appears in process args, `docker inspect` output or logs.

  It prints counts and status codes only.
* **Live verification of the new delivery is pending.** It's static and config-level so far: `docker compose config` is valid and renders no key.

## 6. Address-based scope enforcement
| Case | Level | Result |
|---|---|---|
| 1 `10.250.250.20` vs excluded `/24` | API | Reject ✅ |
| 2 `http://10.250.250.10/` vs `/24` | API | Reject ✅ |
| 3 `http://10.250.250.10/api/` vs `/24` | API | Reject ✅ |
| 4 `10.250.250.20` vs `10.250.250.128/25` | API | Not rejected by the address check; other checks pass ✅ |
| 5 hostname resolving into an exclusion | Worker | Reject before execution ✅ |
| 6 / 11 DNS changes after API validation (queued job) | Worker | Reject before execution; the scanner never started ✅ |
| 7 Nmap hostname target | Worker → adapter | Scans only the worker-pinned address; one lookup ✅ |
| 8 IPv6-in-IPv6; IPv4-mapped IPv6 vs IPv4 range; cross-family | API | Reject / reject / allow ✅ |
| 9 DNS unavailable with an active exclusion | Worker | Fail closed (`exclusion_check_unresolved`) ✅ |
| 10 broad `/16` overlapping an excluded IP | API | Reject, not narrowed ✅ |
| 12 membership, approval, revocation, asset type | API | Unchanged and enforced ✅ |

* **Evidence:** automated tests on the guarded test database (`tests/test_scope_address_matrix.py`, 13 tests, plus `tests/test_scope_address_exclusions.py`, 30 tests).
* **Worker-level enforcement is live only after the worker refresh (§4).** No live scan was run.
* **Residual DNS gap for ZAP and Nuclei:** the worker validates hostnames, but the egress proxy resolves them again for each request.
  * In the **current deployment that gap can't be used**: the worker has no public DNS, so a hostname target in a project with address exclusions fails closed before any request.
  * If the worker ever gets public DNS, there would be a short window for DNS rebinding. Pinning would then be needed in the proxy, for example a per-job destination allowlist. **Not implemented.**

## 7. Network isolation (19 Nov, live, VAPT360 containers only)
| Check | Result |
|---|---|
| lab-web, lab-net → internet, DNS, host LAN, Docker host, PostgreSQL, other projects' names | **Blocked** |
| lab-web, lab-net → `egress-proxy:3128` TCP | **Reachable by design** (the proxy is on the lab network for scanner traffic). Squid's first rule refuses every request from the lab subnet: verified 403 on 17 Nov, **not re-verifiable now** (Squid frozen). Residual risk: lab hosts can reach Squid's listener. Proposed hardening: bind Squid only to its egress-control address. Not applied: it needs a proxy recreate and an IP address plan. |
| MobSF → internet, DNS, host LAN, Docker host, PostgreSQL, proxy, other projects | **Blocked**; no published ports; only `vapt360_mobsf_control` |
| Proxy policy (scanner side) | **Not verifiable now** (Squid frozen; fails closed: nothing passes). Last verified 17 Nov. |
| Observation | `vapt360-postgres` is also attached to network `vapt360_internal`, which isn't in `docker-compose.yml`. Left unchanged; review recommended. |

## 8. Automated tests (19 Nov)
| Check | Result |
|---|---|
| Backend full suite | **1,390 passed, 0 failed, 1 skipped** (the opt-in migration round trip) |
| New tests this round | 13 (scope matrix) + 6 (secret files) |
| Frontend | **335/335**; typecheck, ESLint and production build pass |

## 9. Database and Git safety
* No migration, schema change, restore, reset or destructive SQL.
* `vapt360` and `vapt360_test` are both at `f7a3c1e9b5d2`.
* Dev data unchanged: 1 authorization (draft, never approved), 5 scope entries, 0 approvals, 0 scan jobs, 5 assets, 5 users.
* PostgreSQL container unchanged (created 2 Nov, same volume).
* No Git staging, commits, pushes, resets, cleans or history rewrites.

## 10. Browser testing readiness
* **Safe UI and CRUD testing: yes.** The API (healthy, wrong credentials → 401, CORS OK, 0 secrets in its logs) and the frontend (served) are ready. See `day2-manual-browser-testing.md`, Part 1.
* **Scan testing: no.** It waits for the Docker VM restart, the worker refresh, the ZAP rotation, re-verification of the proxy policy, **and** the scope review of `SYNTHETIC-LAB-AUTH-2026-001`. Its excluded `10.250.250.0/24` overlaps every lab target.

## 11. Runbook after the owner approves the Docker VM restart

**Revised 2026-11-19, after the Phase 1 readiness audit.** This replaces the earlier order: the old wildcard-listener proxy is no longer started, and no worker is recreated before its image is verified.

**Rules for every step:**
* VAPT360 resources only: project `-p secureroot-vapt360`, an explicit service name, and `--no-deps` on every `up`.
* Never `down`, `prune`, or an unrestricted `up`. Never any DPDPA container, network, volume or image.
* No scans. The probes below are policy and connectivity checks only.
* Stop at the first failed check. The rollback for each step is listed with it.

All commands run from `D:\SecureRoot-VAPT360` unless stated otherwise.

### Step 0: before the restart (part of the restart approval)
1. **Keep the old proxy from auto-starting.** It has `restart: unless-stopped`, so the VM restart would otherwise bring back the wildcard-listener image.

   ```
   docker update --restart=no vapt360-egress-proxy
   ```

   This is a metadata-only change to one VAPT360 container. If the CLI hangs because of the frozen VM, skip it. The proxy would then come back on its old image, and step 3 replaces it within minutes. Nothing can use it meanwhile: no job is queued.
2. The owner restarts Docker Desktop and confirms the DPDPA containers are back. VAPT360 does not inspect or touch them.

### Step 1: verify Docker and the existing database state (read-only)
1. Check the containers:

   ```
   docker compose -p secureroot-vapt360 --profile worker --profile zap --profile egress --profile mobsf --profile lab ps
   ```

   * `vapt360-postgres`: same container, created 2026-11-02, same volume.
   * `vapt360-egress-proxy`: expected **exited** after step 0.
2. Revisions: `vapt360` and `vapt360_test` are both at `f7a3c1e9b5d2`.
3. Dev row counts still match the 11:53 backup:

   ```
   backend\venv\Scripts\python.exe -I infra\offline-refresh\verify_backup_counts.py D:\VAPT360-db-backups\vapt360-dev-pre-docker-recovery-20261119-115304.dump
   ```

   Expected: `mismatches=0`.
4. Recommended: take a fresh `pg_dump` of `vapt360` and verify it the same way.

### Step 2: build the restricted-listener proxy image (no container started)

```
docker tag secureroot-vapt360-egress-proxy:latest secureroot-vapt360-egress-proxy:pre-listen-20261119
docker build --network none -f infra/offline-refresh/Dockerfile.egress-proxy -t secureroot-vapt360-egress-proxy:latest infra/egress-proxy
```

* The build runs `squid -k parse` on the new configuration and fails if it doesn't parse.
* The image contains `select_listen.py` and the start command `python3 -I … select_listen.py && exec squid -N …`.

### Step 3: activate the proxy (this service only)

```
docker compose -p secureroot-vapt360 --profile egress up -d --no-deps --force-recreate egress-proxy
```

Wait until `docker inspect -f "{{.State.Health.Status}}" vapt360-egress-proxy` returns `healthy`. Its log must contain `select_listen: squid will listen on <egress_control address>:3128 and 127.0.0.1:3128`.

**Rollback:**

```
docker tag secureroot-vapt360-egress-proxy:pre-listen-20261119 secureroot-vapt360-egress-proxy:latest
```

Then the same `up` command. The old image ignores the listener include.

### Step 4: verify proxy connectivity and lab isolation

```
backend\venv\Scripts\python.exe -I infra\offline-refresh\verify_proxy_wiring.py
```

It must print `VERDICT: PASS`:
* the proxy is healthy;
* the **worker resolves `egress-proxy-control` to exactly the proxy's `egress_control` address**. This is the network-scoped alias, so it doesn't depend on Docker's ordering for the plain name. It works with the old worker container too, because the alias belongs to the proxy's endpoint;
* worker → proxy → lab target returns 200, and the metadata address returns 403;
* lab-web **cannot resolve** `egress-proxy-control`;
* lab-web → `egress-proxy:3128` is **refused** at TCP.

Also re-run `infra/lab/isolation_probe.py` inside lab-web, lab-net and MobSF. All checks must be blocked.

### Step 5: rebuild the worker from the latest source (no container started)
From `D:\SecureRoot-VAPT360\backend`:

```
docker tag secureroot-vapt360-worker:latest secureroot-vapt360-worker:pre-keyfile-20261119
docker build --network none -f ..\infra\offline-refresh\Dockerfile.worker -t secureroot-vapt360-worker:latest .
```

* `pre-keyfile-20261119` = `9cb02b81`.
* The base is `pre-day2-20261117`, built 17 Nov, after the last `requirements.txt` change on 13 Nov, so all Python dependencies are present.
* Only the application code is replaced.

### Step 6: verify the worker image before anything uses it

```
backend\venv\Scripts\python.exe -I infra\offline-refresh\verify_worker_image.py
```

This is a static check (`docker image save`; no container). It must print `VERDICT: PASS`:
* every `backend/app` file is byte-identical to the repository;
* markers are present for secret-file settings, `validate_resolved_target`, Nmap pinning, the cloud and import adapters, D1/D2 fixes and `validate_extra_env`;
* label `org.secureroot.vapt360.keyfile-support=1`;
* no secret-looking environment variables; user `vapt`.

Optional functional check: a throw-away container with **no network**, which loads the code and lists adapters but connects to nothing:

```
docker run --rm --network none --entrypoint python secureroot-vapt360-worker:latest -c "from app.scanners.registry import registry; print([c.scanner_id for c in registry.list_capabilities(implemented=True)])"
```

### Step 7: rotate the ZAP key; this also activates the worker
* **Prerequisites:**
  * steps 4 and 6 passed;
  * `D:\VAPT360-secrets\mobsf_api_key` exists and is not empty;
  * no queued or running jobs.

  The script itself refuses to continue if the worker image lacks the secret-file label or the MobSF secret file is missing.

```
backend\venv\Scripts\python.exe -I infra\offline-refresh\rotate_zap_key.py
```

* It writes the new key **only** to the secret file and removes `ZAP_API_KEY` from `.env`.
* It then recreates **only** `zap`, then **only** `worker` (`--no-deps --force-recreate`).
* It verifies that the new key returns 200 and the old key is refused, and that neither key appears in process arguments, `docker inspect` or logs.

### Step 8: verify the activated worker
1. `vapt360-worker` is healthy, and its heartbeat in `worker_instances` is fresh.
2. Re-run `verify_proxy_wiring.py`; it must PASS with the new worker.
3. Inside the worker, print booleans only:
   * the ZAP and MobSF keys load from files;
   * `SCANNER_EGRESS_PROXY_URL` uses the alias;
   * Prowler and Kubescape report `adapter_unavailable` (no binaries, credentials or framework files). **This is expected.**

**Worker rollback:**

```
docker tag secureroot-vapt360-worker:pre-keyfile-20261119 secureroot-vapt360-worker:latest
```

Then recreate the worker. That image lacks secret-file support, so ZAP and MobSF are unavailable to it.

### Step 9: restart the API (host process)
* Run this only after D1 and D2 are fixed and tested. **They are**: the regression tests are in `tests/test_report_imports.py`. Re-run the full suite immediately before.
* The current API (port 8000, started 10:03, no `--reload`) does **not** serve the import endpoint; checked on 2026-11-19 from its OpenAPI document. After the restart it must list `/projects/{project_id}/assets/{asset_id}/imports/{kind}`.

### Step 10: still separate approvals (not part of recovery)
* Scope review of `SYNTHETIC-LAB-AUTH-2026-001`, then a lab scan.
* PostgreSQL bound to 127.0.0.1.
* `vapt360_internal` reconciliation.
* Prowler and Kubescape enablement: see `docs/phase1-cloud-and-imports.md`. **Cloud scanning is not ready.**

## 12. Remaining limitations
* Docker VM stall (owner approval needed).
* Worker-side enforcement isn't live until the refresh.
* The ZAP key isn't rotated yet; the compromised key still works.
* Squid's listener is reachable from the lab until the restricted-listener image is active (§11 steps 2–4).
* The residual DNS window for ZAP and Nuclei if public DNS is ever given to the worker.
* ZAP is not digest-pinned; Nmap is not version-pinned.
* `vapt360_internal` attached to PostgreSQL is outside the Compose file.
* Host memory is low (8 GB total).
