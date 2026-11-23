# MVP Completion Traceability (Phase 0)

**Date:** 2026-11-16 · **Type:** read-only audit; no code, data or infrastructure changed to produce it
**Baseline:** `main` @ `5c5dc7c`; 0 staged, 64 modified, 111 untracked entries (Days 21–28 plus the operational-readiness work), all preserved
**Development DB:** `vapt360` @ `b5d2f8a1c3e7` (head) · **Running:** postgres, zap, egress-proxy (3 days), worker (rebuilt today, healthy); API and Vite dev servers on loopback

**Sources:**
- the root `README.md`, the only specification in the repository;
- the day reports in `docs/`;
- the code and tests.

**The "30-Day Solo Developer Execution Plan v2.0" is not in the repository.** Requirements attributed to it below are taken from the README roadmap, the day reports and the master prompt. If the plan exists as a file, adding it lets this matrix be checked line by line.

**Status vocabulary:**
- COMPLETE AND VERIFIED
- IMPLEMENTED BUT NOT VERIFIED
- PARTIALLY IMPLEMENTED
- PREVIEW
- IMPORT ONLY
- UNSUPPORTED
- BLOCKED BY EXTERNAL DEPENDENCY

"Verified" means automated tests on the guarded test DB plus, where stated, a live check on the development stack. Mocked scanner tests never count as real scanner execution.

---

## 0. Sprint progress log

### Final sprint Day 1 (core fixes): code complete, verified on the test DB

| Item | Change | Evidence | Status |
|---|---|---|---|
| Password-change session invalidation (S3) | Tokens carry a password-version claim (`pwd`); `users.password_changed_at` is set on change; `get_current_user` rejects mismatches. The change returns a fresh token for the current tab; every other session ends immediately | `test_password_change_ends_every_other_session`, `test_token_without_password_claim_dies_once_a_password_is_changed`; frontend stores the fresh token | COMPLETE AND VERIFIED (test DB) |
| Accurate result status (S4) | New `scan_jobs.outcome`: succeeded, **partial** (truncated output or alerts, ingestion cap), timed_out, **target_unreachable**, **scope_rejected**, interrupted, cancelled, lease_expired, worker_restarted, … (CHECK-constrained). A Nmap zero-host or unresolvable target is `target_unreachable`, never `succeeded` | `test_job_outcome_and_cancel.py` (outcome per mock scenario, partial, scope rejection, unreachable, recovery, DB CHECK) | COMPLETE AND VERIFIED (test DB) |
| User cancellation of running jobs (S7) | `POST /scan-jobs/{id}/cancel` on a RUNNING job records `cancel_requested_at`/`by`. The worker checks at every lease renewal and before execution, stops the process tree (D28-1 path) or the ZAP spider, and finishes as CANCELLED / `cancelled`; nothing partial is ingested | real sleeping process tree: grandchild killed, job CANCELLED, `cancelled_by_id` = requester; cancel-before-start; shutdown still reported as `interrupted`, not as a user cancel | COMPLETE AND VERIFIED (test DB) |
| Timeout handling | Unchanged runner timeout, now recorded as outcome `timed_out` | mock `timeout` scenario | COMPLETE AND VERIFIED |
| ZAP per-job isolation (S2) | ZAP jobs serialized cluster-wide by a PostgreSQL advisory lock held on one dedicated connection (bounded wait, released if the worker dies); each job starts a fresh ZAP session; the daemon is reset to an empty session afterwards; no delete-by-origin | fake-daemon call order; concurrency test (never two jobs at once); **real PostgreSQL lock** tests (second holder waits; wait bounded). The first lock implementation re-entered via a pooled connection and the real-DB test caught it | COMPLETE AND VERIFIED (code); live ZAP run pending lab |
| Search | `GET /search?q=` across clients, projects, assets and findings, membership-scoped, viewer role gates kept, wildcards escaped, 2–100 chars; top-bar search with debounce and deep links | backend scope and role tests; frontend utils and wiring tests | COMPLETE AND VERIFIED (test DB) |
| Notifications | `GET /notifications`, `/notifications/count`: finished, failed, partial and cancelled jobs, new critical/high findings, others' cancel requests; 7-day window; scoped; viewer gates; read state per browser | backend tests; frontend utils and wiring tests | COMPLETE AND VERIFIED (test DB) |
| Authorization verification | Sweep over **every** OpenAPI route: 401 without a token except the three public auth endpoints; bad or wrong-scheme tokens refused | `test_search_notifications_authz.py` (70+ parametrized routes) | COMPLETE AND VERIFIED |
| Migration `c7e1a4b9d3f2` | `users.password_changed_at`, `scan_jobs.outcome` (+CHECK), `cancel_requested_at`, `cancel_requested_by_id` (FK SET NULL); nullable, no data rewrite | applied to `vapt360_test`; round-trip test; `alembic check` clean | **⛔ awaiting approval for the dev DB** |

**Deployment note:** the new code requires `c7e1a4b9d3f2`. The running dev API process and worker container still run the previous code and keep working. **Do not restart either on the new code until the dev DB is migrated.**

**Day 1 regression:** backend **1,234 passed, 0 failed**; frontend **299 passed**; `tsc`, `eslint` and `vite build` exit 0; `alembic check` (test DB) reports no drift.

---

## 1. Requirement traceability

### 1.1 Core platform (README "Core Platform Features")

| Requirement | Original specification | Current implementation | Test evidence | Remaining work | Status |
|---|---|---|---|---|---|
| Authentication | JWT login | Argon2id, 15-min HS256 JWT, `/auth/login`, `/auth/me`, rate-limited | backend suite; browser login (2026-11-16) | — | COMPLETE AND VERIFIED |
| Registration | (master prompt) off by default; never admin | `/auth/register` (analyst role), `/auth/registration` status, sign-up page, off by default (`ALLOW_PUBLIC_REGISTRATION=false`) | tests; browser sign-up | Production profile must assert it is off | COMPLETE AND VERIFIED |
| Password change | (master prompt) | `/auth/change-password`, rate-limited, audited; Settings page | tests; browser change | **Existing tokens stay valid up to 15 min after a change** (no revocation) | PARTIALLY IMPLEMENTED |
| Logout / session invalidation | (master prompt) | client-side token discard; deactivated users refused on every request | tests | Server-side revocation on password change (see above) | PARTIALLY IMPLEMENTED |
| Roles and admin-only operations | admin / analyst / viewer | global roles plus per-project membership (Day 28) | 16 isolation tests + route audit | Live admin walkthrough (admin account not available) | IMPLEMENTED BUT NOT VERIFIED (live) / tests pass |
| Client and project management | CRUD | create, read, update, delete (blocked once history exists) | tests | Live admin walkthrough | IMPLEMENTED BUT NOT VERIFIED (live) |
| Asset inventory | domain, URL, IP, CIDR, API, mobile, cloud, Kubernetes, VMware | registrable: domain, IP, CIDR, API, mobile_application, cloud_account, web_application. `kubernetes_cluster` and `host` exist in the enum but **are not registrable**. **No VMware type** | tests | Enable Kubernetes; add a VMware environment type | PARTIALLY IMPLEMENTED |
| Scan authorization and scope | written authorization, approval versions | authorizations, scope entries (exclusions win), immutable versioned approvals, target-change invalidation (Day 26), revalidation at execution | tests | — | COMPLETE AND VERIFIED |
| DNS / redirect scope safety | (master prompt) | **Nmap:** platform-resolved, policy-checked, pinned (2026-11-16). **ZAP / Nuclei:** proxy checks the resolved address; ZAP `subtreeOnly` context; Nuclei same-host templates | tests (22 Nmap) | ZAP redirect behaviour verified only by configuration, not a lab | PARTIALLY IMPLEMENTED |
| Background scan execution | worker | PostgreSQL queue, leases, heartbeat, registry, graceful shutdown, ownership predicates | 33 operational tests; live container start, SIGTERM stop, restart | User cancellation of a *running* job | PARTIALLY IMPLEMENTED |
| Job state accuracy | (master prompt) distinguish zero / partial / failed / unreachable | `completed` / `failed` (`timed_out` and `interrupted` as categories); Nmap zero-host = failed | tests | **No `partial` state**: Nuclei truncation, ZAP `max_alerts` and ingestion `over_cap` still record `completed` | PARTIALLY IMPLEMENTED |
| Unified vulnerability management | normalized findings | dedup by (asset, fingerprint), occurrences, lifecycle, reopen, risk acceptance, false positive | tests | — | COMPLETE AND VERIFIED |
| Evidence management | evidence store | bounded, redacted excerpt + SHA-256 per occurrence | tests | **File store, upload and download, retention** | PARTIALLY IMPLEMENTED |
| Analyst review and comments | | comments, status history (Day 24) | tests | — | COMPLETE AND VERIFIED |
| Scan history | | history, rerun, comparison (Day 26) | tests | — | COMPLETE AND VERIFIED |
| PDF reports | Jinja2 + WeasyPrint | branded PDF: overview, scope with authorization refs, executive and severity summary, findings, evidence, comments, history, remediation, limitations | tests (PDF parsed) | **Per-module execution status table** (successful / partial / failed / not configured / import-only) | PARTIALLY IMPLEMENTED |
| Dashboard | | real membership-filtered counts (2026-11-16) | tests; browser | — | COMPLETE AND VERIFIED |
| Audit trail | | append-only audit events (admin API) | tests | — | COMPLETE AND VERIFIED |

### 1.2 Assessment modules (README "Security Assessment Modules")

| Module | Specification | Current implementation | Evidence | Remaining work | Status |
|---|---|---|---|---|---|
| Web: ZAP baseline | ZAP baseline scanning | passive adapter via internal daemon and egress proxy | fake-daemon tests; daemon healthy | **Per-job isolation (shared daemon state)**; lab run | IMPLEMENTED BUT NOT VERIFIED |
| Web: Nuclei | restricted templates | pinned 3.11.1 (checksum), 7 vetted signed templates, 3 enabled, proxy fail-closed. **Offered only for `api` assets, not web applications** | fake-process tests | Lab run; decide on web-asset coverage | IMPLEMENTED BUT NOT VERIFIED |
| API: OpenAPI import and inventory | | safe YAML, external `$ref` rejected, inventory, versions | tests | — | COMPLETE AND VERIFIED |
| API: baseline checks | approved endpoint checks | offline OpenAPI checks + Nuclei `api-passive` | OpenAPI: full worker lifecycle test. Nuclei: fake-process | Lab run against a local API | PARTIALLY IMPLEMENTED (offline verified) |
| Mobile: MobSF | APK static analysis | planned adapter only; lab validation of MobSF 4.6.4 (Phase A2) | lab report | **Everything:** upload, validation, storage, Compose service, adapter, UI | UNSUPPORTED (not implemented) |
| Network: Nmap | inventory | TCP-connect adapter, closed config, policy and DNS pinning, zero-host failure | 82 tests; in-container refusal check | **Network path (lab)**, inventory persistence, lab run | IMPLEMENTED BUT NOT VERIFIED |
| Network: Greenbone | import where available | none | — | Report import (XML), parser, UI | UNSUPPORTED (not implemented) |
| Public cloud: Prowler | AWS read-only | planned adapter only | — | Adapter, credential handling, packaging; **AWS test account** | UNSUPPORTED → BLOCKED BY EXTERNAL DEPENDENCY for live runs |
| Private cloud: Kubescape | posture | planned adapter only; asset type not registrable | — | Adapter, kubeconfig handling, packaging; **test cluster** | UNSUPPORTED → BLOCKED for live runs |
| Private cloud: VMware | REST or import | none | — | Import path (no vCenter available) | UNSUPPORTED → target: IMPORT ONLY |
| AI integration (optional) | Claude API | none | — | Out of MVP scope unless requested | UNSUPPORTED (optional) |

### 1.3 Frontend (actual route tree: 16 signed-in pages + home, login, register)

| Page | State |
|---|---|
| Dashboard, Clients, Projects (with Members), Assets, Authorizations, Scan Center (jobs, profiles), Web Security, API Security, Network Security, Vulnerabilities, Scan History, Reports, Settings, Landing, Login, Register | Real backend data; 0 console errors as an analyst (headless Edge, 2026-11-16). **Admin views not walked live** |
| Mobile Security, Public Cloud, Private Cloud | **Placeholder pages** (honestly labelled) |
| Top bar | Search "coming soon"; notifications disabled. Both need a decision: build or remove |

### 1.4 Deployment and operations

| Requirement | Current | Status |
|---|---|---|
| Production API server | `uvicorn` dev invocation only | PARTIALLY IMPLEMENTED |
| Production frontend | Vite dev server; `npm run build` works | PARTIALLY IMPLEMENTED |
| Reverse proxy, TLS, security headers | none (only the PDF route sets `nosniff`) | UNSUPPORTED |
| Interactive API docs | `/docs`, `/redoc` always exposed | needs gating in production |
| PostgreSQL exposure | **published on `0.0.0.0:5433`**; running container drifted from Compose (stale `vapt360_internal`) | defect |
| Least-privilege DB role | app connects as the owner role `vapt360` | UNSUPPORTED |
| Backups | manual, verified procedure (two backups taken) | PARTIALLY IMPLEMENTED (no schedule, no restore test) |
| Monitoring | `/health`, `/health/db`, worker status API and banner | PARTIALLY IMPLEMENTED |
| CI | **none** (no `.github/`) | UNSUPPORTED |
| Secrets hygiene | `.env` git-ignored; examples hold placeholders (`change_me_local_only`, `replace-me-…`) | COMPLETE (one stale comment in `backend/.env.example`: it says tests fall back to `DATABASE_URL`, which the guard forbids) |

## 2. Security-critical defects (current)

| # | Severity | Defect | Where |
|---|---|---|---|
| S1 | High | PostgreSQL reachable on all interfaces (`0.0.0.0:5433`) | Compose, running container |
| S2 | High | ZAP jobs share daemon state: global options, global passive queue, alerts selected and deleted by origin, no session reset | `zap_baseline.py` |
| S3 | Medium | Password change does not revoke issued tokens (≤ 15 min) | `deps.py`, `security.py` |
| S4 | Medium | Partial results recorded as `completed` | worker, Nuclei/ZAP parsers, ingestion |
| S5 | Medium | No security headers, no TLS, API docs always exposed | `main.py`, deployment |
| S6 | Medium | Supply chain: `python:3.12-slim` and `zaproxy:stable` pinned by tag only; Debian `nmap` unpinned | Dockerfile, Compose |
| S7 | Medium | No user cancellation of a running job (shutdown only) | worker |
| S8 | Low | Rate limits per process | `rate_limit.py` |
| S9 | Low | Stale `.env.example` comment; stale README "Current state" banner (says Days 1–10, "no reports", "OpenAPI not implemented") | docs |

**Fixed during 2026-11-16:**
- Nmap private-target guard, DNS pinning and false-clean result.
- Dashboard demo data replaced with real figures.
- Tests silently bound to the development DB via `SessionLocal`.
- Real DNS lookups from tests.

## 3. External dependencies and blockers

| Need | For | Blocking? | Who |
|---|---|---|---|
| Admin account in the dev app (`app.cli create-admin`) | live admin walkthrough, every live scan job | **Yes** | you: run it, or allow the command |
| Approval: isolated lab network + locally built lab targets + live local scans | Web, API, Network acceptance | **Yes** | you |
| Approval: start a MobSF container (image already local, pinned digest) | Mobile acceptance | Yes, for live runs | you |
| Approval: image pulls (Prowler, Kubescape, a reverse proxy such as nginx or Caddy; optionally MinIO) | cloud adapters, production profile | Yes, for those parts | you |
| AWS test account + read-only role | Prowler live run | Yes (else BLOCKED) | you |
| Kubernetes test cluster (for example Docker Desktop Kubernetes or kind) | Kubescape live run | Yes (else BLOCKED) | you |
| vCenter | VMware REST | not available → IMPORT ONLY | — |
| Greenbone service and feed | live Greenbone | not available → IMPORT ONLY | — |
| Each dev-DB migration (backup first) | partial state, evidence store, artifacts, imports | Yes, per migration | you |
| PostgreSQL rebind (needs container recreation) | S1 | Yes | you |
| Original 30-Day Plan v2.0 document | exact traceability | No (improves accuracy) | you |

**MinIO:** a `dpdpa-minio` container exists but belongs to DPDPA and **must not be used or touched**. The evidence store will use protected local storage, with an S3-compatible backend as an option behind the same interface.

## 4. Proposed execution order

Each phase ends with tests, documentation and an update to this file. ⛔ marks an approval gate.

| Phase | Work | Code-only? | Gate |
|---|---|---|---|
| 1 | Core verification gaps: token revocation on password change (uses the existing `users.updated_at`, **no migration**); Kubernetes and VMware asset types where no schema change is needed; README status banner; `.env.example` comment | yes | — |
| 2 | **ZAP isolation:** per-job session, serialized via a PostgreSQL advisory lock, options restored, alerts taken from this job's messages only. **Partial-result state** (a new `partial` value, which needs a migration: test DB first) | yes, plus a test-DB migration | ⛔ dev-DB migration |
| 3 | **Authorized lab:** separate `docker-compose.lab.yml`; internal `10.77.0.0/24`; locally built web, API and TCP targets; lab-only proxy policy; worker joined only in the lab profile; live Nmap, ZAP, Nuclei and OpenAPI runs | no | ⛔ lab approval + ⛔ admin account |
| 4 | **MobSF:** streamed upload, APK structure, magic, size, entry-count and ratio validation; protected artifact store; MobSF client (D14 sequence, D15 completeness gate, freshness); adapter; UI; hardened Compose service | code first | ⛔ migration, ⛔ start MobSF, synthetic APKs |
| 5 | **Prowler (AWS):** adapter (separate container image), role-based credentials outside scan records, account-identity check, JSON/OCSF parser, fixtures; Azure and GCP shown as NOT CONFIGURED | code first | ⛔ image pull, ⛔ AWS account (else BLOCKED) |
| 6 | **Kubescape** adapter + fixtures; **VMware JSON import** | code first | ⛔ cluster (else BLOCKED); VMware = IMPORT ONLY |
| 7 | **Greenbone XML import:** validated upload, parser, normalization, audit | yes, plus migration | ⛔ dev-DB migration |
| 8 | **Evidence store:** metadata table, local protected storage, hash, size and type limits, authorized download, audit, retention | yes, plus migration | ⛔ dev-DB migration |
| 9 | Reports: per-module execution status, module classification; history checks | yes | — |
| 10 | Frontend: Mobile, Public Cloud and Private Cloud pages, import UIs, upload UI; resolve search and notifications; admin walkthrough | yes | ⛔ admin account (walkthrough) |
| 11 | Hardening: production Compose profile (Gunicorn/Uvicorn workers, static frontend behind a reverse proxy, TLS, headers, docs gated); least-privilege DB role; CI workflow (no secrets, no deploy) | code first | ⛔ image pull; ⛔ PostgreSQL recreation for S1 |
| 12 | Day 29: documentation set, fresh install in a separate Compose project, backup and restore into a disposable DB, license inventory | docs + ⛔ | ⛔ new containers / DB |
| 13 | Day 30: acceptance runs, demo script, `docs/final-mvp-acceptance-report.md`, release notes for v0.1.0 (no tag or commit without approval) | — | ⛔ any live demo |

**Honest sizing:** phases 4–8 are each a multi-day module build: adapter, storage, migration, UI and tests. Without the external accounts, Prowler and Kubescape can reach "adapter complete, fixture-tested, BLOCKED for live" status, not "TESTED".
