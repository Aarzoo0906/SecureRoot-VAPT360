# Day 28: Critical Defect Fixes and Security Hardening

**Date:** 2026-11-13
**Branch / HEAD:** `main` @ `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e` (nothing staged, committed or pushed)
**Status:** **Partially complete, by design of the brief.** Everything that could be fixed without a schema change is implemented and tested:
- process-tree termination (D28-1)
- server-side blocking of unimplemented scanners
- rate limiting

Three items need a migration and are **proposals awaiting approval** (§12):
- project-level access isolation (the most important open risk)
- database-level history immutability
- immutable OpenAPI specification binding

The platform is **not production-ready** (§13).

Evidence tags: **[test]** passed automated test · **[exec]** command run · **[code]** verified by reading the code · **[proposal]** not implemented.

---

## 1. Executive summary

| # | Item | Severity | Outcome |
|---|---|---|---|
| A | Roles are global; any authenticated user reads every project's findings, comments and history; analysts can act on any project | **High** | Assessed; membership design and migration **proposed** (§6, §12.1) |
| D28-1 | Scanner timeout killed only the direct child; grandchildren kept running past the job window | **Medium–High** | **Fixed** + regression test |
| B | Profiles for unimplemented scanners (MobSF, Prowler, Kubescape) accepted jobs | Medium | **Fixed** server-side (no migration) + UI; history preserved |
| C | No rate limiting on login, registration, job creation, reports or comments | Medium | **Implemented** (in-process; multi-instance limitation documented) |
| D | History immutability enforced by the application only | Low–Medium | Assessed; API surface tested; DB triggers **proposed** |
| E | OpenAPI document version not pinned at queue time | Medium (integrity) | Assessed; rerun protection exists (Day 26); binding **proposed** |
| F | Worker and scanner security review | — | Day 26 and Day 27 fixes verified; D28-1 found and fixed |

**Tests:**

| Suite | Result |
|---|---|
| Backend (guarded `vapt360_test`) | **1,047 passed**, 0 failed, 0 skipped (Day 27: 1,000; +47) |
| Frontend | **253 passed** (+2) |
| TypeScript, ESLint, build, compile, `pip check`, `npm ls` | All clean |

## 2. Methodology

1. Git state verified; all prior uncommitted work preserved.
2. **Route inventory generated from the code**, not the reports: every router, path, method and role dependency (§6.1).
3. Service-layer review of ownership checks (asset/project, job/project, finding/project, specification/asset, report and comparison scoping).
4. Worker and execution review (`scan_worker.py`, `execution.py`, `heartbeat.py`, `redaction.py`, `errors.py`) with a **local reproduction** of suspected defects using harmless Python processes. No scanner, network or container was involved.
5. Delete and update path review for history tables (`grep` for ORM deletes and bulk `update`/`delete`), FK cascade analysis.
6. Fixes made only where reproducible and migration-free; regression tests added; full suites re-run on the guarded test DB.

## 3. Findings and severity

| ID | Finding | Severity | Evidence | Status |
|---|---|---|---|---|
| F-A1 | `GET /findings` without `project_id` returns all projects' findings to **any** role, viewers included; finding detail, occurrences, history and comments are readable by id across projects | High | [code] route inventory; `findings.py` uses `get_current_user` | Proposal §12.1 |
| F-A2 | Analysts can read and change any project's assets, jobs, specifications, reports and findings (global role) | High | [code] all project routes use `require_analyst_or_admin` only | Proposal §12.1 |
| D28-1 | `ProcessRunner` timeout terminated only the direct child; a scanner's subprocesses survived (reproduced: grandchild alive after timeout) | Medium–High | [exec] probe; [test] regression | **Fixed** |
| F-B1 | Enabled profiles for unimplemented adapters accepted jobs (UI only warned) | Medium | [code] `assert_profile_usable` | **Fixed** |
| F-C1 | No rate limiting anywhere in the API | Medium | [code] grep | **Fixed** (per-process) |
| F-D1 | `audit_events`, `finding_status_changes`, `finding_comments`, `scope_approvals` are append-only by convention only; raw SQL or bulk operations can alter them; history cascades with findings or authorizations at DB level | Low–Medium | [code] | Proposal §12.2 |
| F-E1 | `openapi-checks` reads the asset's **current** specification at execution; a document imported between queueing and execution is analysed instead of the queued one | Medium (integrity) | [code] `openapi_checks.load_current_document` | Proposal §12.3 |
| F-F1 | Running jobs cannot be cancelled (only queued) | Low | [code] `cancel_scan_job` | Documented |

## 4. Changes implemented

| Change | Files | Tests |
|---|---|---|
| **D28-1 process-tree termination.** POSIX: scanner starts in its own session/process group; timeout sends SIGTERM to the group, waits the grace period, then SIGKILL; after a normal exit, leftovers in the group are killed. Windows (dev hosts): new process group plus `taskkill /T /F` by absolute System32 path, no shell | `app/workers/execution.py` | `test_runner_timeout_kills_grandchildren` (Windows path executed here; the POSIX path is reviewed but **not executed** on this host) |
| **Unimplemented scanners refused.** `assert_profile_usable` raises 409 "…not available in this release…; no job was queued" when the profile's adapter is not implemented. It sits on the shared path for job creation and **rerun**. No profile row, seed or historical job changes; the worker still refuses any pre-existing job | `app/services/scan_profile_service.py` | 3 API cases (MobSF, Prowler, Kubescape), 2 import adapters via service, implemented profiles still accepted, planned rows and history preserved, rerun refused; worker test now inserts a pre-Day-28 job |
| UI: unimplemented profiles never offered; submission blocked with the reason; warning text updated | `utils/scans.ts`, `utils/assessment.ts`, `ScanJobForm.tsx`, `NetworkAssessment.tsx`, `ScannerAssessment.tsx` | 2 frontend tests |
| **Rate limiting** (`app/core/rate_limit.py`): thread-safe sliding window, memory-bounded (50,000 keys), 429 with `Retry-After`, generic message; setting `RATE_LIMIT_ENABLED` (default on) | `rate_limit.py`, `config.py`, routes `auth`, `scan_jobs`, `reports`, `findings`; `tests/conftest.py` (autouse reset) | 12 tests |

## 5. Tests and exact results [exec]

Engine identity before the DB-backed runs: `current_database()` = **`vapt360_test`**, revision **`f4a1c9e7b2d6`** (via `tests/db_guard`).

```
backend$ venv/Scripts/python.exe -m compileall -q app tests        -> OK
backend$ venv/Scripts/python.exe -m pip check                      -> No broken requirements found.
backend$ WEASYPRINT_DLL_DIRECTORIES=... venv/Scripts/python.exe -m pytest -p no:warnings -rfEs
                                                                   -> 1047 passed in 235.57s
frontend$ npm test                                                 -> 253 passed, 0 failed
frontend$ npx tsc -b --noEmit / npm run lint / npm run build       -> exit 0 / 0 / 0 (600.48 kB bundle)
frontend$ npm ls --depth=0                                         -> no missing/invalid/extraneous
```

`tests/test_day28_security.py` (46 tests) covers:
- scanner availability (8)
- rate limiting (12)
- no mutation routes on history (11)
- audit redaction (1)
- viewer boundaries (10) and analyst boundaries (6)

Covered by earlier suites and re-run today:
- cross-project 404s and isolation via project-scoped routes (Day 26–27)
- expiry, revocation and changed target at creation **and** at the worker (Day 26–27)
- worker cancellation, timeout, lease and stale recovery (`test_worker.py`)
- credential redaction in job errors and API responses (Day 27 D27-1)

## 6. Project-level access isolation assessment

### 6.1 Inventory (generated from the code)

| Area | Routes | Guard today | Ownership resolution |
|---|---|---|---|
| Clients | `POST/GET/PATCH/DELETE /clients[/{id}]`, `POST/GET /clients/{id}/projects` | admin (write) / analyst+admin (read) | Client is above projects |
| Projects | `GET/PATCH/DELETE /projects/{id}` | analyst+admin / admin | Direct |
| Assets | `POST/GET /projects/{id}/assets`; `GET/PATCH/DELETE /assets/{id}`; `GET /assets/{id}/authorization-status` | admin / analyst+admin | `asset.project_id` |
| Authorizations / scope | `POST/GET /projects/{id}/authorizations`; `GET/PATCH /authorizations/{id}`; `revoke`; `scope` (POST/GET/DELETE); `approve`; `approvals` | admin / analyst+admin | `authorization.project_id` |
| Specifications | `POST /assets/{id}/specifications[/validate]`, `GET /assets/{id}/specifications`; `GET /specifications/{id}[/document\|/inventory]`; `archive` | analyst+admin / admin | `spec.project_id` (denormalised) |
| Scan jobs | `POST/GET /projects/{id}/scan-jobs`; `GET /projects/{id}/scan-jobs/{job}/comparison`; `GET /scan-jobs/{id}`; `rerun`; `cancel` | analyst+admin | `job.project_id` |
| Findings | `GET /findings[/summary]`; `GET /findings/{id}[/occurrences\|/history\|/comments]`; `PATCH …/status`; `POST …/comments` | **any authenticated** (read) / analyst+admin | `finding.project_id` |
| Reports | `POST /projects/{id}/reports/{preview,pdf}` | analyst+admin | Direct |
| Audit | `GET /audit-events` | admin | `event.project_id` (nullable) |
| Profiles / users | `GET /scan-profiles[/{id}]`, `GET /users`, `GET /users/me`, `/auth/*` | global | Not project-owned |

**Ownership checks that exist today** [code][test]:
- assets are bound to projects at job creation
- report asset ids are checked against the project
- comparison jobs must be in the URL's project (404 otherwise)
- composite FKs bind occurrences to the same asset as the finding and job
- specifications copy `project_id` from the asset

**What's missing:** any check that the *user* belongs to the project. The id-addressed routes (`/assets/{id}`, `/scan-jobs/{id}`, `/findings/{id}`, `/specifications/{id}`, `/authorizations/{id}`) also leak *existence* across projects (403/200 rather than a uniform 404).

### 6.2 Proposed design [proposal]

- **Model:** `project_members(project_id, user_id, role)`, where `role ∈ {lead, analyst, viewer}`.
- **Global `admin`:** keeps access to everything (operator role) and is audited.
- **Global `analyst` and `viewer`:** access only projects they are members of. The **effective role** is `min(global role, member role)`, so a global viewer can never be promoted by a membership row.
- **One dependency, `require_project_access(project_id, min_role)`.** For id-addressed routes, a resolver loads the resource's `project_id` first (asset, job, finding, specification, authorization). A non-member gets **404** for everything, never 403, so existence never leaks.
- **List endpoints:**
  - `GET /findings` without `project_id` is restricted to the caller's projects.
  - `/clients` lists only clients with at least one visible project.
  - The project switcher in the frontend uses a new `GET /projects` (member-filtered).
- **Management:** `POST/DELETE /projects/{id}/members` (admin or project lead), audited as `project.member_added` / `project.member_removed`.
- **Worker:** unaffected; it acts for the job, which was authorized at queue time.
- **Frontend:** project context filtered by membership; 404 handling already exists.

## 7. Scanner profile availability (after Day 28)

| Profile / adapter | Implemented | Can be queued |
|---|---|---|
| `network-discovery` (Nmap) | Yes | Yes |
| `web-passive` (ZAP baseline) | Yes | Yes |
| `api-passive` (Nuclei) | Yes | Yes |
| `api-openapi-checks` (offline) | Yes | Yes |
| `mobile-static` (MobSF) | No | **No (409)**; worker also refuses |
| `public-cloud-cis-l1` (Prowler) | No | **No (409)** |
| `private-cloud-cis` (Kubescape) | No | **No (409)** |
| `greenbone-import`, `private-cloud-import` (VMware / private cloud) | No (no profile seeded) | **No (409)** even if a profile is created |

**No migration was needed:** availability is derived from the adapter registry, and profile rows keep `is_enabled` so history and API listings are unchanged.

## 8. Rate-limiting assessment

| Endpoint | Limit | Key |
|---|---|---|
| `POST /auth/login`, failures | 5 per 15 min | (client IP, SHA-256 of normalised e-mail), checked **before** the password; a success clears it |
| `POST /auth/login`, all attempts | 30 per 5 min | client IP |
| `POST /auth/register` (when enabled) | 5 per hour | client IP |
| `POST /projects/{id}/scan-jobs` **and** `POST /scan-jobs/{id}/rerun` | 30 per 10 min, shared | user id |
| `POST /projects/{id}/reports/pdf` | 6 per 5 min (each render is up to ~30 s) | user id |
| `POST /findings/{id}/comments` | 30 per min | user id |

- No password-reset or password-change endpoint exists, so nothing to limit there.
- **Lockout safety:** failures are keyed per (IP, account), so an attacker elsewhere cannot lock a user out [test]. Keys contain no e-mail, password or token [test]. Responses are 429 with `Retry-After` and a generic message [test].
- **Client IP:** the direct peer only. `X-Forwarded-For` is not trusted, because no reverse proxy is configured. Behind a proxy, configure trusted-proxy handling first.
- **Limitation:** counters are **per process**. With *N* API processes the effective limit is *N*×; counters reset on restart.

**Multi-instance alternatives (not implemented):**
1. A small PostgreSQL table with an atomic upsert per window. No new infrastructure, but it needs a migration.
2. Redis (already anticipated by `QUEUE_BACKEND=redis_rq`). New service.
3. Limits at a reverse proxy.

Recommendation: (1) when the API is scaled out.

## 9. Audit and history integrity assessment

| Record | Append-only in the app | Update/delete API | Bulk paths | DB protection |
|---|---|---|---|---|
| `audit_events` | Yes (service inserts only) | None (405/404) [test] | None found | FKs `SET NULL` (rows survive deletes) |
| `finding_status_changes` | Yes | None [test] | None | `CASCADE` with the finding |
| `finding_comments` | Yes (Day 24) | None [test] | None | `CASCADE` with the finding |
| `scope_approvals` | Insert; only `invalidated_at`/`invalidation_reason` are ever set | None [test] | None | `CASCADE` with the authorization |

- **Deletion guards:** projects with assets, jobs or authorizations, and clients with projects, cannot be deleted through the API [code], so cascades are reachable only via direct SQL.
- **Audit metadata:** secret-like keys are replaced and values are pattern-redacted; the detail is redacted [test].
- **Actor and timestamp trustworthiness:** `actor_id` comes from the authenticated user or worker id, never from request bodies; `occurred_at` has a DB default, and status history uses the application clock. Clock trust is therefore the host's.

**For the internal MVP, application-level protection is acceptable.** Database triggers are proposed for production (§12.2).

## 10. OpenAPI reproducibility assessment

- **What is recorded today:** the specification version and SHA-256 **actually analysed** are written to the job's `execution.completed` audit metadata [code].
- **Historical comparison:** correct per job (it uses what each job analysed), and a warning is shown when documents differ (Day 26) [test].
- **Rerun:** refused if the current document differs from the original job's recorded hash (Day 26) [test]. It never silently uses the latest.
- **Gap:** a document imported **after queueing but before execution** is the one analysed. The record stays truthful, but the job does not analyse what the user queued, and reproducibility depends on the audit log rather than on the job row. An archived document can't be re-analysed.
- **Recommendation:** an immutable binding on the job row (§12.3).

## 11. Worker and scanner security

| Control | Verified | Evidence |
|---|---|---|
| Lease and heartbeat; lost lease discards results | Yes | `test_worker.py` |
| Authorization re-validation before execution, including **Day 26 target-snapshot check** | Yes | Day 26 unit + Day 27 worker-level E2E (scanner never invoked) |
| Cancellation (queued only; never claimed after cancel) | Yes | Day 27 E2E; running-job cancellation not supported (F-F1) |
| Process timeout and termination | **Fixed (D28-1)** | New test |
| Error redaction (**Day 27 D27-1**) | Yes | Day 27 tests re-run |
| State transitions and duplicate execution prevention (`SKIP LOCKED`, owner check) | Yes | `test_worker.py` |
| Crash recovery (stale lease → failed, never auto-retried) | Yes | `test_worker.py` |
| Argument and shell metacharacter policy | Yes, re-confirmed during the probe (an inline `;` was refused) | [exec] |
| No live scans; fakes only | Yes | — |

## 12. Migration proposals requiring approval (none applied)

### 12.1 `project_members` (access isolation)

- **Table:** `project_members` with `id` UUID PK, `project_id` FK → projects `ON DELETE CASCADE`, `user_id` FK → users `ON DELETE CASCADE`, `role` varchar CHECK `IN ('lead','analyst','viewer')`, `added_by_id` FK → users `SET NULL`, `created_at`.
- **Constraints and indexes:** `UNIQUE(project_id, user_id)`; indexes on `user_id` and `project_id`.
- **Backfill (backward compatible):** create memberships for every existing non-admin user on every existing project, with member role = their global role. That reproduces today's access exactly at deploy time; admins then prune. Alternative (stricter): no backfill and explicit assignment. That would lock analysts out until assigned.
- **Default for new projects:** the creating admin chooses members; creator-lead optional.
- **Upgrade:** create table → backfill → deploy code with the access dependency behind a setting (`PROJECT_ISOLATION_ENABLED`) → enable.
- **Rollback:** disable the setting (instant), then drop the table if needed. No other table is altered.
- **Existing-user impact:** none at backfill; access shrinks only as admins remove memberships.
- **Tests required:**
  - per-route matrix (member / non-member × admin / analyst / viewer) for every route in §6.1
  - uniform 404 for non-members
  - `GET /findings` without `project_id`
  - report, comparison, rerun and comment paths
  - membership audit events
  - frontend project list filtering

### 12.2 History immutability triggers

- `BEFORE UPDATE OR DELETE` triggers raising on `audit_events`, `finding_status_changes` and `finding_comments`.
- `BEFORE UPDATE` on `scope_approvals` allowing only `invalidated_at` / `invalidation_reason` to change from NULL.
- **Interaction:** `SET NULL` FKs on `audit_events` (user, project, job, asset deletion) perform UPDATEs. The trigger must permit FK-driven nulling (allow updates that only null those columns), or the FKs must change to `NO ACTION` with deletion guards. Cascading deletes of comments and history with a finding require an allowance when the parent row is being deleted, or `RESTRICT` plus archive-only findings.
- **Rollback:** drop the triggers.
- **Tests:** UPDATE/DELETE via raw SQL raises; normal flows unaffected; FK nulling still works.

### 12.3 Immutable OpenAPI specification binding

- **Columns:** add `scan_jobs.specification_id` (FK → `api_specifications.id`, `ON DELETE RESTRICT`, nullable) and `scan_jobs.specification_sha256` (char 64, nullable), plus `CHECK (scanner <> 'openapi-checks' OR specification_id IS NOT NULL)` for new rows (`NOT VALID`, or enforced in the app for legacy rows).
- **Queue time:** the current specification is captured; none → 422.
- **Worker:** loads **that** version (archived still allowed for analysis), verifies the hash, and fails safely otherwise.
- **Rerun:** reuses `specification_id` (exact input) instead of comparing with "current".
- **Backfill:** from `execution.completed` metadata where present; otherwise left NULL (legacy).
- **Rollback:** drop the columns.
- **Tests:**
  - queue v1 → import v2 → worker analyses v1
  - rerun reuses v1
  - deleting a bound version is refused
  - legacy NULL rows still display
- The same pattern serves MobSF builds (`mobile_build_id`, Phase A design).

## 13. Remaining production-readiness gaps

1. **Project isolation (F-A1/F-A2), the highest risk.**
2. Rate limits are per process (§8).
3. History immutability is not enforced by the database (§12.2).
4. OpenAPI binding not on the job row (§12.3).
5. Running jobs cannot be cancelled.
6. Development DB 3 migrations behind; no browser walkthrough; no DOM tests.
7. No live scanner validation (lab run not approved); POSIX process-group kill reviewed but not executed on this Windows host.
8. Mobile, public-cloud and private-cloud categories not implemented.
9. Deployment hardening: containerised API (Pango), TLS, secrets management, backups, trusted-proxy configuration for rate limiting.

## 14. Day 29 recommendations (prioritised)

1. **(P1, approval)** Approve §12.1 and implement project membership with the backfill and the feature flag.
2. **(P1, operator)** Migrate the development DB (`alembic upgrade head`), set `PDF_NATIVE_LIBRARY_DIR`, and do a browser walkthrough including the new 429 and "not available" messages.
3. **(P2, approval)** Approve §12.3 (specification binding) and §12.2 (triggers).
4. **(P2)** Run the worker test suite inside the Linux worker image, so the POSIX process-group kill executes for real (no live scan needed).
5. **(P3)** Decide on a shared rate-limit store before scaling out; documentation and deployment checklist for Day 30.

## 15. Final Git status

- Branch `main`, HEAD `5c5dc7c`; **0 staged**; no commit, push, branch, reset, stash or checkout. All earlier work preserved.
- **Day 28 changes:**
  - **backend:** `app/core/rate_limit.py` (new), `app/core/config.py`, `app/api/routes/{auth,scan_jobs,reports,findings}.py`, `app/services/scan_profile_service.py`, `app/workers/execution.py`, `tests/conftest.py` (autouse limiter reset only; DB guard untouched), `tests/test_worker.py`, `tests/test_day28_security.py` (new)
  - **frontend:** `utils/scans.ts`, `utils/assessment.ts`, `utils/scans.test.ts`, `utils/assessment.test.ts`, `components/scans/ScanJobForm.tsx`, `pages/NetworkAssessment.tsx`, `pages/ScannerAssessment.tsx`
  - this report
- **Databases:** test DB only (rolled-back transactions). Development DB not connected. **Migrations:** none created or applied.
- **Scanners, workers, containers, MobSF:** none started; Docker untouched; no images pulled. The only processes started were the local Python probe (cleaned up) and the test runs. **External services, API keys, paid dependencies:** none.
