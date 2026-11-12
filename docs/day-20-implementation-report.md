# Day 20 — Scan profiles and scan job management (frontend)

Date: 12 November 2026. Git HEAD `0b6f892` (unchanged); nothing staged,
committed or pushed. No backend file was modified on Day 20; no migration;
no scanner, worker or queue process was started at any point. Development
database verified unchanged at the end (1 user, all other tables 0, revision
`c41f7b92d5e8`); test database `vapt360_test` verified empty at the end.

## 1. Repository state

| Item | Value |
|---|---|
| HEAD | `0b6f892` (feat: implement VAPT360 foundation and security hardening) |
| Staged | 0 files |
| Working tree | 139 uncommitted paths (Days 11–20 work preserved) |
| Day 20 new files | 9 (listed in §3) |
| Day 20 modified files | 4 (listed in §3) |
| Backend changes | none |

## 2. Backend contract (read from source, then exercised against `vapt360_test`)

Read in `backend/app/api/routes/scan_profiles.py`, `scan_jobs.py`,
`services/scan_job_service.py`, `services/scan_profile_service.py`,
`scanners/registry.py`, `schemas/scan_job.py`, `schemas/scan_profile.py`.

| Endpoint | Role guard | Behaviour used by the UI |
|---|---|---|
| `GET /scan-profiles?module&include_disabled` | analyst/admin | read-only catalogue seeded by migration; `adapter_implemented`, `is_enabled`, `supported_asset_types` (adapter capabilities ∩ module asset types, computed server-side) |
| `GET /scan-profiles/{id}` | analyst/admin | profile drawer |
| `POST /projects/{id}/scan-jobs {asset_id, profile_id, config_overrides?}` | analyst/admin | 201 queued; 409 `Scan not authorized (<reason>): <detail>`; 422 asset type unsupported / asset of another project / disabled profile; 503 queue unavailable |
| `GET /projects/{id}/scan-jobs?status&limit&offset` | analyst/admin | array (no total) — list page, dashboard card |
| `GET /scan-jobs/{id}` | analyst/admin | detail drawer, bounded polling while non-terminal |
| `POST /scan-jobs/{id}/cancel {reason?}` | requester or admin | only `queued`; 403 other requester; 409 not queued |
| `GET /assets/{id}/authorization-status?module=` | analyst/admin | wizard step 4: the server's decision for the chosen asset+module |
| `GET /audit-events?project_id=` | analyst/admin | `scan_job.queued` / `scan_job.cancelled` written by the service (verified) |

Statuses: `queued → running → completed | failed`, `queued → cancelled`.
The queue is database-backed: with no worker process a queued job is never
claimed, which is what makes browser verification safe. Profiles cannot be
created, edited or deleted over HTTP (no such routes) and the UI says so.

No gap required a backend change. Documented limitations of the contract
(not defects): no `total` on the job list, no progress percentage, no
findings count on a job, `GET /scan-profiles` is 403 for viewers (so the
Scan Center is an error state for them, by design).

## 3. Files

### Created

- `frontend/src/services/scanProfiles.ts` — `ScanProfile`, `listScanProfiles({module, include_disabled})`, `getScanProfile`
- `frontend/src/services/scanJobs.ts` — `ScanJob`, `ScanJobStatus`, `SCAN_JOB_STATUSES`, `createScanJob`, `listProjectScanJobs`, `getScanJob`, `cancelScanJob`, `MAX_JOB_PAGE`
- `frontend/src/utils/scans.ts` — `moduleLabel`, `jobStatusLabel`/`jobStatusHint`, `isTerminal`, `canCancel(job, user)`, `jobDuration`, `profilesForAsset`/`assetsForProfile` (use the server's `supported_asset_types`), `configSummary`, `parseNotAuthorized`, `scanJobErrorMessage`
- `frontend/src/components/scans/ScanJobForm.tsx` — 5-step wizard drawer: project (from context) → asset of that project → profile (only those whose server list contains the asset's type) → server authorization decision for asset+module (`Approved` with SOW reference / `Excluded from scope` / `Not included in approved scope` / no authorization) → review with explicit confirmation → `POST`. 409/422 from the server are shown verbatim and re-evaluate the decision.
- `frontend/src/pages/ScanProfiles.tsx` — Scan Center (`#/scan-center`, `#/scan-center/:profileId`): cards, module filter, "include disabled", profile drawer (key, adapter, asset types, bounded config, enabled, honest note that a profile is a bounded tool run, not a penetration test), "Queue scan job" for analyst/admin
- `frontend/src/pages/ScanJobs.tsx` — Scan History (`#/scan-history`, `#/scan-history/:jobId`): project-scoped list, server status filter, client search, detail drawer (asset link, profile, module, authorization link, approval revision, queued/started/finished, run time, worker, config, job id, "What next"), bounded polling (10 s, only while non-terminal, cleared on unmount/terminal), cancel confirmation with optional reason
- `frontend/src/hooks/useRecentScanJobs.ts` — dashboard "Recent Scan Activity" from the API for the selected project (demo rows, labelled, only when no project is selected)
- `frontend/src/services/scans.test.ts` (6 tests), `frontend/src/utils/scans.test.ts` (7 tests)

### Modified

- `frontend/src/App.tsx` — routes for `scan-center` and `scan-history`, cross-navigation (asset, authorization, projects, queued job → its history entry)
- `frontend/src/pages/PlaceholderPage.tsx` — the two placeholders removed
- `frontend/src/components/dashboard/RecentScansTable.tsx` — `live` prop (loading/error/empty states; demo label only when not live)
- `frontend/src/pages/Dashboard.tsx` — wired to `useRecentScanJobs`

## 4. Role behaviour (verified in the browser and via the API on `vapt360_test`)

| Role | Scan Center | Queue | Scan History | Cancel |
|---|---|---|---|---|
| admin | full | yes | full | any queued job |
| analyst | full | yes (backend allows analysts) | full | own queued jobs; another user's → 403 (verified) |
| viewer | 403 → error state, no Queue button | no | 403 → error state | no |

The UI never widens the backend: the Queue button is gated by the same
analyst/admin predicate the route uses; the decision step is the server's
answer, not a client-side guess; the server's 409/422 are the final word.

## 5. Tests and static checks (executed, final run after teardown)

- `npm test` — 133 passed, 0 failed (120 existing + 13 new)
- `tsc -p tsconfig.app.json --noEmit` — clean
- `eslint .` — 0 problems
- `npm run build` — OK; `dist` rebuilt with the default API URL (0 references to the test port)

## 6. Browser verification (executed — headless Edge via DevTools protocol)

Environment: API on `127.0.0.1:8001` bound to `vapt360_test` (the helper
asserts the URL ends in `vapt360_test` before starting; no worker), `vite
preview` on 4173 built with `VITE_API_BASE_URL=http://127.0.0.1:8001`,
served bundle hash checked against `dist` before the run. Temporary admin,
analyst and viewer accounts existed only in `vapt360_test`.

Journey `journeys_scans.mjs` — final run **42 passed, 0 failed**, no runtime
exceptions, only the 3 expected HTTP errors (409, 422, 403):

1. Admin login; setup through the API: client, project, 3 assets (A included, B explicitly excluded with reason, C never listed), authorization approved (snapshot v1).
2. Scan Center lists the seeded profiles; profile drawer shows module, adapter, asset types, bounded config, the scope note; deep link `#/scan-center/<id>`.
3. Scan History scoped to the project, empty state.
4. Wizard: project from context; asset list contains only this project's assets; the offered profiles for a `domain` asset equal exactly the server's profiles that list `domain` in `supported_asset_types` (one: Network polite discovery — ZAP lists only `web_application`).
5. Decision step: B → "Excluded from scope", submit disabled; C → "Not included in approved scope", submit disabled; A → "Approved for assessment" with the SOW reference.
6. Direct API cross-checks: B → `409 Scan not authorized (asset_excluded): …`; unsupported profile for a domain → 422.
7. Review shows project, asset, profile, module, config; submit disabled until the confirmation box is ticked; 201 → drawer opened at `#/scan-history/<id>`; server row: `queued`, `authorization_id` and `scope_approval_id` recorded, `worker_id null`, `started_at null`.
8. Detail drawer: asset, profile, module, authorization link, queued time, config, next action. List shows the job; server status filter `completed` → none.
9. Cancel through the UI: exactly one visible "Cancel job" button; nested confirmation dialog with reason field; after confirm the drawer shows **Cancelled**, "Cancelled before it started", auto-refresh off, no visible Cancel button (within ~1 s). Server: `cancelled`, `cancelled_at` set, never started, no worker. Audit: `scan_job.queued` and `scan_job.cancelled`. Second cancel → 409.
10. Dashboard: "Latest scan jobs of Day20 Project … (from the API)", the cancelled job listed, no demo label.
11. Analyst: sees jobs and the Queue button; reads 200; cancelling another user's job → 403. Viewer: profiles/jobs/create all 403; error state; no Queue button.
12. Regressions: `#/clients`, `#/projects`, `#/assets`, `#/authorizations`, `#/vulnerabilities` render.
13. Responsive 360 / 768 / 1366 px (Scan Center, Scan History with drawer): no horizontal overflow.

Two checks failed in earlier runs and were traced to the test script, not
the product: (a) the confirm dialog's own "Cancel job" button is in the DOM
(inside the drawer) while closed, and the script's text-based click hit it
directly — a user cannot click a hidden button; the script now clicks only
visible buttons and confirms inside the inner open dialog; (b) the dashboard
assertion read the rows before they had loaded. Both are documented so the
journey can be reused.

Not verified in the browser (would require a worker): the `running` state,
the 10 s polling against a changing job, `completed`/`failed` rendering,
`error_message` display. These paths are exercised only by unit tests of the
pure helpers and by reading the code.

## 7. Security review (Day 20 surface)

- No scanner is reachable from the frontend; the only effect of the UI is a `queued` row that an authorized worker may later claim after re-validating the authorization.
- Authorization and scope checks live in the service (`ScanJobService.create` → scope evaluation → 409) and are shown, never bypassed; `config_overrides` is sent only when a user supplies values (none in the wizard today — profiles bound the run).
- Role gating mirrors the backend; viewer paths return 403 and render error states without leaking data.
- Cancel requires confirmation; the server enforces requester-or-admin and `queued` only.
- No secrets, tokens or credentials are rendered or logged; the journey credentials file was deleted during teardown.

## 8. Database state

| DB | Before | After |
|---|---|---|
| `vapt360` (dev, `127.0.0.1:5433`) | rev `c41f7b92d5e8`, users 1, others 0 | identical (checked read-only; user list unchanged) |
| `vapt360_test` | 0 rows everywhere | 0 rows everywhere (journey rows deleted per run; 3 temporary users removed) |

Processes: test API (uvicorn 8001) and `vite preview` (4173) stopped; all
headless Edge instances started by the journey scripts stopped (identified by
the scratchpad `--user-data-dir`; the user's own Edge windows were not
touched). No worker, scanner or Docker action was taken; the DPDPA resources
and the unhealthy egress proxy were not touched.

## 9. Known limitations and remaining work

- No job count/total from the API → pagination is "load more" style via limit/offset without a total.
- No progress percentage or findings count per job (not in the response); the drawer shows what the server knows.
- Worker-driven states (`running`, `completed`, `failed`) are unverified in the browser; a Day 21+ session with an isolated mock-adapter worker against `vapt360_test` would close that gap.
- Profiles are read-only by design; a future admin UI would need new backend routes.
- Scan Center is a 403 error state for viewers because the backend restricts `GET /scan-profiles`; if viewers should browse profiles, that is a backend policy decision.
