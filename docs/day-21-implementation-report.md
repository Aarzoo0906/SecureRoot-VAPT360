# Day 21 — Phase 2: Nmap network assessment frontend (Option A, frontend only)

Date: 12 November 2026. Git `main`, HEAD `5c5dc7c` unchanged; nothing staged,
committed or pushed. **No backend file, migration, worker, adapter, Nmap
argument or authorization rule was modified.** No scanner or worker was
started; no live scan occurred. Development database verified unchanged at
the end; test database `vapt360_test` verified empty (0 rows in every table).

Reconnaissance baseline: `docs/day-21-reconnaissance-report.md` (read in full).

## 1. Files

### Created
| File | Purpose |
|---|---|
| `frontend/src/pages/NetworkAssessment.tsx` | the Network Security Assessment page on the existing `network-security` key: intro + safety notice, project gate, asset step, profile step, authorization review, configuration/restrictions/warnings, confirmation, history, shared job drawer with network results |
| `frontend/src/components/network/NetworkAssetSelector.tsx` | table of the project's `domain` / `ip_address` / `network_range` assets with the backend decision per asset (module `network`) and range size |
| `frontend/src/components/network/NmapProfileSelector.tsx` | cards for enabled network profiles whose server-reported `supported_asset_types` include the asset's type; config translated per profile |
| `frontend/src/components/network/NetworkAuthorizationReview.tsx` | the backend decision verbatim: eligibility, reason, detail, reference, approval version, evaluations |
| `frontend/src/components/network/NetworkAssessmentConfirmation.tsx` | `ConfirmDialog` restating project, asset, type, profile, authorization + approval, configuration and warnings; acknowledgement required |
| `frontend/src/components/network/NetworkResultsNotice.tsx` | results section: retention limitation (verbatim), Nmap-derived findings for the asset, admin-only execution summary |
| `frontend/src/components/network/NetworkExecutionSummary.tsx` | renders the five audit counters (admin) or failure/timeout detail; 403 shown as a permission answer |
| `frontend/src/components/scans/JobDetailDrawer.tsx` | the Day 20 job drawer, moved out of `ScanJobs.tsx` unchanged in behaviour, plus an optional `extra` render slot |
| `frontend/src/services/auditEvents.ts` | `listAuditEvents()` for `GET /audit-events` (admin-only; documented in the header) |
| `frontend/src/utils/network.ts` | pure helpers: network asset types (no `host`), profile filter, `checkRange`/`rangeWarning` (/24, /120 caps), `RANGE_SCOPE_WARNING`, `describeNmapConfig`, `NMAP_FIXED_RESTRICTIONS`, `executionSummary`, `INVENTORY_LIMITATION` |
| `frontend/src/utils/exclusive.ts` | `runExclusive(lock, fn)` — synchronous re-entry guard for submit handlers |
| `frontend/src/utils/network.test.ts` (12), `frontend/src/services/auditEvents.test.ts` (3), `frontend/src/utils/exclusive.test.ts` (2) | tests (17 new) |

### Modified
| File | Change |
|---|---|
| `frontend/src/App.tsx` | `network-security` route → `NetworkAssessmentPage`; deep link `#/network-security/<jobId>`; navigation callbacks to assets/authorizations/findings/projects |
| `frontend/src/pages/PlaceholderPage.tsx` | `network-security` placeholder entry removed |
| `frontend/src/pages/ScanJobs.tsx` | imports the shared `JobDetailDrawer` (the component body moved; no behaviour change) |
| `frontend/src/components/scans/ScanJobForm.tsx` | **defect fix**: submit now guarded by `runExclusive` (see §9) |

## 2. API endpoints used (all confirmed in backend source; none invented)

| Endpoint | Role (backend) | Used for |
|---|---|---|
| `GET /api/v1/projects/{id}/assets?limit=200` | analyst, admin | asset step (filtered client-side to the three network types) |
| `GET /api/v1/assets/{id}/authorization-status?module=network` | analyst, admin | per-asset decision (one request per listed asset, capped at 100) |
| `GET /api/v1/scan-profiles?module=network` | analyst, admin | profile step |
| `POST /api/v1/projects/{id}/scan-jobs {asset_id, profile_id}` | analyst, admin | submission (no `config_overrides` are ever sent) |
| `GET /api/v1/projects/{id}/scan-jobs?limit=200` | analyst, admin | history (filtered client-side to `module === "network"`; the API has no module filter) |
| `GET /api/v1/scan-jobs/{id}` | analyst, admin | drawer, 10 s bounded polling while non-terminal |
| `POST /api/v1/scan-jobs/{id}/cancel` | requester or admin, queued only | drawer cancel (unchanged Day 20 flow) |
| `GET /api/v1/findings?project_id&asset_id&scanner=nmap-discovery&sort=severity&limit=20` | any authenticated | Nmap-derived findings for the job's asset |
| `GET /api/v1/audit-events?scan_job_id=&limit=100` | **admin only** | execution summary counters (requested only when the user is admin and the job is terminal) |

No network-inventory endpoint exists and none was invented. Findings have no
`scan_job_id` filter; the page says so and links through asset + scanner.

## 3. Actual role permissions (as enforced by the backend, mirrored in the UI)

| Role | Page | Queue | Cancel | Audit summary |
|---|---|---|---|---|
| admin | full | yes | any queued job | yes (counters) |
| analyst | full | yes (backend allows analysts) | own queued jobs | no — UI shows "visible to administrators only"; API returns 403 (verified) |
| viewer | project read is refused (403) → `ProjectProvider` drops the context → "No project selected"; assets/profiles/jobs/audit/create all 403 (verified) | no | no | no |

## 4. Network assessment workflow (implemented)

1. Project from `ProjectProvider`; empty state + "Go to Projects" otherwise, no submission control.
2. Asset: table of network assets of the active project only; type, target, address count, backend decision (reason + reference).
3. Profile: enabled network profiles supporting the asset type; name, description, key, adapter, Integrated/Planned, translated configuration, server asset-type list (`host` labelled "not registrable via the API").
4. Authorization review: the server's decision for asset + module `network` — eligible/not, reason, detail, reference (link to the authorization), approval version, evaluations.
5. Configuration: translated rows with the Nmap meaning (`--top-ports`, `-T2/-T3` + fixed rate cap, `-Pn`, `-sV --version-intensity 2`, `--host-timeout`), the fixed-restrictions list, and warnings.
6. Confirmation dialog (existing `ConfirmDialog`): all facts + warnings; Confirm disabled until acknowledged and only when the decision is approved.
7. Submit through `createScanJob`; toast with job id and backend status; history refreshed; drawer opened at `#/network-security/<jobId>`.
8. Monitor through the shared drawer (status, hints, times, worker, effective config, error message; polling only while non-terminal).
9. Results section (see §7).
10. Findings navigation: per-finding deep link `#/vulnerabilities/<id>` and "Findings page".

## 5. Nmap configuration presentation

Only `NmapScanConfig` keys are interpreted (`port_set`, `ports`, `timing`,
`host_discovery`, `service_detection`, `max_duration_minutes`); unknown keys
are shown verbatim as "additional profile key". There is no input for any
Nmap option, no free-text command, no override field; the request body is
`{asset_id, profile_id}` only. The "Fixed by the platform" list reproduces
the adapter's policy (TCP connect only, no scripts, no `-p-`, polite/normal
with fixed rate caps, /24 and /120 range caps, target only from the asset,
allowlisted executable without a shell).

## 6. Network-range warnings

* Whenever the selected asset is a `network_range`, the page and the
  confirmation show, verbatim: *"Network-range authorization is currently
  evaluated at the asset level. Individual excluded IP assets inside an
  approved network range may not be excluded by the current Nmap execution
  configuration. Confirm the authorized range and exclusions before
  proceeding."*
* `rangeWarning()` pre-warns for IPv4 prefixes < /24 and IPv6 < /120:
  "The job can be queued, but the worker will refuse it as an unsupported
  target before anything is scanned." The wording states the backend is
  authoritative; the UI does not block submission on it (verified: the /16
  asset is still "eligible" per the backend and the warning appears).

## 7. Network inventory retention limitation and findings integration

* Every job drawer on this page shows, verbatim: *"Detailed host and port
  inventory is not currently retained by the platform. Available results are
  limited to persisted vulnerability findings and execution summary
  information where accessible."*
* Administrators: once the job is terminal, `GET /audit-events?scan_job_id=`
  is read and the `execution.completed` counters (hosts total/up/down, open
  ports, services identified) or the failure/timeout detail are shown; "No
  execution event is recorded" when the job never executed (cancelled /
  refused). Partial counters are never extrapolated.
* Analysts/viewers: the audit endpoint is not called; the section states the
  counters are visible to administrators only.
* Findings: listed per asset + `scanner=nmap-discovery`, with the explicit
  note that only selected risky services become findings and that the list
  covers every Nmap run of the asset, not one job (no `scan_job_id` filter;
  list items carry no job id). No hosts, ports or inventory are fabricated.

## 8. Tests and checks (executed)

| Check | Result |
|---|---|
| `npm test` | **150 passed, 0 failed** (133 before Day 21 + 17 new) |
| `npx tsc -b --noEmit` | clean |
| `npx eslint .` | 0 problems |
| `npm run build` | OK; final `dist` built with the default API URL (0 references to the test port) |
| Backend tests | not re-run on Day 21 (no backend change); latest executed result remains 796 passed (earlier today, bound to `vapt360_test`) |

New tests cover: network asset selection (no `host`), profile compatibility,
range validation helper, verbatim warning wording, configuration
presentation (default, custom ports/normal/-Pn/-sV, unknown keys, fixed
restrictions), execution summary extraction (completed / failed / timed out
/ none / partial), audit service (query, 403), 403/409/422/network error
messages, and duplicate-submission prevention (`runExclusive`).

## 9. Browser verification (executed — headless Edge via DevTools protocol)

Preflight: `TEST_DATABASE_URL` → `127.0.0.1:5433/vapt360_test` and the bound
`current_database()` = `vapt360_test`; dev DB `vapt360` at 1 user, rev
`c41f7b92d5e8`; host `SCANNER_EXECUTABLES` empty; `nmap` not installed on the
host; no `vapt360-worker` container exists; the only uvicorn on the host is
the user's own dev API on 8000 (left untouched). Test API on 8001 (helper
asserts the URL ends in `vapt360_test`; no worker), `vite preview` on 4173,
served bundle hash checked against `dist`. Temporary admin, analyst and
viewer accounts existed only in `vapt360_test`.

`journeys_network.mjs` — final run **47 passed, 0 failed**, no runtime
exceptions, only the 8 expected HTTP errors (403/409/422):

1. Admin login; fixtures via API: client, project, assets (approved IP `192.0.2.10`, excluded domain, approved `/24`, approved `/16`, a web application), authorization approved.
2. Page renders title, description, safety notice; **without a project**: empty state, "Go to Projects", no submission control.
3. With project: 4 network assets listed, web app excluded; per-asset backend decisions (Approved + SOW ref, Excluded).
4. Excluded asset → profile step lists the seeded profile with config → "Not eligible — Excluded from scope", queue button disabled, "Blocked by the authorization decision".
5. `/24` range → eligible with reference and approval v1; configuration card (Top 100 ports, `-T2`, 50 packets, service detection off, `--host-timeout 3600s`, fixed restrictions incl. `-sT` and `--script`); **range scope warning verbatim**; no oversize warning; 256 addresses.
6. `/16` range → oversize warning naming the `/24` cap and the worker's refusal; still eligible per backend.
7. IP asset → eligible, no range warnings; confirmation lists project, asset, type, profile, "approved under SOW-… · approval v1", configuration; Confirm disabled until acknowledged; **two clicks in one tick → exactly one job** (server-verified); drawer opens at `#/network-security/<jobId>` with Queued; server row: `queued`, `nmap-discovery`, authorization + approval ids, `worker_id null`, `started_at null`.
8. Drawer: retention limitation verbatim; admin summary "appears once the job reaches a terminal state"; "No Nmap-derived findings"; effective config translated; "What next".
9. History table: the job with status and created time; no "%" anywhere.
10. Cancel via the visible drawer button → nested confirm → Cancelled; admin audit consulted → "No execution event is recorded"; server: cancelled, never started, no worker.
11. Direct API: excluded asset 409; web app with the nmap profile 422; `config_overrides: {extra_args: "-sS"}` 422; no extra job recorded.
12. Analyst: page, assets, decisions and deep-linked drawer load; results section hides the admin summary ("visible to administrators only"); audit API 403, profiles/decision 200; queue control reachable.
13. Viewer: project context refused → "No project selected", no queue control, no asset data; assets/profiles/jobs/audit/create all 403.
14. Regressions (admin): dashboard, clients, projects, assets, authorizations, scan center, vulnerabilities, scan history with the shared drawer (Cancelled, no visible Cancel button).
15. Responsive 360 / 768 / 1366 px: page + drawer and the fully expanded workflow, no horizontal overflow.

Not browser-verified (would require a worker): `running`, `completed`,
`failed` states and the populated counters panel. These paths rely on unit
tests (`executionSummary`, drawer logic unchanged from Day 20) and the Day 11
fake-runner worker tests.

**Defect found and fixed during verification.** The first run created two
jobs 1 ms apart from a programmatic double-click: the submit handler guarded
on React `busy` state, which both clicks read before any re-render. Fixed
with a synchronous ref guard (`runExclusive`) in the new page and in the
Day 20 `ScanJobForm`, with a unit test; re-verified in the browser (one job).
Two other failures were script bugs (an async helper interpolated into a
DOM expression; the viewer's honest empty state not anticipated) — no
product change.

## 10. Security review

| Concern | Status |
|---|---|
| Network-range authorization | backend decision shown verbatim; `/24` cap pre-warned, backend authoritative |
| Asset-level exclusion behaviour | verbatim warning on every range configuration and in the confirmation; not minimised |
| Profile compatibility | from the server's `supported_asset_types`; `host` never offered as an asset |
| Job creation authorization | decision from `GET …/authorization-status`; creation re-validated by the service (409 verified); worker re-validates (unchanged) |
| Command injection / Nmap arguments | no user input reaches the request beyond asset and profile ids; argv is built server-side; smuggling probe 422 verified |
| Cross-project access | assets and jobs listed per project; backend rejects foreign assets (422) |
| Admin-only audit visibility | UI never calls `/audit-events` for non-admins; 403 rendered as a permission answer |
| Sensitive error messages | server `detail` strings are mapped through `scanJobErrorMessage`; no tokens/credentials rendered or logged |
| Duplicate job submission | fixed (`runExclusive`), server-verified single job |

No existing control was weakened; the Day 19 test-database guard is unchanged.

## 11. Database verification

| DB | Before | After |
|---|---|---|
| `vapt360` (dev) | rev `c41f7b92d5e8`, users 1, others 0 | identical (read-only check at the end) |
| `vapt360_test` | 0 rows | 0 rows (journey trees deleted per run, one leftover tree found and deleted, 3 temporary users removed, `journey.env` deleted) |

Processes: test API (8001) and `vite preview` (4173) stopped; all headless
Edge instances started by the journey (identified by the scratchpad
`--user-data-dir`) stopped; the user's own Edge windows and dev API untouched.
No migration, worker, scanner or Docker action.

## 12. Known limitations

* Per-host/per-port inventory is not retained by the platform; the page says so and shows only persisted findings and (admin) summary counters.
* Execution summary is admin-only because `GET /audit-events` is admin-only.
* Findings cannot be tied to a single job from the list; association is asset + scanner, stated in the UI.
* History is the project's job list filtered client-side to the network module (≤200 most recent jobs); no module filter exists server-side.
* Per-asset decisions are fetched individually (capped at 100 assets per project).
* The `/24` range cap is enforced by the worker; the UI only pre-warns.
* Worker-driven states remain unverified in the browser under the no-worker rule.

## 13. Future backend work (not done; requires separate approval)

* `network_observations` table + migration, written by the worker alongside findings, and `GET /scan-jobs/{id}/inventory` (analyst/admin, project-scoped, paginated) → real inventory UI.
* `scan_job_id` filter on `GET /findings`, or `last_scan_job_id` on list items.
* Analyst-readable execution summary (e.g. a `summary` field on `ScanJobResponse`) instead of admin-only audit reads.
* `module` filter on `GET /projects/{id}/scan-jobs`.
* Early `check_target` (range cap) at job creation; optional `--exclude` of excluded single-IP assets inside an approved range, if the policy decides so.
