# Day 22 — Phase 2: Web (OWASP ZAP) and API (Nuclei) assessment frontend

Date: 12 November 2026. Git `main`, HEAD `5c5dc7c` unchanged; nothing staged,
committed or pushed; Day 21 work and the Day 22 reconnaissance report
preserved. **No backend, migration, worker, adapter, template, manifest or
environment file was modified. No ZAP, Nuclei, Nmap, worker or Docker
scanner service was started; no live scan; no development-database write;
no test accounts or records were created** (browser verification used a
mocked API inside the headless browser — see §9).

## 1. Summary

One descriptor-driven page (`ScannerAssessmentPage`) now serves the two
sidebar keys `web-security` (OWASP ZAP baseline, `web_application`,
`web-passive`) and `api-security` (Nuclei allowlisted templates, `api`,
`api-passive`). It reuses the Day 21 pattern end to end: project context →
scanner → compatible assets with the backend's per-asset decision → server
profile → behaviour / restrictions / effective configuration / warnings →
acknowledgement in a `ConfirmDialog` → `POST /projects/{id}/scan-jobs
{asset_id, profile_id}` → shared `JobDetailDrawer` with a scanner-specific
results section → client-side filtered history. The two scanners are
presented as distinct integrations with their own asset types, limits and
honesty notes; nothing user-controllable reaches the scanner.

## 2. Files

### Created
| File | Purpose |
|---|---|
| `frontend/src/utils/assessment.ts` | `ScannerDescriptor` type, `ZAP_DESCRIPTOR`, `NUCLEI_DESCRIPTOR`, `describeZapConfig`, `describeNucleiConfig`, template inventory constants, verbatim warnings, `compatibleAssets`, `compatibleProfiles`, `isDescriptorJob`, `submissionBody`, `submissionBlockers`, `findingsFilter`, `canViewRunSummary`, `privateTargetWarning`, `runSummary` |
| `frontend/src/utils/assessment.test.ts` | 17 tests (see §8) |
| `frontend/src/pages/ScannerAssessment.tsx` | the generic page; remounts on page/project change (keyed), so scanner and project switching reset the selection |
| `frontend/src/components/assessment/ScannerPicker.tsx` | scanner cards (module, adapter, profile key, compatible asset types) |
| `frontend/src/components/assessment/ScannerCapabilityPanel.tsx` | "What a run does", "Fixed by the platform", Nuclei template inventory, effective configuration rows, warnings |
| `frontend/src/components/assessment/AssessmentConfirmation.tsx` | confirmation dialog (project, asset, type, scanner, profile, decision + approval version, configuration, warnings, acknowledgement) |
| `frontend/src/components/assessment/AssessmentResults.tsx` | results section in the drawer: scanner results note, Nuclei zero-findings warning, admin-only run facts, Vulnerabilities link; no per-job findings list |

### Modified
| File | Change |
|---|---|
| `frontend/src/App.tsx` | `web-security` / `api-security` → `ScannerAssessmentPage` with `/<jobId>` deep links |
| `frontend/src/pages/PlaceholderPage.tsx` | the two placeholder entries removed |
| `frontend/src/components/network/NetworkAuthorizationReview.tsx` | optional `module` prop (display only; default `network` — Day 21 behaviour unchanged) |

Day 21 files (`JobDetailDrawer`, `runExclusive`, `auditEvents.ts`,
`NetworkAssessment.tsx`, …) are reused unchanged.

## 3. Architecture and reuse

* Descriptor = data, not code paths: both pages render the same components; the descriptor supplies module, scanner id, asset types, texts, `describeConfig` and the audit keys to show.
* Reused: `ProjectProvider`, `AuthProvider`, `useToast`, `useResource`, `Table`, `Card`, `Drawer`/`JobDetailDrawer` (+`extra`), `ConfirmDialog`, `StatusBadge`, `States`, `NetworkAuthorizationReview`, `runExclusive`, services `assets`, `scanProfiles`, `scanJobs`, `auditEvents`, utils `scans`, `assets`, `findings`.
* No new service: every endpoint used already had a typed client.

## 4. ZAP workflow and restrictions (as displayed)

Behaviour: context limited to the asset's origin → traditional spider with `subtreeOnly` within depth/children/time → passive scan of received responses → alerts read, normalised, then alerts and context deleted (best effort) → false positives and off-origin alerts dropped, evidence redacted → standard ingestion.
Restrictions shown: no active scanning (`ascan` refused by the client), no authentication/forced user/scripts/breakpoints/replacer, no AJAX spider or API import or custom headers, spider depth 1–5 / up to 50 children / up to 10 min, overall deadline 5–60 min, egress only via the proxy (80/443, public), ZAP ≥ 2.14, API key never leaves the worker, run stats admin-only.
Configuration rows for the seeded profile: Mode Passive · Crawl depth 3 · Children per node 10 · Crawl time 2 min · Alert cap 500 · Follow redirects Yes · Maximum duration 60 min (bounds from `ZapBaselineConfig` shown in the notes).
Warnings (verbatim): *"ZAP Baseline crawls the asset's origin subtree, not just its homepage. Confirm that the complete origin subtree is included in the approved assessment scope."* · *"Passive scanning only. This workflow does not perform active exploitation or authenticated scanning."* · worker-time private-target note ("Queueing succeeds first; such a job then fails with 'unsupported target' before anything is scanned") plus a heuristic pre-warning when the asset host looks private/internal.

## 5. Nuclei workflow and restrictions (as displayed)

Inventory panel: **Nuclei 3.11.1, nuclei-templates v10.5.1; enabled HTTP templates: 3** (Missing security headers, Technology detection, OPTIONS method, each with its file and request shape); **vendored but disabled TLS templates: 4** (tls-version, expired-ssl, self-signed-ssl, weak-cipher-suites) with the reason: Nuclei's SSL protocol dials directly and does not honour the configured egress proxy.
Restrictions shown: fixed template set (no tags/ids/paths/workflows/headers/variables/flags), proxy mandatory and fail-closed, `-omit-raw` and parser never reads bodies, no Interactsh, unsigned templates refused, template updates disabled, off-origin matches discarded, rate 1–5 rps, no retries, one template/host at a time, hard cap 15 minutes, run facts admin-only.
Configuration rows for the seeded profile: Mode Passive · Template set baseline-headers (3 templates) · Request rate 5 / s · Request timeout 5 s · Finding cap 100 · Spec source asset_attribute (informational) · Maximum duration **15 min** ("profile says 60 min; the adapter caps every run at 15 min").
Warnings (verbatim): *"Zero findings do not mean the API is secure. The scanner may not have observed a target response, and only the approved enabled template set is evaluated."* · TLS-disabled reason · worker-time target note. In the results section, `target_response_observed = false` is rendered as "Nuclei recorded no response from the target through the proxy. Nothing was evaluated; this is not a clean result."

## 6. Authorization behaviour

Per asset, `GET /assets/{id}/authorization-status?module=<web|api>` is fetched (first 100 compatible assets) and shown in the table; the selected asset's full decision (reason, detail, reference, approval version, evaluations) is rendered by the Day 21 review component. `submissionBlockers()` disables the queue control unless the backend decision is approved; the confirmation's Confirm is also disabled unless approved and acknowledged. Incompatible assets are never listed for a scanner; profiles are offered only when the server lists the asset type for that module/adapter. Nothing client-side grants eligibility; the server re-validates on `POST` (409/422 mapped through `scanJobErrorMessage`, decisions reloaded) and the worker re-validates again.

## 7. API endpoints and payloads (unchanged backend; all confirmed in source)

| Endpoint | Roles (backend) | Used for |
|---|---|---|
| `GET /api/v1/projects/{id}/assets?limit=200` | analyst, admin | compatible-asset table (type filter client-side) |
| `GET /api/v1/assets/{id}/authorization-status?module=web\|api` | analyst, admin | per-asset decision |
| `GET /api/v1/scan-profiles?module=web\|api` | analyst, admin | profile step |
| `POST /api/v1/projects/{id}/scan-jobs` body **`{asset_id, profile_id}`** | analyst, admin | submission; no `config_overrides` ever sent |
| `GET /api/v1/projects/{id}/scan-jobs?limit=200` | analyst, admin | history (module filter client-side) |
| `GET /api/v1/scan-jobs/{id}`, `POST /api/v1/scan-jobs/{id}/cancel` | analyst/admin; requester-or-admin | shared drawer |
| `GET /api/v1/audit-events?scan_job_id=&limit=100` | **admin only** | run facts, requested only for admins and terminal jobs |

Not used / not exposed: findings by `scan_job_id` (does not exist), run metadata for analysts (does not exist), any scanner option.

## 8. Tests and checks (executed)

| Check | Result |
|---|---|
| `npm test` | **167 passed, 0 failed** (150 before Day 22 + 17 new in `utils/assessment.test.ts`) |
| `npx tsc -b --noEmit` | clean |
| `npx eslint .` | 0 problems |
| `npm run build` | OK; final `dist` built with the default API URL (0 references to the mock origin) |

New tests: scanner→module/asset/profile mapping; asset compatibility (web app ↔ ZAP only, api ↔ Nuclei only); profile compatibility incl. disabled / other-adapter / cross-type exclusion; history row attribution; ZAP warnings verbatim, spider bounds, no-active-scan wording, seeded config description and unknown-key passthrough; Nuclei 3 enabled / 4 disabled templates, versions, proxy reason, restriction wording, zero-findings warning verbatim, 15-min cap display; `submissionBlockers` for role/project/asset/profile/denied/acknowledgement; `submissionBody` exactly `{asset_id, profile_id}`; `findingsFilter` has no `scan_job_id`; `canViewRunSummary` admin-only; `runSummary` for ZAP facts, Nuclei `target_response_observed=false`, failed and none; private-target heuristic. Double-submission prevention is covered by the existing `runExclusive` tests and verified in the browser (§9).

## 9. Browser verification (executed — mocked API, no backend, no database)

Approach: headless Edge via the DevTools protocol with `Fetch` interception. The bundle was built with `VITE_API_BASE_URL=http://127.0.0.1:8001`; **nothing listened on that port** — every request to it was answered inside the browser session by an in-memory router (`journeys_webapi_mock.mjs`) that mirrors the real contracts (shapes from the services; 201/403/409/422 rules as in the backend). Synthetic users `admin@mock.test` / `analyst@mock.test` / `viewer@mock.test` exist only in that router. Served bundle hash matched `dist`. Afterwards the preview and all headless Edge processes were stopped and `dist` rebuilt with the default origin. Dev and test databases checked before/after: unchanged (dev 1 user, rev `c41f7b92d5e8`; test empty).

Result: **42 passed, 0 failed; no runtime exceptions; no unmocked routes.**

1. Web page: title, safety notice, two scanner cards, ZAP preselected.
2. ZAP asset table: only the 3 `web_application` assets (api and ip assets absent), backend decisions (Approved · SOW-MOCK, Excluded).
3. Excluded web app → "Not eligible", queue disabled, blocker text.
4. Approved web app → eligible with approval v2; exactly one profile (`web-passive`).
5. Capability panel: crawl warning and passive note verbatim, "depth 1–5", "50 children", "No active scanning", config rows, worker-time target note; no editable scanner inputs on the page.
6. `http://localhost:3000/` web app → private-target pre-warning while the decision stays the server's.
7. Confirmation: project, asset, `zap-baseline`, `web-passive`, "approved under SOW-MOCK · approval v2", "Crawl depth: 3", warnings; Confirm disabled until acknowledged, enabled after.
8. **Double click → exactly one POST**, body keys `["asset_id","profile_id"]`, `profile_id` = web profile; drawer opens at `#/web-security/<jobId>` with Queued; drawer extra shows ZAP effective config, results note, "appears once the job reaches a terminal state", "cannot be narrowed to one job", Open Vulnerabilities.
9. ZAP history: web jobs only (seeded completed + new queued), no api job, no "%".
10. Completed ZAP job (admin): "Execution completed", URLs found by the spider 12, Alerts kept, ZAP version (from mocked audit metadata).
11. Scanner switch on the web page → only api assets, selection reset, history switches.
12. API page: Nuclei preselected, only api assets.
13. Nuclei panel: "Enabled HTTP templates: 3", "Vendored but disabled TLS templates: 4", proxy reason, Nuclei 3.11.1, templates v10.5.1, zero-findings warning verbatim, 5 / s, "profile says 60 min", `-omit-raw`, fail-closed; no template/tag/flag inputs.
14. Nuclei job queued with `profile_id` = api profile; drawer shows the zero-findings warning and Nuclei config.
15. Completed Nuclei job (admin): `target_response_observed = false` rendered as "not a clean result"; no "secure" wording.
16. Incompatible pairs never offered (web app absent on the API page, api asset absent on the web page).
17. Analyst: completed job drawer shows "visible to administrators only", no run facts, **no `/audit-events` request issued**; queue control reachable.
18. Viewer: project read 403 → "No project selected", no queue control, no asset data.
19. Day 21 regression: Network Security page lists only the network asset, decision, profile, config; queue control reachable.
20. Dashboard, Scan Center, Scan History, Assets, Authorizations, Vulnerabilities, Projects, Clients render.
21. Responsive 360 / 768 / 1366: web and api workflows expanded and the job drawer, no horizontal overflow.

Mock-only (not verified against the real API): the completed states, admin run facts and `target_response_observed=false` rendering (items 10, 15) — the real queue never reaches them without a worker, which must not be started. Not verified in this session against the real backend at all: Day 22 pages were not exercised on `vapt360_test` because that requires creating accounts/records, which this phase did not authorise. Day 20/21 earlier runs verified the identical request/response contracts against the real test API.

## 10. Security review

| Concern | Status |
|---|---|
| Authorization / scope / excluded assets | backend decision per asset and module; denied → control disabled and Confirm disabled; server 409 handled; no client-side grant |
| Incompatible pairs | never offered (asset types and profiles filtered by descriptor + server list); server 422 remains the authority |
| Job creation permissions | queue control only for analyst/admin (`canChangeFindings`); viewer gets 403 → empty state |
| Scanner configuration | display-only; no inputs; body is `{asset_id, profile_id}`; no overrides, templates, tags, flags or headers |
| ZAP passive-only / origin confinement | stated verbatim; crawl-subtree warning in panel and confirmation |
| Nuclei template inventory / proxy / redaction | 3 enabled + 4 disabled with reason; proxy fail-closed, `-omit-raw`, no Interactsh, unsigned refused shown; zero ≠ secure |
| Private targets | worker-time enforcement stated; heuristic pre-warning only |
| Audit visibility | `GET /audit-events` requested only when `user.role === "admin"` and the job is terminal (verified: analyst issued no such request); 403 rendered as a permission answer |
| Findings isolation | no per-job list; navigation to the existing Vulnerabilities page; wording explains asset + scanner association |
| Error messages | mapped via `scanJobErrorMessage`; server detail shown without tokens/keys |
| Duplicate submission | `runExclusive` (verified: 1 POST for 2 clicks) |

No existing control was weakened; the test-database guard is untouched.

## 11. Known limitations

* Run facts (URLs found, alerts dropped, records parsed, `target_response_observed`) are admin-only because the audit route is; analysts see the limitation note.
* Findings cannot be narrowed to one job; the page links to Vulnerabilities and explains asset + scanner association. Occurrences on a finding's detail carry the job id.
* History is the project job list filtered client-side to the module (≤200 jobs).
* Private/internal target refusal happens at the worker (and proxy); the UI pre-warns heuristically.
* Nuclei TLS templates stay disabled (correctly) — no TLS posture checks are available through this workflow.
* Worker-driven states were verified only with mocked responses; no ZAP/Nuclei run has ever been executed in this environment.

## 12. Remaining issues / blockers

None blocking. Backend follow-ups (separate approval): `scan_job_id` filter on findings; analyst-readable run summary on `ScanJobResponse`; module filter on the job list; queue-time private-target check. Operational: `vapt360-egress-proxy` is reported unhealthy by Docker (outside this scope; not restarted).

### Classification
* Implemented and tested (unit + mocked browser): everything in §§4–9.
* Implemented but not browser-verified against the real API: Day 22 pages end-to-end on `vapt360_test` (contracts identical to Days 20–21, which were).
* Backend-supported but not exposed: `config_overrides` within the closed schemas (deliberately not exposed); finding status changes (exist on the Vulnerabilities page).
* Not implemented: per-job findings, analyst run summaries, TLS checks (backend limitations).
