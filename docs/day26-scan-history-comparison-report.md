# Day 26: Scan History, Rerun Management and Assessment Comparison

**Date:** 2026-11-13
**Branch / HEAD:** `main` @ `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e` (nothing staged or committed)
**Status:** **Complete.** Project scan history, safe reruns and a read-only assessment comparison are implemented and tested. No migration was required. During the audit a **pre-existing scope-authorization gap** was found and, with your approval, fixed (§8.1).

Evidence tags: **[test]** passed automated test · **[exec]** command run with the stated result · **[code]** implemented, typechecked or read only.

---

## 1. Existing implementation audit

| Capability | Before Day 26 | Classification | Action |
|---|---|---|---|
| Project job list `GET /projects/{id}/scan-jobs` | Status filter only, newest first by `created_at`, `limit` ≤ 200, **no total** | Partial | Extended in place: filters, ordering, `X-Total-Count`, enrichment (backward compatible) |
| Job detail `GET /scan-jobs/{id}` + drawer | Facts, polling, cancel | Complete | Reused; adds finding count and requester; rerun in the footer |
| Scan History page (Day 20) | Loads ≤ 200 jobs, client-side search, status filter | Partial | Server-side filters, pagination with total, new columns, comparison |
| Findings per job | `finding_occurrences(scan_job_id)`, unique per (finding, job) | Complete (data) | Used for counts and comparison |
| Finding identity | `(asset_id, fingerprint)` unique, `fingerprint_version` | Complete | Comparison identity |
| Lifecycle history | System reopen = `finding_status_changes` row, closed → open, no actor | Complete | Used for "reopened" |
| Rerun | None | Missing | New `POST /scan-jobs/{id}/rerun` |
| Comparison | None | Missing | New `GET /projects/{id}/scan-jobs/{job_id}/comparison` |
| Exact input per job (OpenAPI document) | Not on the job row; the adapter records `specification_version`/`_sha256` in `execution.completed` audit metadata | Partial (recorded, not pinned) | Rerun verifies the recorded hash; pinning would need a column (§13) |
| Asset target per job | Not on the job row; the approval snapshot records the target | Partial | Rerun checks the snapshot targets |
| Scope check of the target | `evaluate_asset` matched **asset ids only** | **Unsafe** | Fixed (§8.1, approved) |
| Rerun lineage | None | Requires architectural change for a persistent link | Audit event `scan_job.rerun` (original → new); no column added |

## 2. Features reused

`create_scan_job`, which runs all current authorization, scope, profile, compatibility and queue checks; `effective_config` with adapter config validation; `scope_service.evaluate_asset` (read-only); `finding_occurrences`; `finding_status_changes`; `audit_service`; `redact_text`; `require_analyst_or_admin`.

UI: `JobDetailDrawer` (its `extra` slot), `ConfirmDialog`, `Pagination`, `FilterSelect`, `ResourceState`, `Table`, toasts, and `request()` with a new optional `onHeaders` hook.

## 3. Backend changes

| File | Change |
|---|---|
| `app/services/scan_history_service.py` (new) | `search_jobs` (filters + total), `enrich` (occurrence count for completed jobs only, requester name, profile key/name, redacted error), `execution_metadata`, `rerun_scan_job`, `compare_jobs` |
| `app/api/routes/scan_jobs.py` | List: `status` (repeatable), `asset_id`, `module`, `scanner` (pattern-checked), `requested_by_id`, `queued_from`/`queued_to`, `order`, `X-Total-Count`. Detail enriched. `POST /scan-jobs/{id}/rerun`. `GET /projects/{id}/scan-jobs/{job_id}/comparison` |
| `app/schemas/scan_job.py` | Optional enrichment fields on `ScanJobResponse` (additive); `ComparisonJobSummary`, `ComparisonItem`, `ScanComparison` |
| `app/services/scope_service.py` | Target check in `_evaluate_included`; `_snapshot_targets_changed`; re-approval allowed when an approved target changed (§8.1) |
| `app/main.py` | CORS exposes `X-Total-Count` |
| `README.md` | Day 26 section |

The Day 20 list call keeps working unchanged: same path and same JSON list body. The existing scan-job, worker and scope suites pass unmodified [test].

## 4. Frontend changes

| File | Change |
|---|---|
| `src/pages/ScanJobs.tsx` | Server filters (status, asset, module, scanner, queued from/to, order, "Only my jobs"); paginated table with server total; columns: findings and requested by; drawer with rerun and comparison (completed jobs) |
| `src/components/scans/JobComparison.tsx` (new) | Compatible-baseline picker (earlier completed jobs of the same asset and scanner; marks a different profile); category tabs with symbol, text label, count and `aria-pressed`; caveat list; items show category text, severity change, current status, "seen before baseline", analyst verdict or "not verified as fixed"; "Open finding"; paging; explanations when no baseline exists or the server refuses |
| `src/components/scans/JobDetailDrawer.tsx` | Opt-in `onRerun`: "Rerun as new job" for finished jobs (analyst/admin) behind a confirmation that explains the re-validation; server reason shown on refusal; findings and requester facts |
| `src/services/scanJobs.ts` | Types; `searchProjectScanJobs` (items + total), `rerunScanJob`, `compareScanJobs` |
| `src/services/api.ts` | `request()` gains an optional `onHeaders` callback (no behaviour change otherwise) |
| `src/utils/scanHistory.ts` (new) | Filters → params, date validation, finding-count text, rerun gating and messages, category metadata, severity-change text, compatible baselines, comparison messages |
| `src/App.tsx` | `onOpenFinding` → `#/vulnerabilities/<id>` |

No new packages.

## 5. Rerun validation design

A rerun **creates a new job** through the normal creation path. The original job row and its audit events are never modified [test]. In order:

1. The original exists (404) and is finished: completed, failed or cancelled; queued or running → 409 [test].
2. The caller is an analyst or admin (viewer 403, anonymous 401) [test].
3. Its asset still exists in the project, and its profile still exists, uses the **same adapter and module** [test], and the adapter is **implemented** (e.g. `mobsf-static` → 409) [test].
4. **Same configuration:** the original effective config is re-validated against today's adapter schema and must come out identical, otherwise 409 naming the changed keys [test].
5. **Same target:** the asset's target must equal the target in the original job's approval snapshot, otherwise 409 [test]. It must also equal the target in the *current* approval snapshot.
6. **Same document (OpenAPI):** the current specification's SHA-256 must equal the `specification_sha256` the original job recorded. A changed document → 409 "v1 -> v2"; nothing recorded (job never completed) → 409 [test].
7. `create_scan_job` then checks **today's** state:
   - profile enabled (409) [test] and supports the asset type (422) [test]
   - authorization active and unexpired (expired → 409, no job created) [test]; revoked → 409 [test]
   - scope approval current (changed scope → `approval_invalidated`) [test]
   - with §8.1, the target is inside the approved snapshot
   - the job is queued, and records the **current** authorization and approval ids [test]
8. Audit `scan_job.rerun`: original id and status, new id, authorization and approval ids [test].

Nothing is substituted silently: every case where the old assessment can't be reproduced is refused with a reason that tells the user to queue a new job.

## 6. Comparison algorithm

**Inputs:** target job T and baseline job B, both in the URL's project (otherwise 404, the same as an unknown id [test]).

**Preconditions** (409 with all reasons listed [test]): both completed; same asset; same module; same scanner. Additionally: B ≠ T and B finished before T (422) [test].

**Identity:** the finding row (asset + normalised fingerprint, unique per asset), via `finding_occurrences` of B and T. Duplicates in one scan collapse to one occurrence at ingestion (unique per finding and job) [test].

**Classification:**

| Category | Rule |
|---|---|
| `reopened` | In T, and a **system** reopen (closed → open, no actor) was recorded in (B.finished_at, T.finished_at] |
| `new` | In T, not in B, not reopened. `previously_seen` if first seen before B finished |
| `severity_increased` / `severity_decreased` / `unchanged` | In both; compares the **per-run occurrence severities**. Together these form `persisting` |
| `no_longer_observed` | In B, not in T. **A candidate, not a verdict.** `analyst_verdict` is set only if an analyst closed the finding (resolved, accepted risk, false positive) |

**Caveats returned as warnings** [test]: different profiles, configuration differences (keys named), scanner version change (from `execution.completed` metadata), different OpenAPI documents, mixed fingerprint versions.

**Read-only:** finding statuses, reopen counts, status history and the audit log are unchanged after a comparison [test].

**Size:** each job has ≤ 500 occurrences (the ingestion cap), so the comparison is computed in memory per request with category filtering and paging (`limit` ≤ 500). No persistence was needed.

## 7. Comparison limitations

1. Only same-scanner, same-module, same-asset comparisons. Cross-tool correlation (`correlation_key`) is not used.
2. A changed fingerprint (new fingerprint version or changed rule identity) shows as one `new` plus one `no_longer_observed`; a warning is given when versions differ.
3. "Reopened" relies on system reopen records. An analyst's *manual* reopen between scans appears as persisting or new.
4. `no_longer_observed` can be caused by scanner coverage, configuration, timeouts or rule changes. It is never treated as fixed.
5. Severity comparison uses what each run reported; analysts' later changes to a finding's current severity are shown separately.
6. OpenAPI documents are recorded per job only in audit metadata, so a document change between queueing and execution is possible, as for any job.

## 8. Security review

| Area | Result |
|---|---|
| Authentication / roles | History, rerun and comparison need analyst or admin; viewers 403; anonymous 401 [test] |
| Project isolation | History filters `project_id`; another project's jobs never appear [test]. A comparison with a job from another project, or via another project's URL, returns 404 "Scan job not found", identical to an unknown id [test] |
| Rerun authorization | Always re-evaluated now; the old job's authorization is never reused [test] |
| Exact input | Target, configuration, adapter and OpenAPI document verified; refused otherwise [test] |
| Unsupported scanners | Reruns of unimplemented adapters refused [test] |
| Data integrity | The original job is unchanged [test]; the comparison writes nothing [test] |
| Sensitive data | `error_message` and comparison titles, locations and rules are redacted on read: a planted bearer token is absent [test]. No evidence excerpts in the comparison |
| Input validation | Enums, UUIDs, scanner id pattern, limits, date order: 8 invalid-filter cases → 422 [test] |
| Error leakage | Fixed, user-meaningful messages; no stack traces or paths |

### 8.1 Fixed: approval did not bind the target (pre-existing, Days 7–8)

**Finding:** `evaluate_asset` checked that an asset id appeared in the approved snapshot, but not that the asset's **current target** matched the approved one. Verified with a probe: approve scope → `PATCH /assets/{id}` to `unapproved.example.org` (200) → `POST /scan-jobs` (**201 queued**). Worker re-validation used the same check, so the scan would have run against a target nobody approved.

**Fix (approved):**
- `_evaluate_included` returns `target_changed_since_approval` when the target differs from the snapshot. This applies to job creation and worker re-validation [test].
- `approve_scope` now accepts a re-approval **only** when an approved target changed. It invalidates the old approval ("asset target changed since approval") and snapshots the new target; an unchanged scope is still refused [test].

**Impact:** any existing approval whose asset target was edited afterwards becomes invalid until re-approved. That is intended, but is an operational change worth telling users about.

## 9. Backend test results [exec]

Engine identity before the DB-backed runs: `current_database()` = `vapt360_test`, revision `f4a1c9e7b2d6`, via `tests/db_guard`, which has no fallback.

| Run | Result |
|---|---|
| Existing `test_scan_jobs`, `test_worker`, `test_scope` after the API extension | 134 passed (unmodified) |
| `tests/test_scan_history.py` | **37 passed** |
| Affected suites after the scope fix (history, scope, scan jobs, worker, assets, authorizations) | 260 passed |
| **Full backend suite** (with `WEASYPRINT_DLL_DIRECTORIES` so the Day 25 PDF tests run) | **983 passed, 0 failed, 0 skipped** (Day 25: 946; +37) |
| `compileall` | OK |

One timing issue was found and fixed in the *tests*: the shared `result()` helper defaults to an import-time `NOW`. Ingestion records `seen_at = result.finished_at`, which is also the time of a system reopen, so the comparison fixture now passes explicit finish times, exactly as the worker does.

**New backend tests by area:**
- **History:** roles, project scope and ordering, total, enrichment facts (null counts for unfinished jobs), redacted errors, 7 filters, 8 invalid-filter cases, pagination.
- **Rerun:** new job + original unchanged + audit, permissions and 404, unfinished refused, failed and cancelled allowed, expired authorization (no job created), changed scope and revoked, disabled profile, asset/profile incompatibility, changed target, changed configuration, changed adapter, unimplemented scanner, OpenAPI document preserved or refused.
- **Comparison:** all categories including duplicates, the read-only guarantee, category filter and paging, redaction, unfinished and incompatible and same-job and reversed-order cases, cross-project 404, caveat warnings, identical runs.
- **Scope fix:** target edit refused at creation and at worker re-validation; re-approval only when the target changed.

## 10. Frontend test results [exec]

| Run | Result |
|---|---|
| `npm test` | **251 passed, 0 failed** (Day 25: 227; +24) |

**New frontend tests by area:**
- **Filter mapping and validation:** "only my jobs" requires a signed-in user; finding counts are never invented.
- **Rerun:** gating by status and role, and refusal messages.
- **Category labels:** non-colour symbol plus text; "no longer observed" is never labelled resolved.
- **Severity change text.**
- **Baselines:** compatible-baseline selection (earlier, completed, same asset, module and scanner) and unavailable-comparison explanations.
- **Error mapping:** 409 incompatible, 404 hidden, 422.
- **Service:** repeated `status` parameters, total header and its fallback, unchanged Day 20 list URL, rerun POST, comparison query, error propagation.
- **Static UI guards:** rerun confirmation and role gating; the comparison makes no status or comment calls; text labels and `aria-pressed`; finding navigation; server pagination; no HTML sinks.

## 11. TypeScript, ESLint and build [exec]

`npx tsc -b --noEmit` exit 0 · `npm run lint` exit 0 · `npm run build` exit 0 (bundle 600.33 kB, gzip 168.85 kB; the same > 500 kB advisory as earlier days).

## 12. Browser verification

**Not performed.** The development database is still at `c41f7b92d5e8`, behind Days 23–24, and must not be migrated by me. Starting the app against the test database is inappropriate. No DOM test runner exists, so UI behaviour is covered by logic, service and static tests.

## 13. Migration requirements

**None applied, none required.**

Optional future migration for approval: `scan_jobs.rerun_of_id` (nullable FK, `ON DELETE SET NULL`) and `scan_jobs.input_reference` (e.g. the OpenAPI specification id and hash, or a future mobile build id). That would show lineage in the UI and pin inputs at queue time rather than verifying them via audit metadata. The MobSF build pinning designed in Phase A already plans `scan_jobs.mobile_build_id`.

## 14. Known limitations

1. Rerun lineage is recorded in the audit log only (no column or UI link back to the original).
2. "Initiating user" filter: "Only my jobs" plus the `requested_by_id` API parameter. There is no user picker, because the user directory is admin-only.
3. Comparison limits as in §7.
4. The development DB has the Day 23–24 migrations pending, so there is no browser walkthrough.
5. No DOM-level component tests.
6. The scope fix changes behaviour for edited targets (re-approval required), as intended.

## 15. Final Git status

- Branch `main`, HEAD `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e`; **0 staged**; nothing committed or pushed. All earlier uncommitted work (Days 21–25, MobSF reports) is preserved.
- **Modified tracked files (Day 26):** `backend/README.md`, `backend/app/api/routes/scan_jobs.py`, `backend/app/main.py`, `backend/app/schemas/scan_job.py`, `backend/app/services/scope_service.py`, `frontend/src/App.tsx`, `frontend/src/pages/ScanJobs.tsx`, `frontend/src/services/api.ts`, `frontend/src/services/scanJobs.ts`. Several of these also carry earlier days' edits, which are kept.
- **Modified untracked (Day 21) file:** `frontend/src/components/scans/JobDetailDrawer.tsx`.
- **New files:** `backend/app/services/scan_history_service.py`, `backend/tests/test_scan_history.py`, `frontend/src/components/scans/JobComparison.tsx`, `frontend/src/components/scans/scanHistoryUi.test.ts`, `frontend/src/services/scanHistory.test.ts`, `frontend/src/utils/scanHistory.ts`, `frontend/src/utils/scanHistory.test.ts`, this report.
- **Databases:** only the isolated test DB (rolled-back test transactions; already at head). The development DB was not connected.
- **Migrations:** none created or applied.
- **Scanners, workers, containers, MobSF:** none started; Docker and Compose unchanged; no images pulled. External services or API keys: none.
