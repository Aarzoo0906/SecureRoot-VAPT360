# Phase 2A + Phase 2B — corrective engineering and final verification

Date: 2026-12-02. Branch `main`, HEAD `1769a4e`; all work uncommitted. Scope:
the four Medium findings of
[phase2a-phase2b-consolidated-technical-acceptance.md](phase2a-phase2b-consolidated-technical-acceptance.md)
(M1–M4), plus the Low findings L1 (staleness page bound) and L5 (Phase 2A
browser documentation) touched by the same code and documents. Every result
below was executed during this task unless marked *historical*.

## 1. Executive summary

* **M1 fixed:** imported VEX statements are advisory. Only an analyst decision
  is ever the effective status; accepting a statement must adopt its status;
  every pair has an explicit review state. Regression tests prove an
  unreviewed `not_affected` cannot suppress a match (unit, API, PostgreSQL,
  mocked and real browser).
* **M2 fixed:** reconciliation filters, counts and pages in one PostgreSQL
  statement; Python reconciles only the requested page. At 5,000 statements /
  4,500 pairs the review page went from 2.06 s to 0.24 s and the overview from
  2.64 s to 0.14 s (measured, same procedure).
* **M3 closed:** full PostgreSQL suite on the final code, fresh disposable
  database: 3,097 collected, 3,096 passed, 0 failed, 1 skipped (opt-in).
* **M4 closed:** the four Phase 2A real-browser suites passed (31 tests) on a
  fresh disposable database with the VEX module on; one test race in the
  existing spec was fixed without changing assertions.
* No migration or schema change; no privilege change; protected databases,
  DPDPA, `.env` and Git state untouched. Not production-ready (section 15).

## 2. M1 — root cause and implemented trust policy

Root cause: `reconciliation.reconcile()` rule 4 fell back to the VEX status
(`effective_source = "vex"`) whenever no analyst decision existed and
publishers agreed. A single unverified, justified `not_affected` statement
therefore became the effective status without review.

Policy implemented (`backend/app/modules/sbom_vex/reconciliation.py`, docstring
rules 3–7; `service.py`; `schemas.py`):

1. Documents stay `provenance = 'unverified'`; statements are advisory.
2. Effective status = a current analyst decision only (`effective_source`
   `analyst` or `none`; the value `vex` no longer exists in the API).
3. Acceptance = a decision naming the statement with verdict `accepted`. The
   service requires the statement to be in the same organisation and project,
   for the same vulnerability and correlated to the same component
   (`statement_not_applicable`), and the decision status to equal the
   statement status (`accepted_status_mismatch`, new). Only admins and
   analysts with project write access can create decisions (unchanged guards).
4. Rejection = verdict `rejected` with the analyst's own status; the statement
   stays stored and listed (`review: "rejected"`) and never counts.
5. Conflicts still require review and stay visible after a decision.
6. Stale rule (documented in [vex.md](vex.md) §5): a decision is stale and not
   effective when an applicable statement was imported after it, a Phase 2A
   analysis completed after it, or its accepted statement no longer applies.
7. Review states: awaiting review, conflicting, accepted, rejected, decided,
   stale, reopened, no statement; per statement: imported/unverified,
   accepted, rejected. New reason `statement_awaiting_review`.
8. Decisions remain separate rows with insert-only history; Phase 2A matches
   are never written (asserted in the PostgreSQL test).

UI (`SbomVex.tsx`, `SbomVexReviewPanel.tsx`, `SbomVexCommon.tsx`,
`SbomVexPanels.tsx`, `utils/sbomVex.ts`, `services/sbomVex.ts`): review-state
badges and filter, "Awaiting analyst review" overview card, "Stated
(advisory)" column, per-statement badges, explicit **Accept** / **Reject**
buttons that only prefill the form (nothing is sent until *Record decision*),
viewers see no write control.

## 3. M2 — root cause and scalability correction

Root cause: `reconciliation_inputs()` loaded every match, applicable statement
and decision of the project, and `/reconciliation`, `/overview`, the
vulnerability/component views and every import's conflict check reconciled
the whole project in Python.

Correction (`repository.py`, `routes.py`, `service.py`):

* `_SUMMARY_SQL`: CTEs for applicable statements, newest statement per
  publisher (`DISTINCT ON`), and a single `UNION ALL` of statement, match and
  decision rows aggregated per pair (`GROUP BY`) — no join between per-pair
  sets, so plans stay linear without planner statistics. It computes conflict,
  stated status, effective status/source, review state, review required.
* `pair_page()`: filtered, ordered, paged keys plus the filtered total;
  `pair_counts()`: all overview/review counts in one statement (the CTE is
  materialised once); `pair_summaries()`: narrowed rows for tests/internal use.
* Python reconciles only the page's pairs (`reconciliation_inputs(pairs=…)`,
  ≤ 200), the vulnerability/component views at most 200 pairs, and the
  import conflict check only the uploaded document's vulnerabilities.
* L1: correlation staleness is one aggregate query over every active
  document (was: the first 200 documents).
* Profiling found a redundant `l.project_id = s.project_id` join condition
  that made PostgreSQL scan the project's whole link index once per statement
  without statistics (555,000 buffer reads at 5,000); the composite foreign
  key already binds a link to its statement's project, so the join uses
  `statement_id` only (isolation unchanged; RLS test below).
* Semantics preserved and proven: `test_sql_pair_summary_agrees_with_the_python_reconciler`
  compares every field for a dataset with conflict, same-publisher
  supersession, accepted, rejected, stale (withdrawn document), reopened and
  analyst-only pairs, plus counts and page order.
* Remaining bound: PostgreSQL evaluates the project's pairs per request
  (linear, no application memory, no row cap). Not measured beyond 5,000.

## 4. Database changes

None. No table, column, index, policy or grant was added or changed.

## 5. Migration changes

None. Head remains `a4c6e8f0b2d1`; every disposable database in this task
reached schema digest `a668c3b50dcd4843` (identical to Phase 2B).

## 6. Security changes and regression results

| Check | Evidence (this task) | Result |
| --- | --- | --- |
| Unreviewed statement cannot set/suppress the effective status | unit `test_an_unreviewed_statement_never_becomes_the_effective_status` (4 statuses), API `test_an_unreviewed_not_affected_statement_never_suppresses_the_match_through_the_api`, PostgreSQL `test_an_unreviewed_statement_never_suppresses_and_acceptance_is_explicit_and_scoped`, mocked and real browser (left-pad "fixed" stays *Awaiting analyst review*) | pass |
| Acceptance explicit, scoped, status-bound | PostgreSQL test: viewer 403, other project's component 404, mismatched status 422, admin acceptance effective | pass |
| Rejected statement kept, never effective | `test_a_rejected_statement_stays_listed_and_never_counts`, mocked reject flow | pass |
| Viewer cannot accept/reject/modify | PostgreSQL, API, mocked (no Accept/Reject controls), real browser (403) | pass |
| Other organisation / project | real browser 404s; RLS check below | pass |
| RLS on the new SQL path | `test_pair_summary_sql_runs_under_rls` (own org sees the pair; other org and platform scope see 0) | pass |
| RLS, worker, PUBLIC, append-only history on seeded data | read-only check on the Phase 2B browser database: Org A tenant 3/5/3/1/1 rows, Org B / platform / worker scope 0; worker role and history DELETE/UPDATE and document DELETE: permission denied | pass |
| Phase 2A results immutable | PostgreSQL test compares match rows before/after | pass |
| Conflict detection | unit, parity, real browser (conflict shown and audited) | pass |
| Concurrent updates | PostgreSQL decision test (stale version 409), real browser (409) | pass |
| XSS-safe text | mocked and real browser (`window.__xss` / `__p2b` undefined) | pass |
| No URL fetching | no HTTP client in the SBOM/2A/VEX modules (source search); browser traffic only to the temporary API | pass (server egress not monitored) |
| Flags default off | `test_the_vex_flag_defaults_to_false`, flag matrix; effective settings all `False` | pass |
| Logs | API logs: banner only, plus one Windows asyncio `ConnectionResetError` (browser closing a socket) on 8011; no credentials, tokens or connection strings | pass |

No database privilege, guard or rate limit was changed. The login rate limit
was kept at its production default during browser runs (section 8).

## 7. Full PostgreSQL results

Guarded helper (`p2b_db.py` copies): host/port 127.0.0.1:5433, system
identifier (expected value kept in the restricted operator record, not in the repository) checked before creation and on every
connection; target absent and not protected; marker comment per run; drop
refused without the marker and with sessions.

| Run | Database (OID, owner) | Command | Collected | Passed | Failed | Skipped | Time |
| --- | --- | --- | --- | --- | --- | --- | --- |
| After M1/M2 (first SQL version) | `vapt360_test_corrective_full` (86805, vapt360) | `corrfull_db.py pytest -p no:cacheprovider -q --junitxml=… tests` | 3097 | 3096 | 0 | 1 | 722 s |
| **Final code** (plan-robust SQL) | `vapt360_test_corrective_full2` (92564, vapt360) | `corrfull2_db.py pytest -p no:cacheprovider -q --junitxml=… tests` | **3097** | **3096** | **0** | **1** | 978 s |

Skipped (both runs): `test_finding_models.py::test_migration_upgrade_and_downgrade_preserve_rows`
— opt-in (`VAPT360_RUN_MIGRATION_ROUNDTRIP=1`), kept off so no further database
is created. Not run: none. The 22 tests above the earlier 3,075 are new in this
task (15 reconciliation, 2 API, 5 PostgreSQL).

Targeted PostgreSQL runs during development (dev database
`vapt360_test_corrective_dev`, then the Phase 2B browser database before
seeding): `tests/test_sbom_vex_database.py` 23/23; with
`test_sbom_vuln_database.py` and `test_rls.py` 73/73 (twice).

## 8. Phase 2A real-browser results

Fresh database `vapt360_test_corrective_p2a_browser`, original Phase 2A
seeds (`p2a_browser_seed1/2.py` copies; 65 vulnerabilities, same severity
bands as the historical run), Edge, Vite 5183/5184. Fixture alignment as in
the historical run 2: the one synthetic client "P2A Client A" renamed to
"CP5D Client A", the label `inventory.real.spec.ts` hard-codes.

Commands (from `frontend/`, `CP4B_CREDENTIALS=<scratch>/corr_p2a/seed.json`):
`npx playwright test -c e2e-real/playwright.real.config.ts '<file regex>' --trace retain-on-failure`
with `CP4B_API=http://127.0.0.1:8010` (SBOM, vulnerabilities, **VEX on**) for
vulnerabilities and inventory, `http://127.0.0.1:8011` with vulnerabilities
off for `disabled-vulnerabilities`, and with SBOM off for `disabled`.

| Attempt | Suites | Collected | Passed | Failed | Not run | Cause |
| --- | --- | --- | --- | --- | --- | --- |
| 1 (VEX off, combined) | vulnerabilities + inventory | 29 | 17 | 1 | 11 | seed client name (fixture alignment not yet applied) |
| 2 (fresh DB, VEX on, combined) | vulnerabilities + inventory | 29 | 25 | 1 | 3 | **test race** in `vulnerabilities.real.spec.ts`: it waited for the POST response only after clicking; the analysis was created and completed (database evidence) but the response was missed |
| 3 (fresh DB, VEX on, combined, race fixed) | vulnerabilities + inventory | 29 | 28 | 1 | 0 | HTTP 429 at login: the production-default limit (30 logins per IP per 5 min) is exceeded by two suites in one 2-minute command from one IP |
| 4 (fresh DB, VEX on) | vulnerabilities | 14 | **14** | 0 | 0 | — |
| 5 (same DB, new API process) | inventory | 15 | 1 | 1 | 13 | first table assertion (5 s) ran before the just-uploaded list rendered; the snapshot shows the 66 components rendered |
| 6 (same DB, new API process) | inventory | 15 | **15** | 0 | 0 | — |
| 7 (API 8011, vulnerabilities off) | disabled-vulnerabilities | 1 | **1** | 0 | 0 | — |
| 8 (API 8011, SBOM off) | disabled | 1 | **1** | 0 | 0 | — |

Final: 14 + 15 + 1 + 1 = **31 passed**; skipped 0; interrupted 0. The four
suites cannot run in one command with the existing setup (three different API
configurations; the login rate limit), so they ran as one command each; the
inventory suite needed a second attempt. Change to the spec: listen for the
POST before clicking (`vulnerabilities.real.spec.ts`, assertions unchanged).
Console errors and foreign network requests are asserted by the specs
themselves (none in the passing runs).

## 9. Phase 2B real-browser results

Fresh database `vapt360_test_corrective_p2b_browser` (99787), Phase 2B seeds,
API 8010 (VEX on) / 8011 (VEX off):

| Command | Collected | Passed | Failed | Skipped | Time |
| --- | --- | --- | --- | --- | --- |
| `… '[\\/]vex\.real\.spec\.ts' --trace retain-on-failure` (one run) | 4 | **4** | 0 | 0 | 63 s |
| `… '[\\/]disabled-vex\.real\.spec\.ts' --trace retain-on-failure` | 1 | **1** | 0 | 0 | 18 s |

`vex.real.spec.ts` now also asserts the M1 policy against the real backend
(the uploaded "fixed" statement for p2b-left-pad: `effective_source none`,
`review_state awaiting_review`, row shows *Awaiting analyst review*).

## 10. Frontend test results

| Check | Command | Result |
| --- | --- | --- |
| Unit | `npm test` | 823 collected, 823 passed, 0 failed |
| Type check | `npx tsc -b` | exit 0 |
| Lint | `npx eslint .` (and `src`, `e2e`, `e2e-real`) | exit 0 |
| Build | `npx vite build` | exit 0 (VEX lazy chunks 5.2 / 17.8 / 36.9 kB) |
| Mocked VEX spec | `npx playwright test e2e/sbom-vex.spec.ts` | run 1: 11 passed, 1 failed (ambiguous locator after a new fixture pair); run 2: 12 passed |
| Mocked browser, all specs | `npx playwright test` | 106 collected, 106 passed, 0 failed, 0 skipped (10.0 min; includes 26 Phase 2A and 12 VEX tests) |

## 11. Backend test results (database-free)

`venv/Scripts/python -m pytest --noconftest -p no:cacheprovider` on the 27
SBOM/2A/2B files + the registry test: **1019 collected, 1019 passed**, 0
failed, 0 skipped (reconciliation 49, API 42, parsing 41, migration 14).

## 12. Static checks

`python -m compileall` (exit 0), `import app.main` (ok), unused-import scan of
`sbom_vex` and its tests (none), `tsc -b`, `eslint` (exit 0).

## 13. Performance comparison

Measured (same script, fresh disposable database each time, real HTTP API,
5,000 components, 5,000 statements, 4,500 pairs; details [vex.md](vex.md) §12.1):

| Operation | Before | After |
| --- | --- | --- |
| Reconciliation page | 2.061 s | 0.239 s |
| "Needs review" filter | 1.997 s | 0.245 s |
| Overview | 2.639 s | 0.143 s |
| Import (parse, store, correlate) | 11.03 s | 7.37 s |
| Re-correlation | 7.02 s | 6.08 s |
| API working set | 121 → 149 MB | 121 → 144 MB |

Also measured: summary statements without planner statistics (rows inserted in
the same transaction) 0.16–0.21 s at 5,000 pairs (1.1–1.2 s before the join
fix); the in-transaction PostgreSQL test reported page 0.33 s / overview
0.13 s. Estimates (not measured): linear growth with pairs in PostgreSQL.

## 14. Documentation changes

[vex.md](vex.md) (§5 trust policy and stale rule, §5.1 bounded
reconciliation, §8 API, §10 user guide, §11 limitations, §12.1 before/after);
[vulnerability-intelligence.md](vulnerability-intelligence.md) (status line,
"not verified" list, new §9.7 with the historical and current Phase 2A
browser evidence); [known-limitations.md](known-limitations.md) (F12, F13);
[security.md](security.md); [testing.md](testing.md); pointer notes in
[phase2b-vex-report.md](phase2b-vex-report.md) and the consolidated audit.
The historical Phase 2A browser counts in §9.7 come from the earlier run logs
in the session scratch directory and are labelled as historical; this task's
own Phase 2A results are in section 8.

## 15. Known limitations

No VEX signature verification (provenance always unverified); JSON-only VEX;
no version ranges or BOM-Links; manual re-correlation; reconciliation evaluated
by PostgreSQL per request without a row cap (measured to 5,000 statements);
in-process rate limits and executors (per API process); import of 5,000
statements takes about 7 s in one request; the four Phase 2A browser suites
need separate commands; migrations not applied to `vapt360` / `vapt360_test`;
production-scale behaviour unmeasured. **Not production-ready.**

## 16. Environment safety evidence

* Disposable databases created and dropped (marker verified, zero sessions,
  "still exists: False"): `vapt360_test_corrective_perf`, `_dev`, `_full`,
  `_perf2`, `_perf3`, `_full2`, `_p2a_browser` (recreated 3× fresh, each
  dropped), `_p2b_browser` (recreated once, dropped).
* Database list after the task identical to the preflight; `vapt360` (16384)
  and `vapt360_test` (36318) owners and ACLs unchanged; never connected to.
* DPDPA (5432, separate Docker VM): not touched; no Docker command was run.
* Temporary processes: guarded APIs on 8010/8011 and Vite on 5183/5184 (plus
  Playwright's own 4173) started for this task and stopped; two Vite child
  processes that outlived their parent were stopped by verified PID and
  command line; afterwards no listener on 8010, 8011, 5183, 5184, 4173.
* `.env` `d2271dc09b850c00`, `backend/.env` `1c97a340962ca13e` (unchanged);
  normal feature flags unchanged (all off); flags set only in the temporary
  API processes' environment.

## 17. Git status

Branch `main`, HEAD `1769a4e`, nothing staged, committed or pushed. `git status --porcelain`: 109 entries before the task, 110 after; no entry missing; the only new entry is this report. All other changes are inside files that were already modified or untracked (Phase 2B files listed in sections 2, 3, 10 and 14, and `frontend/e2e-real/vulnerabilities.real.spec.ts`). Two of the task's own files were normalised to LF after a tool introduced mixed line endings (`backend/tests/test_sbom_vex_database.py`, `backend/app/modules/sbom_vex/repository.py`).

## 18. Final acceptance matrix

| Criterion | Status |
| --- | --- |
| M1 trust policy implemented and tested | PASS |
| M2 bounded reconciliation | PASS WITH LIMITATIONS (no row cap; measured to 5,000) |
| M3 full PostgreSQL suite after the changes | PASS (3,096 / 0 failed / 1 opt-in skip) |
| M4 Phase 2A real-browser suites executed | PASS (31; per-suite commands; one suite needed a second attempt) |
| Phase 2B browser suites | PASS (4 in one run; 1 disabled) |
| Phase 2A behaviour intact | PASS |
| Frontend and backend checks | PASS |
| Security controls | PASS (server egress not monitored) |
| Documentation updated | PASS |
| Disposable database cleanup | PASS |
| Protected databases / DPDPA untouched | PASS |
| Git changes preserved | PASS |
| Migration to `vapt360` / `vapt360_test` | PENDING APPROVAL |
| Production readiness | NOT VERIFIED |

Recommendation: technically acceptable for **staging preparation**; next:
commit on a review branch, approve the migration sequence with a verified
backup, and measure with production-like data.
