# Phase 2 Final Technical Acceptance Report

Branch `feature/sbom-vuln-vex-phase2`. Historical checkpoint commits (unchanged): `170efaa` backend, `938ecca`
frontend, `5c30638` documentation. The closure work of 2026-12-04 (statistics maintenance, one bug fix, tests and
documentation) is **not committed** and awaits approval. Every measurement below was taken on disposable PostgreSQL
databases on the development cluster; **no protected database (`vapt360`, `vapt360_test`) was accessed or migrated**,
no feature flag was enabled in any existing environment, and nothing was pushed, merged or deployed.

This report replaces the 2026-12-03 version. That version attributed a ~18 s list regression to PostgreSQL JIT; the
claim was **wrong** (its two runs used different planner statistics) and is withdrawn (section M).

## A. Executive summary

Phase 2 (SBOM vulnerability intelligence, VEX, prioritisation and Finding Management integration) is functionally
complete behind feature flags that default to off. The closure work added **planner-statistics maintenance** - the fix
for the one material performance problem found (a new project's list in large shared tables took ~12 s; with the
maintenance ~0.5 s) - under a least-privilege design: a SECURITY DEFINER function owned by a NOLOGIN, non-superuser role
that owns exactly five tables. One functional defect found by the closure audit was fixed (vulnerability severity
precedence). Backend 3,389 tests (0 failed, 2 opt-in skips; the opt-in race test also passed and the migration round
trip was verified by schema digests), frontend 832/832 with clean typecheck, lint and build, the mocked browser suite
(113/115 in the full run, the 2 environmental time-outs passed on re-run) and **40/40 real-backend browser tests**.

**Decision: ACCEPTED WITH LIMITATIONS** (technical, code level; section S). Operational release is a separate decision
and is **not** granted by this report.

## B. Phase 2 scope

* 2A: SBOM vulnerability intelligence - offline OSV/NVD catalogue, PURL and CPE matching, version comparison (npm,
  PyPI, Maven, Go, crates.io, RubyGems, NuGet, Packagist), CVE correlation, project analyses.
* 2B: VEX - CycloneDX VEX 1.4/1.5/1.6 and OpenVEX 0.2.0 import, correlation, reconciliation, analyst decisions.
* Completion: calculated CVSS v2/v3.0/v3.1, CISA KEV and FIRST EPSS, contextual risk and prioritisation, explicit
  promotion to Finding Management, pair-specific stale decisions, asynchronous VEX import, withdrawn re-import.
* Closure (2026-12-04): statistics maintenance, audit, bug fix, real-backend verification, performance verification.

Flags (all default false): `FEATURE_SBOM_ENABLED`, `FEATURE_SBOM_VULNERABILITIES_ENABLED`, `FEATURE_SBOM_VEX_ENABLED`,
`FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED` (new). Phase 3 (distribution packages, container images, advanced
reporting) was not started.

## C. Implemented functionality (closure audit, 2026-12-04)

An independent read-only audit checked every in-scope feature against code and tests:

| Area | Result |
|---|---|
| PURL / CPE matching, version comparison, CVE correlation, OSV/NVD ingestion, provenance | Implemented and tested; NVD/CPE results capped at PROBABLE |
| CVSS v2, v3.0, v3.1 calculation | Implemented (FIRST formulas, v3.1 Roundup); v4.0 not calculated (documented limitation) |
| KEV and EPSS ingestion | Implemented (file imports; KEV removals kept as history; older EPSS never overwrites newer) |
| CycloneDX VEX 1.4-1.6, OpenVEX 0.2.0, validation, status, justification | Implemented and tested |
| Analyst decisions, stale decisions | Implemented: only an analyst decision that is decided and not stale is effective |
| Imported VEX never overrides an analyst decision, never closes a finding | Confirmed in code, database tests and the real-browser run (section J) |
| Promotion: confirmed, uncertain (confirmation + reason), idempotent, existing-finding linking, status preserved | Implemented through `finding_service.ingest_result`; no second finding system |
| Risk: severity, CVSS, KEV, EPSS, criticality, exposure, match confidence, analyst VEX | Implemented; unknown input never lowers risk; no score without required inputs |
| Frontend: list, filters, sorts, pagination, detail, VEX status, risk, finding links, loading/empty/error, viewer mode, phone width | Implemented and tested (mocked and real-browser) |

Defects found and their handling: section P and the known-limitations register (F15).

## D. Database architecture

Tenant tables carry `organization_id`/`project_id` with RLS policy `tenant_isolation` (enabled, not forced);
`vapt360_app` is subject to RLS, `vapt360_worker` has no access to SBOM/VEX/link tables, global catalogue tables
(OSV/NVD/KEV/EPSS) are SELECT-only for the application. The prioritised list and risk summary are evaluated per request
in PostgreSQL (`prioritisation.py`), mirroring the Python risk model; the SQL is written to stay robust without
planner statistics. Migration head: **`d3f5b7c9e1a2`** (previous `b6d8f0a2c4e6`).

## E. Statistics-maintenance design

Full description: [phase2-completion.md](phase2-completion.md), section 13. In short:

* After a **committed** vulnerability analysis or VEX import, the executor calls `app/db/maintenance.py`
  (`refresh_after_commit`): its own session, tenant context and `SET LOCAL ROLE vapt360_app`, one short transaction,
  never in the request path, never raises; it refuses to run while the caller's transaction is open.
* That session calls `public.sbom_refresh_planner_statistics(scope, primary_rows, secondary_rows)`. Scopes:
  `analysis` (sbom_components, sbom_vulnerability_component_results, sbom_component_vulnerability_matches) and `vex`
  (vex_statements, vex_statement_components). Catalogue tables are excluded (no evidence of need; their imports are
  global and reach auto-analyse thresholds).
* Threshold: at least 1,000 changed rows AND (never analysed OR at least 1 % of the table). Tuned by a sweep
  (section M): 2 % would have missed imports costing up to ~2.6 s; below ~0.6 % the penalty is <= ~0.2 s.
* Lock handling: `LOCK ... NOWAIT` then `ANALYZE (SKIP_LOCKED)`; a concurrently locked table is reported
  `skipped_locked`, never waited for and never reported as analysed. Outcomes are returned per table and logged.
* Rows written by the calling operation are passed in (PostgreSQL's table counters lag by up to ~10 s); measured:
  refreshing only the result and match tables is sufficient (0.50 s list), so a lagging `sbom_components` counter is
  harmless.

## F. Security architecture

| Requirement | Evidence |
|---|---|
| Maintenance role is not a superuser and cannot create roles/databases, bypass RLS, log in or replicate | `pg_roles`: all seven attributes false (incl. NOINHERIT); test `test_the_maintenance_role_has_no_privileged_attribute_and_no_membership` |
| No role membership; cannot become `vapt360` | `pg_auth_members` empty both ways; `pg_has_role(..., 'MEMBER'/'USAGE'/'SET')` false |
| Owns exactly five tables and the two functions; not the database or schema | test `test_the_role_owns_exactly_the_five_tables_and_the_two_functions` |
| Can ANALYZE only its own tables; cannot read or lock other tables, create schemas/tables/roles, alter itself | test `test_the_maintenance_role_cannot_escalate_or_touch_other_tables` (as the role: 42501 for each) |
| EXECUTE only for `vapt360_app`; not PUBLIC, not `vapt360_worker`; the app gains only this function | tests `test_only_the_application_role_may_execute_the_function`, `test_worker_and_public_cannot_execute_it` |
| No arbitrary table / SQL: fixed scopes, fixed schema-qualified tables, fixed `search_path` | tests rejecting unknown/injection scopes (22023) and invalid counts; offline migration test of the function body |
| Grants, RLS and tenant isolation preserved by the ownership transfer | test `test_ownership_transfer_preserved_grants_rls_and_tenant_isolation` (privileges equal the creating migrations' grants; RLS on, not forced; policy present; foreign organisation sees 0 rows) |
| `pg_stats` exposure | RLS tables remain hidden from `vapt360_app` in `pg_stats` (checked 2026-12-04) |
| A maintenance failure never fails the import or rolls back business data | tests `test_any_failure_is_logged_and_never_raised`, `test_a_function_error_is_contained`, `test_analysis_runs_maintenance_only_after_its_commit_and_a_failure_keeps_the_results` |

No new critical or high-severity security issue was introduced. The superuser table owner (`vapt360`) is a
pre-existing environment property; the design specifically avoids granting any of its privileges to the new role.

## G. Migration details (`d3f5b7c9e1a2`)

Creates `vapt360_stats_maint` if absent (refuses an existing role with any privileged attribute or membership);
refuses unless the five tables are owned by the migration owner; transfers ownership of exactly those tables; creates
the decision function and the SECURITY DEFINER function, revokes PUBLIC, grants EXECUTE to `vapt360_app` only.
Downgrade drops both functions and returns the tables to the migration owner; the cluster-wide role is kept (like
`vapt360_app`/`vapt360_worker`).

Verified on a disposable database: `b6d8f0a2c4e6` digest `5713cb4f89dee148` -> upgrade `d3f5b7c9e1a2` digest
`740798e1032939f9` (46 tables, 39 policies, 92 role-privilege rows unchanged; +2 functions) -> **downgrade returns
exactly `5713cb4f89dee148`** (ACLs and owners restored) -> re-upgrade `740798e1032939f9`. Risk: a brief ACCESS EXCLUSIVE
lock per table while the owner changes; a cluster-wide role is created. Not applied to `vapt360` or `vapt360_test`.

## H. Backend test results (2026-12-04, disposable database, head `d3f5b7c9e1a2`)

| Suite | Result |
|---|---|
| Full backend suite | **3,389 tests: 3,387 passed, 0 failed, 0 errors, 2 skipped (opt-in)**, 971 s |
| New: statistics maintenance (database + application + integration) | 42/42 |
| New: offline migration tests | 6/6 |
| New: severity-precedence regression | 1/1 |
| Opt-in committed concurrent-promotion race | passed (run separately on the disposable database) |
| Opt-in migration round trip | not run as the test (it creates its own database); the equivalent round trip was verified by digests (section G) |

Historical baseline 3,340 / 3,338; the 49 additional tests are the new ones above. Two existing tests that pin the head
revision were updated to the new successor (no assertion weakened).

## I. Frontend test results

Frontend unit tests (`npm test`) **832/832**; TypeScript (`tsc -b`) exit 0; ESLint exit 0; production build exit 0.
No frontend source changed in the closure work (frontend `src`, `e2e` and Playwright configuration unchanged since
`938ecca`).

Mocked Playwright suite on the current working tree (2026-12-04, existing configuration, every API call answered by the
mock): **113/115 in the full run**; the two failures were time-outs in `smoke.spec.ts` (forgot-password form and
invitation page not rendered within the time limit, lazily compiled pages on a loaded host). Re-run unchanged, the
whole `smoke.spec.ts` passed **5/5** (4.4 s and 2.7 s for the two tests). Classified as environmental, not a regression:
no test, configuration or frontend code was modified. (3 Dec: 115/115.)

## J. Real-backend browser results (2026-12-04)

Real FastAPI processes (`vapt360_app` under RLS) on isolated ports 8010/8011, isolated Vite dev servers on 5183/5184,
two disposable databases seeded through owner provisioning, the real catalogue CLI and the real API; no route mocked.
The enabled APIs also ran with `FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED=true` (process environment only); the API
logs show the hook after every analysis and VEX import commit (`not_needed` for these small imports).

| Spec | Result |
|---|---|
| vulnerabilities (Phase 2A) | 14/14 |
| inventory | 15/15 (first run: one test stalled ~15 min at the login button - environmental; the re-run passed in 1.3 min) |
| disabled-vulnerabilities | 1/1 |
| disabled (SBOM off) | 1/1 |
| vex (Phase 2B) | 4/4 |
| phase2-completion | 4/4 |
| disabled-vex | 1/1 |
| **Total** | **40/40** |

Persistence checked in the database afterwards: VEX documents (2 completed, 1 failed), 5 statements, exactly one
analyst decision with history, **no decision without an analyst** (imported statements created none), one promoted
finding still open with exactly one link (the repeated promotion changed nothing).

## K. Tenant isolation evidence

`test_rls` 19/19, SBOM/VEX/vulnerability database suites (tenant and worker tests) all pass on the new head; the
maintenance tests confirm a foreign organisation sees 0 rows in the five tables after the ownership transfer; the
real-browser suites verify cross-project and cross-organisation isolation and viewer read-only behaviour.

## L. RLS evidence

The five transferred tables keep RLS enabled (not forced) and their `tenant_isolation` policy; `vapt360_app`
privileges equal those granted by the creating migrations; `vapt360_worker` has none; the schema digest round trip
(section G) shows no other policy, grant or ACL changed.

## M. Performance benchmarks (2026-12-04, disposable database)

Synthetic dataset: catalogue of 2,500 OSV records through the real parser and store; 20 tenants with 5,000 components
each (one real import, 19 SQL copies of it) = 100,000 shared rows per table, analysed; then new tenants imported
through the real upload and analysis. Warm median of 7 (range); JIT at the server default (never triggered).

| Scenario (new 5,000-component tenant) | List | Risk summary |
|---|---|---|
| A/E: maintenance disabled, stale statistics | 12.07 s (11.28-13.04) | 11.79 s (11.26-13.64) |
| B: maintenance function as `vapt360_app` (5.32 s) | 0.44 s (0.39-0.53) | 0.56 s (0.46-0.76) |
| B: flag on, hook after commit (analysis + maintenance 13.6 s vs 9.3 s) | 0.51 s (0.47-0.59) | 0.50 s (0.46-0.59) |
| C: two concurrent maintenance calls (no blocking; each table analysed once) | 0.46 s (0.39-0.52) | 0.45 s (0.42-0.68) |
| D: small import (300 components, flag on: `not_needed`) | 0.12 s | 0.10 s |

Threshold sweep (maintenance off; stale -> analysed list): 300 rows 99 -> 63 ms; 600 rows 289 -> 68 ms; 1,200 rows
939 -> 107 ms; 2,500 rows 2,922 -> 310 ms. ANALYZE cost at ~120,000 rows: matches ~1.4-3.6 s, components and results
~0.4-0.9 s each; it does not block SELECT/INSERT (measured 2026-12-04 investigation).

JIT: the earlier ~18 s attribution is withdrawn; controlled tests showed no JIT effect on the list and summary and about
1 s in the VEX-heavy list on analysed data only.

## N. Known limitations

* CVSS v4.0 not calculated; KEV/EPSS are file imports (no live synchronisation).
* Executors and rate limits are per API process (one API process, or a shared limiter, before scaling out).
* The statistics-maintenance threshold was tuned on synthetic data up to ~120,000 shared rows only.
* UI write actions are gated by global role, while the API also requires project-level write membership (the API is
  authoritative; users may see a button and receive 403).
* Linking an existing finding is not alias-aware like promotion (suspected, not verified); the promotion panel hides
  the form once any link exists, also for a second asset.
* Distribution packages, container images and Yocto are not supported (Phase 3).
* Register: [known-limitations.md](known-limitations.md), F12-F15.

## O. Deferred Phase 3 work

Debian/RPM/Alpine package matching, container image scanning, Yocto image scanning, advanced reporting. Not started.

## P. Unresolved issues

* **15-minute import (NOT ESTABLISHED):** one SBOM import took ~1,400 s on 2026-12-04 in a test harness. Four faithful
  reproductions - fresh, vacuumed-while-empty, the exact original state, and SBOMs with 5,000 dependencies (real
  parsing, real dependency inserts and foreign-key checks) - took 5-13 s. During the dependency run the host disk queue
  reached 28 (median 12) with C: nearly full; host disk contention is the leading hypothesis, not a finding. The
  statistics maintenance is **not** claimed to address it.
* A browser test stalled once (~15 min at the login button) and passed on re-run; consistent with the same host
  contention, not attributed to the application.

Fixed in the closure work: vulnerability `severity_score` did not follow "source score first" (a higher calculated
score of another pair was shown and banded while labelled `source`); corrected in `prioritisation.py` with a regression
test. Two inaccurate code comments (a non-existent test reference; the EPSS header described as optional) corrected.

## Q. Operational requirements

Before any operational use: an approved procedure and backup to apply migrations `c8e1a3f5b7d9` ... `d3f5b7c9e1a2` to
`vapt360` (and, separately, `vapt360_test` - note that `pytest` upgrades `TEST_DATABASE_URL` to head automatically);
an approved operator procedure for CVSS rescoring and KEV/EPSS imports on protected databases (the CLI refuses them);
a decision on each feature flag; one API process per deployment; production-like data measurements; regular KEV/EPSS
imports.

## R. Rollback considerations

Feature flags off (restart the API) disables every Phase 2 module and the maintenance hook. `alembic downgrade
b6d8f0a2c4e6` removes the maintenance functions and restores table ownership (verified exact). Earlier Phase 2
migrations have documented downgrades that refuse rather than delete incompatible data. The `vapt360_stats_maint`
role is kept on downgrade and must be dropped manually once no database uses it.

## S. Final acceptance decision

| Criterion | Status |
|---|---|
| In-scope features reviewed | Met (independent audit, section C) |
| New migration passes on a disposable database (upgrade, downgrade, re-upgrade) | Met |
| Least-privilege maintenance; no superuser privilege granted | Met |
| Maintenance works under the actual application role; failures do not break business operations | Met |
| Tenant isolation and RLS intact | Met |
| Backend tests, frontend tests, typecheck, lint, build | Met |
| Real-backend browser tests and important workflows | Met (40/40; one environmental re-run) |
| Performance improvement demonstrated | Met (12.07 s -> 0.51 s list with the hook) |
| No new critical/high security issue | Met |
| Documentation updated; limitations recorded | Met |
| Disposable resources cleaned up | Met: every disposable database and the task-created role were dropped after identity checks, including the isolated smoke-test environment (database `vapt360_test_smoke_20261204` and its two test processes on 8010/5183) |
| Unexplained 15-minute import | **Open** (not reproduced) |

**Technical decision: ACCEPTED WITH LIMITATIONS** - the limitations in sections N and P. **Operational release: NOT
ACCEPTED** by this report (section Q).

| Status | Decision |
|---|---|
| Phase 2 technical completion | **ACCEPTED WITH LIMITATIONS** |
| Operational release | **NOT ACCEPTED** |
| Manual final browser testing (original frontend, backend and database, senior review) | **DEFERRED UNTIL AFTER PHASE 3** (the isolated smoke test of 2026-12-04 was abandoned before use and cleaned up) |
| Phase 3 | **Ready to begin** from the committed Phase 2 head |

## T. Evidence and test commands

Disposable databases only, each created with a run marker and checked on every connection (database name and the
cluster identity against the restricted operator record):

* Backend: `pytest -q tests` with `TEST_DATABASE_URL` pointing at the disposable database (via the guarded runner).
* Opt-in race: `VAPT360_RUN_COMMITTED_RACE=1 pytest tests/test_phase2_completion_database.py::test_two_concurrent_promotions_of_the_same_pair_create_one_finding`.
* Migration: `alembic upgrade b6d8f0a2c4e6`, `upgrade head`, `downgrade b6d8f0a2c4e6`, `upgrade head`, schema digest after each.
* Frontend: `npm test`; `npx tsc -b`; `npx eslint .`; `npx vite build`.
* Real browser: `npx playwright test -c e2e-real/playwright.real.config.ts <spec>` with `CP4B_APP_URL`, `CP4B_API`,
  `CP4B_CREDENTIALS`, `CP4B_OUT` (loopback test ports only).
* Performance: real upload (`parse_and_store`) and analysis (`request_analysis` -> `run_analysis`) as `vapt360_app`;
  list and summary SQL captured from `prioritisation.py`; 1 cold + 7 warm executions.
