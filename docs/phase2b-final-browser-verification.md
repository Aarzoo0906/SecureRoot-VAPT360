# Phase 2B — final clean real-browser verification

Date: 2026-12-02. Verification only: no application, test or configuration
file was changed for this run. Branch `main`, HEAD `1769a4e`, nothing staged.

Result legend: **passed**, **failed**, **skipped**, **not run**, **not verified**.

## 1. Objective

Run all four VEX-enabled real-browser tests (`frontend/e2e-real/vex.real.spec.ts`)
together in one Playwright run against a newly created disposable PostgreSQL
database, then the VEX-disabled test separately, plus the Phase 2A regression
suites. Previously the four tests had passed only across three runs
([phase2b-vex-report.md](phase2b-vex-report.md), section 3).

**Outcome: 4/4 passed in one run; 0 failed, 0 skipped, 0 interrupted.**

## 2. Environment preflight

| Item | Observed |
| --- | --- |
| Git | branch `main`, HEAD `1769a4e`, 0 staged; 107 `git status --porcelain` entries (216 with `--untracked-files=all`) |
| `.env` hashes (SHA-256, first 16) | `.env` `d2271dc09b850c00`, `backend/.env` `1c97a340962ca13e` |
| Feature flags (effective settings) | `feature_sbom_enabled`, `feature_sbom_vulnerabilities_enabled`, `feature_sbom_vex_enabled` all `False`; no `FEATURE_*` line in either `.env` |
| Running processes | no `node.exe` / `python.exe` processes; no listener on 8000, 5173, 8010, 8011, 5183, 5184, 4173 |
| PostgreSQL | 127.0.0.1:5433, PostgreSQL 16.15, the expected system identifier recorded in the restricted operator record (not stored in the repository) |
| Existing databases (OID) | postgres 5, template0 4, template1 1, vapt360 16384, vapt360_migtest 44271, vapt360_phase1_rehearsal 45515, vapt360_test 36318 |

## 3. PostgreSQL identity and disposable database

Tooling: the established guarded helper (`p2b_db.py`), copied with only the
database name, output folder and run-marker prefix changed. Its pool hook
checks `current_database()` and the system identifier on **every** connection
(API, seeds, CLI, pytest) and aborts on any other target; the protected
databases are only read from `pg_database` through `postgres`.

| Item | Value |
| --- | --- |
| Database | `vapt360_test_phase2b_clean_browser` (did not exist before; not protected) |
| OID / owner | 82499 / `vapt360` |
| Marker (database comment) | `phase2b-clean-browser-20261202T095045Z-18908` |
| Migration | empty → `a4c6e8f0b2d1` in 4.43 s; schema digest `a668c3b50dcd4843` (identical to the Phase 2B validation) |

## 4. Synthetic seed dataset

The existing Phase 2B seed scripts, unchanged apart from the guard import:

* Phase 1 (owner provisioning, CLI catalogue import with the system-id gate):
  Org A and Org B; users admin, analyst, viewer (project_a members), outsider
  (Org A, project_b only), admin_b (Org B, project_c); random passwords kept
  in the scratchpad only; OSV records GHSA-2345-6789-cfgh (CVE-2099-0001),
  a withdrawn GHSA-wxcf-gh23-4567 (CVE-2099-0001) and GHSA-jmpq-rvwx-2345
  (CVE-2099-0002); one NVD record CVE-2099-0001.
* Phase 2 (real API, `vapt360_app` under RLS): project_a SBOM with
  p2b-lodash 4.17.20, p2b-left-pad 1.3.0 and p2b-openssl 3.0.11 (amd64 and
  arm64); project_c SBOM with the same p2b-lodash; one completed analysis of
  project_a (4 components, 2 confirmed matches: CVE-2099-0001, CVE-2099-0002).
* The VEX documents (OpenVEX, a CycloneDX VEX from another publisher, a
  duplicate and an invalid one) and the analyst decision are created by the
  tests through the UI.

## 5. Exact browser test command

Temporary API `p2bc_browser_api.py 8010 on http://127.0.0.1:5183`
(PID 19948; SBOM, vulnerability and VEX flags set only in that process's
environment; role `vapt360_app`) and Vite on 5183 (PID 27168, ready in about
3 s, `VITE_API_BASE_URL=http://127.0.0.1:8010`, own cache directory). From
`frontend/`:

```
CP4B_APP_URL=http://127.0.0.1:5183 CP4B_API=http://127.0.0.1:8010 \
CP4B_CREDENTIALS=<scratchpad>/p2bc/browser_seed.json CP4B_OUT=<scratchpad>/p2bc/real_out \
npx playwright test -c e2e-real/playwright.real.config.ts '[\\/]vex\.real\.spec\.ts' --trace retain-on-failure
```

## 6. Four-test suite result (one run, Edge, 85 s wall clock, 1.3 min reported)

| # | Test | Result | Duration |
| --- | --- | --- | --- |
| 1 | an analyst uploads OpenVEX and CycloneDX VEX; statements apply only by exact identity | passed | 38.7 s |
| 2 | review shows the conflict; an analyst decision becomes the effective status with history | passed | 11.1 s |
| 3 | viewers read but cannot change; other projects and organisations see nothing | passed | 11.7 s |
| 4 | the vulnerability detail shows VEX and catalogue intelligence, including conflicting source data | passed | 8.4 s |

Collected 4, passed 4, failed 0, skipped 0, interrupted 0. No trace or
screenshot was produced (traces are retained on failure only).

## 7. Disabled-feature test result

Separate temporary API `p2bc_browser_api.py 8011 off http://127.0.0.1:5184`
(PID 11100, VEX flag false in that process only) and Vite 5184 (PID 26400),
same database, run after the enabled suite:
`npx playwright test -c e2e-real/playwright.real.config.ts '[\\/]disabled-vex\.real\.spec\.ts' --trace retain-on-failure`
→ collected 1, **passed 1**, failed 0, skipped 0 (39 s). No VEX navigation
or cards, the page reports "not enabled", every VEX route returns 404, module
discovery lists only `sbom` and `sbom-vulnerabilities`, Phase 2A detail works.

## 8. Phase 2A regression results

| Suite | Command | Collected | Passed | Failed | Skipped |
| --- | --- | --- | --- | --- | --- |
| Database-backed (SBOM, 2A, VEX, RLS, least privilege, finding models) on the disposable database, before seeding | `p2bc_db.py pytest -p no:cacheprovider -q tests/test_sbom_database.py tests/test_sbom_import_database.py tests/test_sbom_inventory_database.py tests/test_sbom_postgres_gaps.py tests/test_sbom_vuln_database.py tests/test_sbom_vex_database.py tests/test_rls.py tests/test_database_least_privilege.py tests/test_finding_models.py` | 216 | 215 | 0 | 1 |
| Database-free (23 SBOM / 2A files, 4 VEX files, registry test) | `venv/Scripts/python -m pytest --noconftest -p no:cacheprovider …` | 1002 | 1002 | 0 | 0 |
| Mocked browser, all specs (includes the 2A and VEX specs) | `npx playwright test` | 105 | 105 | 0 | 0 |

The skip is `test_finding_models.py::test_migration_upgrade_and_downgrade_preserve_rows`
(opt-in `VAPT360_RUN_MIGRATION_ROUNDTRIP`; the guarded runner keeps it off so
no further database is created). Database-backed per file: sbom_database 26,
sbom_import_database 5, sbom_inventory_database 29, sbom_postgres_gaps 8,
sbom_vuln_database 31, sbom_vex_database 18, rls 19,
database_least_privilege 32, finding_models 48.

**Not run:** the Phase 2A real-browser specs (`vulnerabilities.real.spec.ts`,
`disabled-vulnerabilities.real.spec.ts`). They need the separate Phase 2A seed
dataset; the VEX fixtures are not compatible and were not reused for them.
The full backend suite (3,075 tests) was not re-run in this verification; its
last run is in [phase2b-vex-report.md](phase2b-vex-report.md).

## 9. Authorization and tenant-isolation results

Browser and API (tests 1–3 and the disabled test): the analyst uploaded,
recorded a decision and history version 1; a stale `expected_version` was
refused (409); the viewer saw a read-only panel and received 403 for a
decision and an upload; outsider (same organisation, other project) and
admin_b (other organisation) received 404 on overview, documents,
reconciliation and component views; Org B's project with the same
p2b-lodash version has no documents and no statements (cross-project
statements not applied); markup in author and impact text rendered as text,
with no script executed (`window.__p2b` undefined); every browser request
went only to the temporary API.

PostgreSQL RLS on the seeded data (guarded, read-only check with
`SET LOCAL ROLE` and the application's tenant settings, rolled back):

| Context | documents | statements | links | decisions | history |
| --- | --- | --- | --- | --- | --- |
| Owner (no RLS) | 3 | 5 | 3 | 1 | 1 |
| `vapt360_app`, Org A tenant | 3 | 5 | 3 | 1 | 1 |
| `vapt360_app`, Org B tenant | 0 | 0 | 0 | 0 | 0 |
| `vapt360_app`, platform scope | 0 | 0 | 0 | 0 | 0 |
| `vapt360_app`, worker scope | 0 | 0 | 0 | 0 | 0 |

`vapt360_worker`: permission denied on `vex_documents`. As `vapt360_app` (Org A):
`DELETE FROM vex_decision_events`, `UPDATE vex_decision_events`,
`DELETE FROM vex_documents` → permission denied. No privilege was changed.

"No arbitrary URL is fetched": the browser traffic assertion found no request
outside the temporary API; the backend has no fetch code for document URLs.
Server-side outbound traffic was **not** monitored separately (not verified at
the network level).

## 10. Console and network errors

Each test fails on any browser console error other than the browser's own
"Failed to load resource" line for expected 401/403/404/409/422 answers, and
on any request to another origin; all passed. The expected non-2xx answers
were the duplicate upload (409), the rejected document (422), the stale
decision (409), the viewer's refused writes (403) and the cross-tenant 404s.
API log (warnings and errors only): one line, the startup banner; no
traceback, error, password, token or connection string.

## 11. Performance observations

Migration 4.43 s; seed phase 2 (2 SBOM uploads, 1 analysis) completed within
the run; Vite ready in about 3 s; enabled suite 85 s (test 1, four uploads
through the UI, 38.7 s); disabled suite 39 s; database-backed regression
151 s. No load or stress test was run; the 5,000-statement benchmark
(17.2 s) was not re-measured.

## 12. Cleanup evidence

* Temporary processes: PIDs 19948 (API 8010) and 11100 (API 8011) verified as
  `p2bc_browser_api.py`, 27168 (Vite 5183) and 26400 (Vite 5184) verified as
  Vite with those ports; only these four were stopped; ports 8010, 8011,
  5183, 5184 then free.
* Database: final snapshot digest `a668c3b50dcd4843`; the drop command
  verified the run marker and zero sessions, then dropped
  `vapt360_test_phase2b_clean_browser` ("still exists: False").
* Post-drop catalogue identical to the preflight (same OIDs, owners, ACLs for
  `vapt360` 16384 and `vapt360_test` 36318); system identifier unchanged.
* DPDPA (port 5432, separate Docker VM): not connected to, no container,
  volume, network or compose change.

## 13. Git and environment safety

Branch `main`, HEAD `1769a4e`, nothing staged, committed or pushed; every
original `git status` entry still present; `.env` and `backend/.env`
hashes unchanged; no feature flag changed outside the temporary processes.
After the run: 107 → 108 entries; the only new entry is this report
(`docs/phase2b-final-browser-verification.md`); no entry missing. The
mocked suite's own dev server on 4173 (started and stopped by Playwright) is closed.

## 14. Remaining limitations

Not verified here: Phase 2A real-browser specs (need their own seed), the
full 3,075-test backend suite (not re-run), server-side outbound network
monitoring, performance beyond the earlier 5,000-statement measurement. The
migration is still not applied to `vapt360` or `vapt360_test`. Product
limitations are unchanged ([vex.md](vex.md), section 11).

## 15. Final acceptance recommendation

The acceptance target is met: the four VEX-enabled real-browser tests passed
together in one clean run against a new disposable database, the disabled
test passed separately, the regression suites listed above passed, and
cleanup was verified. Recommend accepting Phase 2B as verified for this
scope. Production use still needs a decision to apply migrations
`e3b5d7f9a1c4` and `a4c6e8f0b2d1` (after a verified backup) and
production-like performance measurements.
