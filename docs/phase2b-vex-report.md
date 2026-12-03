# Phase 2B — VEX and advanced vulnerability intelligence: implementation and verification report

Date: 2026-12-02. Branch `main` at `1769a4e`; all Phase 2B work is **uncommitted**.
Reference documentation: [vex.md](vex.md). **Superseded in part (2026-12-02):** the trust policy (imported statements
are no longer effective without an analyst decision) and bounded reconciliation are described in
[phase2a-phase2b-corrective-verification-report.md](phase2a-phase2b-corrective-verification-report.md).

Status vocabulary: **Implemented and tested** (code exists and a test that
exercised it passed), **Partially implemented**, **Unsupported** (deliberately
out of scope, refused or recorded), **Not verified** (exists, not exercised).

## 1. Scope and status

| Area | Status | Evidence |
| --- | --- | --- |
| A. VEX document management (CycloneDX 1.4–1.6 JSON, OpenVEX 0.2.0; validation, limits, SHA-256, duplicates, versions, supersession, withdrawal, failed-import records, provenance) | Implemented and tested | `test_sbom_vex_parsing.py` (41), `test_sbom_vex_api.py` (40), `test_sbom_vex_database.py` (18), mocked and real browser |
| B. Status and justification engine (explicit mappings) | Implemented and tested | parsing tests; [vex.md](vex.md) §2 |
| C. Correlation by PURL/CPE only; ambiguous never applied; no cross-project influence | Implemented and tested | `test_sbom_vex_reconciliation.py`, database and real-browser isolation tests |
| D. Advanced intelligence from the catalogue (aliases, provenance, freshness, conflicting source data) | Implemented and tested | real-browser test (withdrawn vs active OSV record), database test (alias resolution), mocked browser |
| E. Reconciliation (conflicts, newest per publisher, withdrawn/superseded excluded, stale decisions, explanations, review-required; affected ≠ exploitable) | Implemented and tested | 34 unit tests, database and browser tests |
| F. Analyst decisions (accept/reject statement, justification, comment, evidence, remediation, history, reopen, optimistic concurrency; viewers read-only) | Implemented and tested | database, API, mocked and real browser |
| G. Audit events (11 event types) | Implemented and tested | `audits()` assertions in `test_sbom_vex_database.py` |
| Feature flag `FEATURE_SBOM_VEX_ENABLED` (default false; needs SBOM + vulnerabilities) | Implemented and tested | flag matrix in `test_sbom_vex_api.py`; real-browser disabled run |
| Signature verification | Unsupported | provenance always `unverified`; `signature_verification: false` |
| CycloneDX XML VEX, CSAF, other OpenVEX versions, version ranges, BOM-Links | Unsupported (refused or recorded unresolved) | parsing tests |
| Migration on `vapt360` / `vapt360_test` | Not applied (needs separate approval) | gate snapshots |
| Performance beyond 5,000 statements | Not verified | [vex.md](vex.md) §12 |

## 2. Database

Migration `a4c6e8f0b2d1` (down revision `e3b5d7f9a1c4`, single head): tables
`vex_documents`, `vex_statements`, `vex_statement_components`,
`vex_decisions`, `vex_decision_events`, each with RLS `tenant_isolation`
(USING and WITH CHECK), PUBLIC revoked, worker no access, app grants
SELECT/INSERT/UPDATE (documents, statements, decisions), SELECT/INSERT/DELETE
(links), SELECT/INSERT (history).

Disposable database `vapt360_test_phase2b_val` (created for this run with a
marker comment, system identifier (expected value kept in the restricted operator record, not in the repository) checked on every
connection, dropped at the end):

| Step | Result |
| --- | --- |
| Upgrade empty → `e3b5d7f9a1c4` | schema digest `fa6fcf10c4ff4d8b` (= Phase 2A baseline) |
| Upgrade → `a4c6e8f0b2d1` | 1.79 s, digest `a668c3b50dcd4843`; 5 tables added, nothing else changed (diff 0 for every non-VEX object) |
| Downgrade → `e3b5d7f9a1c4` | 1.44 s, digest `fa6fcf10c4ff4d8b` (exact) |
| Re-upgrade → `a4c6e8f0b2d1` | 1.75 s, digest `a668c3b50dcd4843` (exact) |
| Final snapshot before drop | digest `a668c3b50dcd4843`; database dropped, "still exists: False" |

## 3. Test results

| # | Suite and exact command | Collected | Passed | Failed | Skipped |
| --- | --- | --- | --- | --- | --- |
| 1 | Database-free backend: `venv/Scripts/python -m pytest --noconftest -p no:cacheprovider` on the 23 Phase 1/2A SBOM and catalogue files + 4 VEX files + `tests/test_feature_modules.py::test_default_registry_contains_exactly_the_sbom_module` (final run, after all fixes) | 1002 | 1002 | 0 | 0 |
| 2 | Full backend on the disposable database: `p2b_db.py pytest -p no:cacheprovider -q tests` | 3075 | 3074 | 0 | 1 |
| 3 | Database suites after the late fixes: `p2b_db.py pytest tests/test_sbom_vex_database.py tests/test_sbom_vuln_database.py tests/test_finding_models.py tests/test_rls.py tests/test_database_least_privilege.py` | 148 | 147 | 0 | 1 |
| 4 | Frontend unit: `npm test` | 822 | 822 | 0 | 0 |
| 5 | Type check `npx tsc -b`, lint `npx eslint .`, build `npx vite build` | — | exit 0 | — | — |
| 6 | Mocked browser, VEX: `npx playwright test e2e/sbom-vex.spec.ts` (second run) | 11 | 11 | 0 | 0 |
| 7 | Mocked browser, all specs: `npx playwright test` | 105 | 105 | 0 | 0 |
| 8 | Real browser, VEX on (Edge, API 8010, Vite 5183): `npx playwright test -c e2e-real/playwright.real.config.ts '[\\/]vex\.real\.spec\.ts'` | 4 | 4 (over three runs, below) | — | — |
| 9 | Real browser, VEX off (API 8011, Vite 5184): `… '[\\/]disabled-vex\.real\.spec\.ts'` | 1 | 1 | 0 | 0 |

The single skip (rows 2 and 3) is `test_finding_models.py::test_migration_upgrade_and_downgrade_preserve_rows`,
opt-in (`VAPT360_RUN_MIGRATION_ROUNDTRIP=1`); the guarded runner keeps it off so
no further database is created. The VEX round trip was run explicitly (section 2).
Row 2 ran before the two late backend fixes (section 4); rows 1 and 3 ran after them.

Real-browser runs (VEX on), reported exactly:

1. Run 1: test 1 (uploads) passed; test 2 failed — a product defect (section 4, item 2); tests 3–4 not run (serial).
2. Fix, API restarted; run 2 with tests 2–4: test 2 passed; test 3 failed on a wrong test expectation (count map shape); test 4 not run.
3. Test expectation corrected; run 3 with tests 3–4: both passed.

Mocked VEX spec run 1: 8 passed, 3 failed on test locators (duplicate page heading; confirmation dialogs use `role="alertdialog"`); run 2: 11 passed.

## 4. Defects found and fixed during verification

1. Migration used `Text()` without the `sa.` prefix (found by the offline migration test before any database run).
2. Explanations omitted the "affected does not confirm exploitability" sentence when "affected" was only one side of a conflict or the analyst decision (found by the real browser); unit test added.
3. `correlated_at` / `withdrawn_at` used the application clock while SBOM import times use the database clock; both now use the database clock (found by the PostgreSQL tests).
4. **Memory exhaustion:** statement queries joined the document entity and loaded the stored file per row — `MemoryError` at 5,000 statements (found by the performance run). `content` and `source_statement` are now deferred; the failed import left no rows (atomic).

## 5. Performance

See [vex.md](vex.md) §12: 5,000-statement upload 17.2 s, reconciliation of
4,500 pairs 1.5 s, re-correlation 9.5 s, API working set 122 → 149 MB.

## 6. Environment safety

Protected databases `vapt360` and `vapt360_test` were never connected to
(identity read only from `pg_database` via `postgres`); their OIDs and ACLs
are unchanged before and after. DPDPA (port 5432) was not touched. No
container, volume, network or compose file was changed; temporary API and
Vite processes on 8010/8011/5183/5184 were started for the run and stopped.
`.env` files unchanged (`backend/.env` hash `1c97a340962ca13e`). No existing
feature flag changed. Nothing staged or committed.

## 7. Not done / limitations

Migration not applied to any protected database; no signature verification;
JSON only; no version ranges; no BOM-Link resolution; no automatic
re-correlation; performance measured only up to 5,000 statements; not
production-ready without a decision, migration approval and production-like
measurements. Full list: [vex.md](vex.md) §11.
