# Testing

Status as of 2026-11-25. How to run each test suite, what the suites cover,
the last recorded results, and what is not covered.

## 1. Backend (pytest)

### 1.1 Prerequisites

* The backend virtual environment in `backend/venv` with
  `backend/requirements.txt` installed. For coverage, also install
  `backend/requirements-dev.txt` (pytest-cov 7.0.0, coverage 7.17.4; never
  installed in an image):

  ```powershell
  cd D:\SecureRoot-VAPT360\backend
  .\venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
  ```

* A PostgreSQL 16 server reachable from the host, with a **separate test
  database** (the development setup uses `vapt360_test` in the same
  container as `vapt360`).
* `TEST_DATABASE_URL` set in the environment or in `backend/.env`, for
  example `postgresql+psycopg://<user>:<password>@127.0.0.1:5433/vapt360_test`.
  A plain `postgresql://` URL is converted to the psycopg 3 driver.
* The login in `TEST_DATABASE_URL` must be able to run `SET LOCAL ROLE
  vapt360_app` and `SET LOCAL ROLE vapt360_worker` (the RLS tests do this).
  In development it is the same superuser login as the development database.

### 1.2 Database safety rules

Enforced by `backend/tests/db_guard.py`, called from `pytest_sessionstart` and
again by the `test_engine` fixture in `backend/tests/conftest.py`. The run
stops with a usage error, before any connection, unless:

1. `TEST_DATABASE_URL` is set. There is no fallback to `DATABASE_URL`.
2. The database name contains one of the markers `_test`, `test_`, `-test`
   or `test-` (case-insensitive), e.g. `vapt360_test`.
3. It is not the same database (same host, port and name) as `DATABASE_URL`.

Error messages show host, port and database name only, never credentials.

Further behaviour from `conftest.py`:

* At session start the suite runs `alembic upgrade head` on the test
  database, so the test database is always migrated to head.
* `DB_SESSION_ROLE` is cleared for the run: fixtures run as the table owner.
  `tests/test_rls.py` and the worker RLS tests switch roles explicitly.
* Every test runs inside one outer transaction that is rolled back.
  Service-level `commit()` calls only release a SAVEPOINT
  (`join_transaction_mode="create_savepoint"`), so no rows remain.
* App code that opens its own session (worker lease renewer, loaders,
  `/health/db`) is rebound to the test engine for the session.
* Rate-limit counters are reset around every test; scanner DNS resolution is
  replaced by a fixed in-process map, so no test resolves a real name.

The opt-in migration round trip
(`tests/test_finding_models.py::test_migration_upgrade_and_downgrade_preserve_rows`)
runs only with `VAPT360_RUN_MIGRATION_ROUNDTRIP=1`. It creates and drops its
own database whose name starts with `vapt360_test_migration_`, and refuses
any other name (`assert_disposable_migration_database`).

### 1.3 Commands

From `backend/` (`pytest.ini` sets `testpaths = tests` and `addopts = -q`):

```powershell
cd D:\SecureRoot-VAPT360\backend
.\venv\Scripts\python.exe -m pytest                                        # full suite
.\venv\Scripts\python.exe -m pytest tests\test_rls.py                      # one file
.\venv\Scripts\python.exe -m pytest --cov=app --cov-report=term-missing    # with coverage
```

`pytest.ini` also turns SQLAlchemy `SAWarning` into errors. The full suite
took about 20 minutes on the development machine (Phase 1 report, §18 and D8).

### 1.4 Conditional skips

| Condition | Effect |
| --- | --- |
| WeasyPrint native libraries (Pango and related) not loadable | PDF tests in `tests/test_reports.py` (`needs_pdf` marker) and the whole of `tests/test_report_history.py` are skipped. On Windows set `PDF_NATIVE_LIBRARY_DIR` to the folder with those DLLs. |
| `pypdf` not installed | `tests/test_reports.py` is skipped (`importorskip`); one check in `tests/test_e2e_workflow.py` too. |
| `VAPT360_RUN_MIGRATION_ROUNDTRIP` not `1` | migration round trip skipped. |

The last full run recorded 1 skip; which test it was is not recorded
(unverified; the migration round trip is the only skip that is off by
default).

### 1.5 Test areas

Representative files (all present in `backend/tests/`):

| Area | Files |
| --- | --- |
| Multi-tenancy (cross-organisation access, every role, route families) | `test_multitenancy.py` |
| Row-level security under `vapt360_app` / `vapt360_worker` (SQL level) | `test_rls.py` |
| Project membership and effective roles | `test_project_membership.py` |
| Identity: invitations, password reset, refresh rotation, logout | `test_identity.py`, `test_auth.py` |
| E-mail delivery | `test_email_service.py` |
| Reports and report history | `test_reports.py`, `test_report_history.py` |
| Dashboard | `test_dashboard_v2.py`, `test_dashboard_and_registration.py` |
| Findings | `test_finding_identity.py`, `test_finding_ingestion.py`, `test_finding_lifecycle.py`, `test_finding_review.py`, `test_finding_bulk.py`, `test_findings_api.py` |
| Scanner adapters and imports | `test_scanner_adapters.py`, `test_mobsf_adapter.py`, `test_openapi_checks.py`, `test_report_imports.py`, `test_nmap_adapter.py`, `test_zap_adapter.py`, `test_nuclei_adapter.py` |
| Worker | `test_worker.py`, `test_worker_operational.py`, `test_worker_image_verify.py`, `test_job_outcome_and_cancel.py` |
| Compose and container hardening | `test_compose_hardening.py`, `test_secret_files.py`, `test_proxy_alias.py`, `test_squid_listen.py` |
| Scope and authorization | `test_scope.py`, `test_scope_address_matrix.py`, `test_scope_address_exclusions.py`, `test_authorizations.py`, `test_authorization_audit.py`, `test_lab_network_policy.py` |
| Migrations and schema drift | `test_finding_models.py` (`alembic check` equivalent; opt-in round trip) |
| End-to-end API workflow | `test_e2e_workflow.py` |

## 2. Frontend

From `frontend/`:

| Command | What it does |
| --- | --- |
| `npm test` | `node --test "src/**/*.test.ts"`: unit tests of pure logic (utils, services, navigation). React page components are not unit-tested. |
| `npm run lint` | `eslint .` |
| `npx tsc -b --noEmit` | type check |
| `npm run build` | `tsc -b && vite build` (production build) |

## 3. Playwright

Both configurations use the locally installed Microsoft Edge
(`channel: "msedge"`), headless, one worker, no retries.

### 3.1 Mocked-API smoke tests

```powershell
cd D:\SecureRoot-VAPT360\frontend
npm run e2e
```

* Config `frontend/playwright.config.ts`, tests in `frontend/e2e/`
  (`smoke.spec.ts`, fixtures in `fixtures.ts`).
* Starts its own Vite dev server on `127.0.0.1:4173`
  (`reuseExistingServer: false`). The API is mocked with `page.route`; no
  backend, database or network access is needed.
* Five tests: sign-in page with no token in web storage; forgot-password
  generic answer and development link; invitation token removed from the
  address bar; Super Admin lands on the platform overview without tenant
  calls; no unexpected API calls on the sign-in page.

### 3.2 Live tests

```powershell
cd D:\SecureRoot-VAPT360\frontend
$env:VAPT360_E2E_CREDS = "<path>\creds.json"
npx playwright test -c playwright.live.config.ts
```

* Config `frontend/playwright.live.config.ts`, tests in
  `frontend/e2e-live/live.spec.ts`. Base URL `http://127.0.0.1:5173`.
  It does **not** start any server: the frontend dev server (5173) and the
  API (8000) must already be running.
* Skipped unless `VAPT360_E2E_CREDS` names a JSON file mapping e-mail to
  password. The spec signs in as `zz-verify-20261123-<key>@example.com` with
  the keys `analyst-a`, `admin-a` (organisation A), `analyst-b`
  (organisation B) and `superadmin`.
* The accounts used on 2026-11-23 are now deactivated and the credentials
  file was deleted. A rerun needs new test accounts (and the e-mail pattern in
  the spec adjusted to them). Never commit the credentials file.

### 3.3 SBOM Management (optional module)

* Backend: `tests/test_sbom_*.py` (parser, ingestion, migration rendering,
  routes, and the `*_database*` / `test_sbom_postgres_gaps.py` PostgreSQL
  suites). The test harness can migrate its configured database
  automatically, so follow section 1.2 and point database-backed runs only
  at a **disposable, explicitly approved** database, never `vapt360` or
  `vapt360_test`.
* Frontend: unit tests in `src/services/sbom*.test.ts` and
  `src/utils/sbom*.test.ts`; mocked-API browser tests in `e2e/sbom.spec.ts`
  and `e2e/sbom-inventory.spec.ts` (inventory, component detail,
  dependencies and dependents).
* Real-browser tests (no mocks) in `e2e-real/`: `enabled.real.spec.ts`,
  `inventory.real.spec.ts` and `disabled-inventory.real.spec.ts` (port 8010;
  `disabled.real.spec.ts` is the older variant pinned to port 8011). They
  need an isolated API and Vite started by the operator against a disposable
  database, and the `CP4B_*` variables described in
  `e2e-real/playwright.real.config.ts`. Logins are rate-limited (30 per IP
  per 5 minutes), so wait about 5 minutes between consecutive full runs.
* Results and verification status: [sbom-management.md](sbom-management.md),
  section 8.

### 3.4 VEX (Phase 2B, optional module)

Commands and suites: [vex.md](vex.md), section 13. Database-backed VEX tests
run only through a guarded runner against a freshly created disposable
database; never against `vapt360_test`.

### 3.5 Phase 2 completion (optional modules)

* Database-free (`pytest --noconftest`): `test_sbom_vuln_cvss.py`, `test_sbom_vuln_versions_ecosystems.py`,
  `test_sbom_vuln_risk.py`, `test_sbom_vuln_references.py`, `test_vuln_exploit_import.py`, `test_sbom_vex_stale_evidence.py`,
  `test_phase2_completion_migration.py` (offline rendering of migration `b6d8f0a2c4e6`).
* PostgreSQL (disposable database only): `test_phase2_completion_database.py` (promotion, idempotency, aliases, related
  findings, VEX safety, RLS, SQL risk parity with the Python model, list filters and ranking, KEV/EPSS stores, rescore,
  pair-specific staleness, asynchronous import, re-import, asset context audit). The real concurrency test
  `test_two_concurrent_promotions_of_the_same_pair_create_one_finding` commits rows that cannot be removed (audit events
  are immutable) and runs only with `VAPT360_RUN_COMMITTED_RACE=1` on a database that is dropped afterwards.
* The VEX PostgreSQL tests run the real background import synchronously through an inline executor on the test
  connection (`InlineImportExecutor` in `test_sbom_vex_database.py`).
* Mocked browser: new tests in `e2e/sbom-vulnerabilities.spec.ts` (risk/exploitation/VEX filters, risk explanation,
  promotion with confirmation, refusals, viewer) and `e2e/sbom-vex.spec.ts` (asynchronous progress, background
  rejection, explicit re-import).
* Results: [phase2-completion-verification-report.md](phase2-completion-verification-report.md).

## 4. Last recorded results

| Check | Command | Result | Recorded |
| --- | --- | --- | --- |
| Backend full suite | `pytest` | 1611 passed, 0 failed, 1 skipped (no coverage in this run) | 2026-11-23 audit, after the OpenAPI loader fix |
| Backend line coverage | `pytest --cov=app` | 94% (10,775 statements, 688 missed) | 2026-11-23, before the OpenAPI loader fix |
| Frontend unit tests | `npm test` | 478 passed, 0 failed | 2026-11-23 |
| Backend full suite (Phase 2B) | guarded runner, disposable `vapt360_test_phase2b_val`, `pytest tests` | 3075 tests: 3074 passed, 0 failed, 1 skipped (opt-in migration round trip) | 2026-12-02 |
| Backend database-free (SBOM, vulnerabilities, VEX) | `pytest --noconftest` on 27 files + registry test | 1002 passed, 0 failed | 2026-12-02 |
| Frontend unit tests | `npm test` | 822 passed, 0 failed | 2026-12-02 |
| Mocked browser (all specs) | `npx playwright test` | 105 passed, 0 failed (11 VEX) | 2026-12-02 |
| Real browser (VEX on / off) | `e2e-real/vex.real.spec.ts`, `disabled-vex.real.spec.ts` | 4 + 1 passed (see the Phase 2B report for the runs) | 2026-12-02 |
| **Corrective task** backend full suite | guarded runner, fresh `vapt360_test_corrective_full2`, `pytest tests` | 3097 tests: 3096 passed, 0 failed, 1 skipped (opt-in round trip) | 2026-12-02 |
| **Corrective task** backend DB-free | `pytest --noconftest` on 27 files + registry test | 1019 passed, 0 failed | 2026-12-02 |
| **Corrective task** frontend unit | `npm test` | 823 passed, 0 failed | 2026-12-02 |
| **Corrective task** mocked browser | `npx playwright test` | 106 passed, 0 failed | 2026-12-02 |
| **Corrective task** real browser, Phase 2A | `vulnerabilities`, `inventory`, `disabled-vulnerabilities`, `disabled` (one command each, VEX on for the enabled suites) | 14 + 15 + 1 + 1 = 31 passed in the final runs (earlier attempts in the corrective report) | 2026-12-02 |
| **Corrective task** real browser, Phase 2B | `vex.real.spec.ts` (one run), `disabled-vex.real.spec.ts` | 4 + 1 passed | 2026-12-02 |
| Lint and types | `npm run lint`, `tsc` | clean | 2026-11-23 |
| Production build | `npm run build` | succeeded | 2026-11-23 |
| Playwright, mocked API | `npm run e2e` | 5 / 5 (Edge) | 2026-11-23 |
| Playwright, live | `npx playwright test -c playwright.live.config.ts` | 4 / 4 | 2026-11-23 |
| Live API checks | session-local script | 41 / 41 | 2026-11-23 |
| Live two-organisation checks (RLS enforced) | session-local script | 75 / 75 | 2026-11-23 |

The two live-check scripts are not in the repository. They are kept in
`D:\VAPT360-recovery-20261123\scripts\`. Detail of what they checked:
`docs/phase1-completion-report.md` (D7, E4, R6).

## 5. Known flaky test

`backend/tests/test_job_outcome_and_cancel.py::test_cancel_while_running_stops_the_process_tree`
fails about 1 run in 4. Cause: a race in the test harness, where the main
thread and the lease-keeper thread share one SQLAlchemy session. It was also
flaky with the pre-Phase-1 worker. It is not an application defect. Status:
unresolved. Re-run the file on failure before treating it as a regression.

## 6. Gaps

* **RLS not enforced end-to-end in the automated suite.** Fixtures run as the
  table owner, so API flows under the enforced `vapt360_app` role are covered
  only by `tests/test_rls.py` at SQL level and by the live runs. Three RLS
  defects were found only in live runs and are fixed: the audit insert in the
  `auth` / `platform` scopes (migration `a3e5c7b9d2f6`), the Organisation
  Admin profile update (migration `b8d1f3a5c7e9`), and the OpenAPI document
  loader's tenant context in the worker.
* **Coverage** has not been re-measured since the OpenAPI loader fix.
* **Downgrades** have not been exercised for the five newest migrations
  (`d4c8e1f6a2b9`, `e7a3b5c9d1f4`, `f9b2d6e4a8c3`, `a3e5c7b9d2f6`,
  `b8d1f3a5c7e9`); only upgrades were applied and checked.
* **No automated accessibility or responsive-layout tests.** Colour contrast is
  checked by unit tests (`utils/contrast.ts`, exercised from
  `utils/severity.test.ts`); there is no screen-reader, keyboard or viewport
  test.
* **React pages** are covered only by type check, build and the Playwright
  runs, not by component tests.
* **Live Playwright** depends on manually created accounts; there is no
  seeding script in the repository.

## Master completion sprint (2026-11-26)

New backend suites:

| File | Covers |
| --- | --- |
| `tests/test_employee_onboarding.py` | invitation name and project access (applied only on acceptance, also under enforced RLS), validation, cross-tenant invitation privacy, admin confirmation, last-admin rule, Team Members data, user activity, RLS of `invitation_project_grants` |
| `tests/test_role_permission_sweep.py` | every API route from the OpenAPI document: no Viewer write, no organisation administration for Analysts/Viewers, `/platform/*` only for the Super Admin, no implicit tenant access for the Super Admin |
| `tests/test_multi_org_workflow.py` | Task 6: Super Admin → new organisation → first admin → two Analysts and two Viewers with project access → isolation both ways, revocation, role change, deactivation with session end, invitation expiry/revoke, audit fields |
| `tests/test_dashboard_metrics.py` | platform overview metrics (real counts, 14-day activity, users per organisation), Super Admin only, under enforced RLS; every tenant dashboard endpoint under enforced RLS without cross-organisation data |
| `tests/test_database_least_privilege.py` | Task 8: exact worker privilege matrix, no default ACL, database ACL, `platform_org_stats()` scope matrix, the worker pipeline under `vapt360_worker` |

Results are recorded in `docs/master-sprint-20261126.md`.
