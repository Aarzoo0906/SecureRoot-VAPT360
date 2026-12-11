# Known limitations

Status as of 2026-11-25; Phase 1-3 remediation entries added 2026-12-07 (F15 note, F16) and 2026-12-09 (F17). One consolidated list. Each item has a required
action and a classification:

* **Phase 1 exception**: accepted gap in the Phase 1 delivery.
* **User-dependent**: needs an action or decision by the owner.
* **Phase 2**: planned for the production phase.

Items marked "environment state" describe the development database or
containers as recorded on 2026-11-23; they were not re-checked for this
document.

Related: [security.md](security.md), [testing.md](testing.md),
[user-administration.md](user-administration.md),
[multi-tenancy.md](multi-tenancy.md),
[phase1-completion-report.md](phase1-completion-report.md).

## 1. Features not completed

| # | Limitation | Required action | Class |
| --- | --- | --- | --- |
| F1 | **Resolved 2026-11-26:** bulk triage can set an accepted-risk expiry ("Accept until"), validated like the single-finding form. | — | Resolved |
| F2 | Group-by-CWE on the Findings page covers the current page only. | Server-side grouping. | Phase 1 exception |
| F3 | **Resolved 2026-11-26:** the Findings page follows the selected project (with "Show all projects"); no selection lists every project the user can access. An asset filter is still API-only. | Asset filter in the UI. | Partly resolved |
| F4 | Report types are project and asset only (`report_type` = `project`, or `asset` when one asset is selected). No organisation-level or scan-level report. | Design and add the further report types. | Phase 1 exception |
| F5 | **Partly resolved 2026-11-26:** dashboard links now open Findings for the dashboard's selected project (shared project selection). The dashboard date range and the top-vulnerability CWE/title are not carried into the Findings filters. | Add date and CWE parameters to the Findings deep link. | Phase 1 exception |
| F6 | No 3D or animated hero element on the dashboard. | Decide whether it is still wanted. | Phase 1 exception |
| F7 | **Resolved 2026-11-25 (Task 4):** viewers read every project-level resource of their assigned projects (guard `require_tenant_member` + membership checks); all writes stay refused. | — | Resolved |
| F8 | Report and APK retention is manual: `python -m app.cli purge-retention` (dry run unless `--apply`). No scheduler. | Schedule it (cron / task scheduler) or add a scheduler. | Phase 2 |
| F9 | Expired rows in `revoked_access_tokens` and `refresh_tokens` are never purged. | Add a clean-up to `purge-retention` or a scheduled job. | Phase 2 |
| F10 | SBOM Management (optional module, off by default) is pre-release: no SPDX YAML, SPDX RDF/XML, SPDX 2.1 or 3.x, or CycloneDX outside 1.4–1.6; no JSON Schema / XSD validation; signatures recorded but not verified; no archive or delete of SBOM documents in the API or UI. (Vulnerability correlation, VEX and container scanning were added in Phases 2–3; their limitations are F12–F17.) Full list: [sbom-management.md](sbom-management.md), section 9. | Decide which items are in scope for a later release. | Phase 1 exception |
| F11 | SBOM Management passed real backend, PostgreSQL and real-browser verification on a disposable database (checkpoint 5D, 2026-12-01). Inventory timings exist only for small synthetic datasets; the component type filter took up to about 1 s at 48,000 components. The module is still off by default and has not been enabled in any existing environment. | Measure with production-like data before enabling; enabling `FEATURE_SBOM_ENABLED` in an environment needs migration `a7c9e2f4b6d8` and a separate decision. | User-dependent |
| F12 | SBOM vulnerability analysis (Phase 2A, module `sbom-vulnerabilities`, off by default) passed PostgreSQL validation on a disposable database (2026-12-01: migrations and round trip, RLS and grants, real importers, ingestion and analysis; one store defect fixed). Migrations `c8e1a3f5b7d9` and `e3b5d7f9a1c4` are not applied to `vapt360` or `vapt360_test`; no live OSV/NVD synchronisation; the executor is in-process (1 running, 2 waiting). Browser: 26 mocked tests and 31 real-browser tests passed (2026-12-02, re-run in the corrective task with VEX on). Details: [vulnerability-intelligence.md](vulnerability-intelligence.md), sections 8, 9.6 and 9.7. | A decision before applying the migrations or enabling `FEATURE_SBOM_VULNERABILITIES_ENABLED`. | User-dependent |
| F13 | VEX (Phase 2B, module `sbom-vex`, off by default) passed backend, PostgreSQL (disposable database: migration, round trip, RLS, grants, real import and decisions), mocked-browser and real-browser verification on 2026-12-02. Migration `a4c6e8f0b2d1` is not applied to `vapt360` or `vapt360_test`. Signatures are not verified (provenance unverified); JSON only (no CycloneDX XML VEX, no CSAF); no version ranges; no BOM-Link resolution; no automatic re-correlation; reconciliation evaluated by PostgreSQL per request (measured up to 5,000 statements / 4,500 pairs). **Corrective task 2026-12-02:** imported statements are advisory and only an analyst decision is ever effective (M1); reconciliation is filtered, counted and paged in SQL (M2). Details: [vex.md](vex.md), sections 5, 11 and 12; [phase2a-phase2b-corrective-verification-report.md](phase2a-phase2b-corrective-verification-report.md). | A decision before applying the migration or enabling `FEATURE_SBOM_VEX_ENABLED`; measure with production-like data. | User-dependent |
| F14 | Phase 2 completion (2026-12-03, modules `sbom-vulnerabilities` and `sbom-vex`, off by default): calculated CVSS (v2/3.0/3.1; **v4.0 not calculated**), CISA KEV / FIRST EPSS file imports (no live synchronisation), contextual risk (a documented heuristic; unknown asset context gives a provisional level without a score), explicit promotion to Finding Management, pair-specific stale decisions, asynchronous VEX import (in-process executor: a restart leaves documents `stalled`, failed as `abandoned` at the next upload) and explicit re-import of withdrawn documents. Migration `b6d8f0a2c4e6` is not applied to `vapt360` or `vapt360_test`. **Protected databases:** the current CLI rejects `vapt360` and `vapt360_test` for `rescore-cvss`, `import-kev` and `import-epss` (database target safety check, `protected_database`). After the migration, calculated CVSS scores for existing vulnerability records therefore stay unavailable (NULL) in those databases until an approved operator procedure exists, and KEV and EPSS data can only be imported into them under an approved procedure as well. Never bypass the existing database safety checks. Executors and rate limits are per API process: run one API process or add a shared limiter before scaling out. Distribution packages (deb/rpm/apk) and container images are not supported (Phase 3). Details: [phase2-completion.md](phase2-completion.md), section 12. | A decision before applying the migration or enabling the flags; measure with production-like data; an approved operator procedure for rescoring and KEV/EPSS imports on protected databases; then import current KEV/EPSS files regularly. | User-dependent |
| F15 | Phase 2 closure (2026-12-04). **Statistics maintenance** (migration `d3f5b7c9e1a2`, `FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED`, off by default): without it, a project's import into large shared tables does not trigger PostgreSQL auto-analyse and its prioritised list was ~12 s instead of ~0.5 s in a controlled benchmark; the maintenance runs after the analysis / VEX-import commit through a SECURITY DEFINER function owned by the NOLOGIN, non-superuser role `vapt360_stats_maint`, which owns exactly five tables ([phase2-completion.md](phase2-completion.md), section 13). The migration is not applied to `vapt360` or `vapt360_test` (note: `pytest` auto-upgrades `TEST_DATABASE_URL`); it creates a cluster-wide role and briefly locks the five tables. Threshold (1 % / 1,000 rows) tuned on synthetic data up to ~120,000 shared rows only. **Unresolved:** one SBOM import took ~1,400 s on 2026-12-04 in a test harness; four reproductions (including 5,000 dependencies) took 5-13 s; cause not established (host disk contention hypothesised; the host disk queue reached 28). **UI:** write actions are shown by global role, while the API also requires project-level write membership (an analyst with only project viewer membership sees buttons and gets 403; the API is authoritative). Linking an existing finding is not alias-aware like promotion (suspected duplicate link under a GHSA id when a CVE link exists; not verified). The promotion panel hides the form once any link exists, also for a second asset. | A decision before applying the migration or enabling the flag; investigate the slow import with host I/O monitoring if it recurs; project-aware write gating in the UI. | User-dependent |
| F16 | Phase 3 container image scanning (branch `feature/phase3-container-scanning`, local commits only; module off by default) and the 2026-12-07 remediation (working tree, uncommitted). Register: [phase1-3-defect-register.md](phase1-3-defect-register.md). **Fixed in the working tree:** D-01 Debian source-version matching (unit, PostgreSQL and real Debian E2E); D-02 intelligence-status 500; D-03 project-aware write controls (this replaces the F15 global-role note); D-04 alias-aware linking (replaces the F15 "suspected" note); D-05 promotion for a further asset (unit test only); D-07 binary version in titles; D-08 server-side image list; D-09 file entries hidden by default. **Open or limited:** RPM source packages not consulted (D-06); only Docker Hub verified live, no private registry (D-11, needs a credential); statistics maintenance stays disabled (D-10, see [sbom-statistics-maintenance-operational-recommendation.md](sbom-statistics-maintenance-operational-recommendation.md)); worker cancel-test race (D-12, R1) and the 15-minute import (D-13) not resolved; migrations not applied to `vapt360` or `vapt360_test` (D-15); browser tests on the Vite dev server in Microsoft Edge only (D-21). | Review and approve the remediation; then the open items in the register. | User-dependent |
| F17 | 2026-12-09 remediation (working tree, uncommitted). **Unit-tested only** (database-free groups passed on 2026-12-09, see the register's 2026-12-09 table; no database-backed, full-suite, migration or browser test): D-24 downgrade guard (`VAPT360_ALLOW_CLUSTER_WORKER_BYPASSRLS_DOWNGRADE=1` required); MATCH-1 (unparseable version against a versions-only OSV record is now insufficient information, not "not affected"); SEC-1 (registry secrets per organisation `<dir>/<organisation UUID>/<ref>.json` with a mandatory `registry` field; flat secrets from the earlier layout are no longer read); KEV-1 (older, truncated or count-mismatched KEV files are refused unless `--force-kev-catalogue`, which is recorded); CONT-1 (an older scan result imported later no longer replaces the newer SBOM; imports serialised by the project lock); duplicate active container jobs refused (409); CSV formula hardening; image vulnerability paging; new SBOM twin fixtures and a 411 test. **Corrections to F16:** D-06 RPM source packages is fixed and verified in the register; R4 downgrades are covered by the D-18 round trip (verified, representation-only ACL differences). **Resolved in code 2026-12-09 (RW-16, unit-tested only):** OSV whole-record rejection and unindexed unparseable NVD criteria — invalid parts are now skipped or kept as markers and surface as insufficient information (see the register's RW-16). Also RW-11 (severity aggregate rewritten as a lateral lookup) and RW-08 (opt-in low-memory test hasher `VAPT360_TEST_ARGON2_LOW_MEMORY=1`). **Open:** 247 lint findings (needs approval to install a linter); last full backend run `full3` had 16 environmental failures. | Run the database-backed tests (CONT-1, KEV-1, RW-12 duplicate and concurrency, SEC-1 worker runtime) and the full suite on an approved disposable database, then the browser plan. | User-dependent |

## 2. Outstanding administrative functionality

| # | Limitation | Required action | Class |
| --- | --- | --- | --- |
| A1 | **Partly resolved 2026-11-25:** a Super Admin can list users across organisations, view details, and activate or deactivate **Organisation Admin** accounts (`/platform/users`). Changing roles, and changing the status of Analysts and Viewers, stays with the Organisation Admin by design. The platform user list has no pagination beyond 500 rows. | Add pagination if an installation exceeds 500 users. | Phase 2 |
| A2 | **Resolved 2026-11-25:** a Super Admin lists, resends and revokes Organisation Admin invitations (`/platform/invitations`). | — | Resolved |
| A3 | **Resolved 2026-11-25:** resend for Organisation Admins and Super Admins: new link, previous link invalidated, fresh expiry, audited, rate-limited. | — | Resolved |
| A4 | **Resolved 2026-11-25:** an expired invitation no longer blocks inviting the same address. The expired row is closed and kept as history (it shows as Expired); a still-valid invitation keeps blocking (409). No migration: the open-invitation unique index is unchanged. | — | Resolved |
| A5 | **Resolved 2026-11-25 (Task 5):** user-to-project overview for Organisation Admins (`GET /organization/users/{id}/projects`) and the Super Admin (`GET /platform/users/{id}/projects`); organisation-level access is shown separately from explicit memberships. | — | Resolved |
| A6 | User full name and e-mail cannot be edited after creation. | Add profile editing. | Phase 1 exception |
| A7 | Further Super Admins can be created only with the CLI (`create-super-admin`); no web UI. | None required; documented. | Phase 1 exception |
| A8 | One organisation per user: `users.email` is unique platform-wide. | Accept, or redesign identity for multi-organisation users. | Phase 1 exception |
| A9 | **Resolved 2026-11-26:** Platform Audit page for the Super Admin (`GET /platform/audit-events`, optional exact `event_type` filter, "Load more"). | — | Resolved |
| A10 | The invite form's project picker loads projects per client (there is no single organisation-wide project list endpoint). | Add `GET /projects` for the organisation. | Phase 1 exception |
| A11 | After acceptance, an employee's project access is changed on the project (Project team), not on Team Members (the user drawer shows it read-only). | Edit project access from the user drawer. | Phase 1 exception |

## 3. Technical limitations

| # | Limitation | Required action | Class |
| --- | --- | --- | --- |
| T1 | The development database login is a PostgreSQL superuser and table owner. The API and worker switch to `vapt360_app` / `vapt360_worker` with `SET LOCAL ROLE` per transaction. | Use a non-superuser login that is only a member of the restricted roles (see H1). | Phase 2 |
| T2 | Three runtime raw connections bypass the session hook and run as the login: `GET /health/db` (`SELECT 1`), and the ZAP and MobSF advisory-lock connections. They touch no tables. | Resolved by H1; review any new raw connection. | Phase 2 |
| T3 | `FORCE ROW LEVEL SECURITY` is not set; the owner (superuser) bypasses RLS. | After H1, consider FORCE RLS on tenant tables. | Phase 2 |
| T4 | The audit triggers allow a superuser session that sets `app.audit_maintenance = 'on'` to update or delete audit rows; a superuser can also disable triggers. | Resolved for the application by H1; restrict superuser access operationally. | Phase 2 |
| T5 | Rate-limit counters are per process, keyed on the direct peer IP; `X-Forwarded-For` is not trusted. Behind a reverse proxy all clients would share one key. | Shared store and trusted-proxy handling when a proxy is added. | Phase 2 |
| T6 | Development-only cookie and host setup: the refresh cookie has no `Secure` flag in `development`, and the app must be opened at `127.0.0.1:5173` while the API is at `127.0.0.1:8000` (`localhost` is a different site for `SameSite=Strict`). | Production origin with TLS; set `APP_ENV`, `CORS_ORIGINS`, `PUBLIC_APP_URL`. | Phase 2 |
| T7 | One-time link pages need the original link again after a reload (the token is removed from the address bar on purpose). | None; documented in the admin guide. | Phase 1 exception |
| T8 | `docs/multi-tenancy.md` names the RLS setting `app.current_org`; the code and migration use `app.org_id`. | Correct multi-tenancy.md. | Phase 1 exception |

## 4. Production hardening requirements

| # | Requirement | Required action | Class |
| --- | --- | --- | --- |
| H1 | Dedicated non-superuser database login for API and worker. | Create the login, grant membership of `vapt360_app` / `vapt360_worker` only, switch `DATABASE_URL`, re-run the live RLS checks. | Phase 2 |
| H2 | TLS and a reverse proxy. | Deploy and configure; set the `Secure` cookie context (`APP_ENV` not `development`). | Phase 2 |
| H3 | SMTP for invitations and password resets. Without it, production refuses invitations (409) and sends no reset e-mail. | Choose a provider; set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD_FILE`, `SMTP_FROM`, `SMTP_STARTTLS`. | User-dependent |
| H4 | Secret storage: secrets are in `backend/.env` and local secret files. | Secret manager or orchestrator secrets; key rotation procedure for `JWT_SECRET_KEY`. | Phase 2 |
| H5 | Backups are manual `pg_dump` files. | Scheduled, restore-tested backups. | Phase 2 |
| H6 | Monitoring and alerting: none beyond `/health`, `/health/db` and the worker heartbeat registry. | Add monitoring and alerts. | Phase 2 |
| H7 | npm moderate advisories (recharts and its transitive dependencies) have not been reviewed. | Run and review `npm audit`; upgrade or accept. | Phase 2 |

## 5. Remaining testing

| # | Gap | Required action | Class |
| --- | --- | --- | --- |
| R1 | Flaky test `tests/test_job_outcome_and_cancel.py::test_cancel_while_running_stops_the_process_tree` fails about 1 run in 4 (harness race: main thread and lease-keeper thread share one SQLAlchemy session). Not an application defect; unresolved. | Give the lease keeper its own session in the test. | Phase 1 exception |
| R2 | Backend coverage was not re-measured after the OpenAPI loader fix (last: 94%, before the fix). | Re-run `pytest --cov=app`. | Phase 1 exception |
| R3 | No automated accessibility or responsive-layout tests. | Add axe / viewport tests to Playwright; a screen-reader pass. | Phase 2 |
| R4 | Downgrades not exercised for the five newest migrations (`d4c8e1f6a2b9`, `e7a3b5c9d1f4`, `f9b2d6e4a8c3`, `a3e5c7b9d2f6`, `b8d1f3a5c7e9`). | Run up/down/up on a disposable database. | Phase 1 exception |
| R5 | **Partly resolved 2026-11-26:** route-level tests now also run under the enforced `vapt360_app` role (Team Members, invitations with project access, platform overview, every tenant dashboard endpoint) and the worker pipeline under `vapt360_worker`. Most suites still run as the owner. | Run more suites under the enforced role. | Phase 1 exception |
| R6 | Live analyst comment demonstration pending (feature exists and is tested in `tests/test_finding_review.py`). | Owner posts a finding comment through the UI. | User-dependent |
| R7 | Greenbone import not demonstrated live (covered by `tests/test_report_imports.py`). | Import a Greenbone XML into a test project. | User-dependent |
| R8 | Live Playwright needs new test accounts; the 2026-11-23 accounts are deactivated. | Create test accounts and a credentials file for `VAPT360_E2E_CREDS`. | User-dependent |

## 6. Deployment prerequisites

| # | Item | Required action | Class |
| --- | --- | --- | --- |
| D1 | API and frontend are not containerised; Compose runs Postgres, worker, ZAP, egress proxy, MobSF and the lab only. The API runs as a host `uvicorn` process and the frontend as the Vite dev server. | Container images and Compose/orchestrator services for API and frontend. | Phase 2 |
| D2 | Production `APP_ENV`, `CORS_ORIGINS`, `PUBLIC_APP_URL`, `DB_SESSION_ROLE` and secret files must be set. (Public registration no longer exists, 2026-11-26.) | Set per deployment. | Deployment |
| D3 | `SCANNER_EXECUTABLES`, `SCANNER_EGRESS_PROXY_URL` and the private-target switches are operator settings and must be reviewed per deployment. | Review before any non-lab use. | Phase 2 |
| D4 | **Resolved 2026-11-26:** migrations `c2e4a6b8d0f1`, `d5f7a9c1e3b2`, `e6a8c0b2d4f7` and `f1b3d5e7a9c2` are applied to the development database (verified backups before each deployment). | — | Resolved |
| D5 | **Resolved 2026-11-26:** the API and the frontend dev server were restarted after the sprint (new PIDs 19364 and 23456); health checks returned 200, the updated code is served and the chart library loads (HTTP 200, no `504 Outdated Optimize Dep`). Manual browser QA recorded in `docs/master-sprint-20261126.md`, section 10. | — | Resolved |

## 7. User-dependent actions and development environment state

| # | Item | Required action | Class |
| --- | --- | --- | --- |
| U1 | **Resolved 2026-11-26:** the owner created the Super Admin with the CLI. | — | Resolved |
| U2 | SMTP not configured. | See H3. | User-dependent |
| U3 | Test organisation `zz-verify-20261123-org-b` (suspended), seven deactivated `zz-verify` accounts and, since 2026-11-26, the four QA analyst accounts (deactivated, reversible; memberships and history kept) remain in the development database as history. | Owner decision; never delete with audit history. | User-dependent |
| U4 | Stale `worker_instances` rows from earlier worker containers (environment state). Rows of stopped or stale workers older than `WORKER_REGISTRY_RETENTION_DAYS` (default 7) are pruned when a worker starts. | None, or wait for the next worker start after the retention period. | User-dependent |
| U5 | Scratch database `vapt360_phase1_rehearsal` (a copy of development data) kept in the VAPT360 Postgres container on owner instruction (environment state). | Owner decides when to drop it. | User-dependent |
| U6 | Live analyst comment demonstration and Greenbone live import. | See R6, R7. | User-dependent |
