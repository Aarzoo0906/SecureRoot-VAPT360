# SecureRoot VAPT360: Phase 1 completion report

**Date:** 2026-11-23 · **Branch:** `main` (all changes uncommitted; nothing was staged, committed, pushed or tagged)
**Pre-change snapshot:** `D:\VAPT360-source-snapshots\pre-phase1-20261123-103233` (484 files, no `.env`)

**Status labels used**

| Label | Meaning |
| --- | --- |
| **IMPLEMENTED AND TESTED** | Automated tests exercise it and pass. |
| **IMPLEMENTED BUT NOT LIVE-VERIFIED** | The code and its tests are done, but it has not run on the live development stack. |
| **PARTIALLY IMPLEMENTED** | Some of the scope is done. |
| **BLOCKED** | Needs an owner approval or an external service. |
| **NOT IMPLEMENTED** | Not done. |

> **Important.** The development database is still at revision `f7a3c1e9b5d2`, and the running API and worker still serve pre-Phase-1 code. All Phase 1 database work is proven on the isolated test database (`vapt360_test`) and the disposable migration database (`vapt360_migtest`). Bringing it live needs the approvals in section 22.

---

## 1. Executive summary

Phase 1 is implemented in source and covered by automated tests:

* **Scope:** the platform now has exactly four assessment categories: Web, API, Mobile and Network. Network includes Greenbone report import.
* **Organisations and roles:**
  * Customer organisations, with four roles: Super Admin, Organisation Admin, Security Analyst and Viewer.
  * Every route checks the organisation, and PostgreSQL row-level security sits underneath as a second layer.
* **Accounts and sessions:**
  * Invitations, sent by SMTP when configured, otherwise shown as a development link.
  * Password reset.
  * Refresh-token sessions in an httpOnly cookie with a CSRF header.
  * Logout that revokes the access token; user activation and deactivation.
* **Reports:** generated reports are stored, with history, download by id, retention and organisation branding.
* **Dashboard and findings:**
  * Organisation-aware dashboard APIs and a redesigned dashboard.
  * Bulk finding triage with category and CWE filters.
* **Audit log:** the database enforces it as append-only.

**Final evidence:**

| Check | Result |
| --- | --- |
| Backend tests | **1601 passed, 0 failed, 1 skipped** |
| Backend line coverage | **94%** |
| Frontend unit tests | **478 passed, 0 failed**; 99.6% lines on the modules tests import |
| Playwright smoke tests (mocked API, Edge) | **5 passed** |
| TypeScript, ESLint, production build | clean |

The work is not yet live. The development database migration, row-level-security activation, worker rebuild and container recreation are waiting for approval (section 22).

## 2. Files created (Phase 1)

The working tree also contains earlier uncommitted work, from Day 21 to the 2026-11-20 acceptance. Only Phase 1 files are listed here.

**Backend: models, database, services, API**

| Area | Files |
| --- | --- |
| Models | `app/models/organization.py`, `app/models/identity.py`, `app/models/report.py` |
| Database layer | `app/db/tenancy.py`, `app/db/rls.py` |
| Services | `app/services/access_service.py` (rewritten), `app/services/email_service.py`, `app/services/identity_service.py` |
| API routes | `app/api/routes/organization.py`, `app/api/routes/platform.py`, `app/api/routes/reports.py` (persisted history), `app/api/routes/dashboard.py` (v2) |
| Schemas | `app/schemas/organization.py` |
| Dependencies | `requirements-dev.txt` (pytest-cov 7.0.0, coverage 7.17.4; test-only) |

**Backend: migrations** (see section 5)

* `alembic/versions/2026_11_23_1100-a1d4c7e2b9f3_retire_cloud_scan_profiles.py`
* `alembic/versions/2026_11_23_1200-b6e2f8a4c1d7_organizations_and_tenancy.py`
* `alembic/versions/2026_11_23_1300-c3f9a7d2e5b8_row_level_security.py`
* `alembic/versions/2026_11_23_1400-d4c8e1f6a2b9_identity_lifecycle.py`
* `alembic/versions/2026_11_23_1500-e7a3b5c9d1f4_persisted_reports.py`

**Backend: tests**

* `tests/test_multitenancy.py`
* `tests/test_rls.py`
* `tests/test_identity.py`
* `tests/test_email_service.py`
* `tests/test_report_history.py`
* `tests/test_dashboard_v2.py`
* `tests/test_finding_bulk.py`
* `tests/test_compose_hardening.py`

**Frontend (`frontend/src/`)**

| Area | Files |
| --- | --- |
| Pages | `pages/ForgotPassword.tsx`, `ResetPassword.tsx`, `AcceptInvitation.tsx`, `OrganizationProfile.tsx`, `OrganizationUsers.tsx`, `AuditActivity.tsx`, `PlatformOverview.tsx`, `PlatformOrganizations.tsx`, `SystemHealth.tsx` |
| Dashboard components | `components/dashboard/KpiCards.tsx`, `RiskDistribution.tsx`, `TrendWidget.tsx`, `ScanActivityWidget.tsx`, `AssetHeatmap.tsx`, `TopVulnerabilities.tsx`, `ProjectOverview.tsx`, `ScannerHealthList.tsx`, `RecentActivity.tsx`, `DashboardFilterBar.tsx`, `Widget.tsx`, `LazyCharts.tsx`, `charts/DashboardCharts.tsx`, `widgetState.ts` |
| Other components | `components/ui/Skeleton.tsx`, `components/ui/InfoTooltip.tsx`, `components/admin/AdminUi.tsx`, `components/auth/PublicCard.tsx` |
| Services | `services/organization.ts`, `services/platform.ts` |
| Hooks | `hooks/useOneTimeToken.ts` |
| Logic modules (each with tests) | `utils/roles.ts`, `utils/organization.ts`, `utils/reportHistory.ts`, `utils/dashboardData.ts`, `utils/findingFilters.ts`, `utils/findingGroups.ts`, `utils/bulkTriage.ts` |
| Unit tests (other) | `components/navigation/navigation.test.ts`, `services/session.test.ts`, `utils/publicRoutes.test.ts` |

**Frontend: end-to-end smoke tests**

* `frontend/playwright.config.ts`
* `frontend/e2e/fixtures.ts`
* `frontend/e2e/smoke.spec.ts`

**Documentation**

* `docs/multi-tenancy.md`
* `docs/phase1-completion-report.md` (this file)

## 3. Files modified (main ones)

**Backend core**

* `app/core/config.py`: cloud settings removed. Added DB session role, SMTP, token lifetimes, retention and the public app URL.
* `app/core/rate_limit.py`
* `app/api/deps.py`: revoked-token check, suspended-organisation check, row-level-security context, `require_super_admin`.
* `app/api/__init__.py`

**Backend routes**

* Routes made organisation-scoped: `assets`, `authorizations`, `scope`, `projects`, `members`, `clients`, `specifications`, `users`, `audit`, `workers`, `findings`.
* `auth.py`: refresh, logout, password reset, invitations, plus a fresh refresh cookie after a password change.

**Backend models and services**

* Models gained organisation columns: `user`, `client`, `project`, `audit_event`; `enums.py` updated.
* Services:
  * `audit_service`, `auth_service`, `client_service` and `project_service` updated for organisations.
  * `membership_service` limits members to the project's organisation.
  * `asset_service` adds audit events (K9) and approval invalidation (K10).
  * `scope_service`, `scan_profile_service` and `report_import_service` updated for the cloud removal.

**Scanners, worker, CLI**

* `app/scanners/registry.py`, `severity.py`
* `app/workers/execution.py`: environment variable allowlist reduced to the proxy variables.
* `app/cli.py`: `create-super-admin`, `create-admin --organization`, `purge-retention`.
* `alembic/env.py`: `disable_existing_loggers=False`, so running migrations no longer silences the app's loggers.

**Infrastructure and configuration**

* `docker-compose.yml`:
  * ZAP, Postgres and lab images pinned by digest.
  * Worker health-check timeout set to 30 s (K13).
* `infra/offline-refresh/verify_worker_image.py`
* `backend/.env.example`, `.gitignore`, `frontend/.gitignore`

**Frontend**

* App shell and navigation: `App.tsx`, `navigation.ts`, `Sidebar.tsx`, `Topbar.tsx` (role labels; no tenant widgets for a Super Admin).
* Services and auth: `services/api.ts` (memory-only token, single-flight refresh, one 401 retry), `services/auth.ts`, `hooks/useAuth.ts`, `AuthProvider.tsx`.
* Pages: `Login.tsx`, `Reports.tsx`, `Settings.tsx`, `Findings.tsx`, `Dashboard.tsx`.
* Supporting modules: `services/findings.ts`, `services/reports.ts`, `utils/routes.ts`, `utils/reports.ts`, `utils/membership.ts`, `types/index.ts`, theme tokens.
* `package.json`: added `recharts` 2.15.4 and the dev dependency `@playwright/test` 1.65.0; new `e2e` script.

**Existing tests updated** for organisations and the cloud removal (see section 18).

**Documentation:** `README.md`, `backend/README.md`, `docs/frontend-conventions.md`.

## 4. Files removed

**Backend**

* `backend/app/scanners/cloud/`: Prowler and Kubescape adapters.
* `backend/app/scanners/imports/vmware.py`
* `backend/tests/test_cloud_adapters.py`

**Frontend:** the old dashboard components, replaced by the redesign:

* `RecentFindings.tsx`
* `RecentScansTable.tsx`
* `SecurityModuleCard.tsx`
* `SeverityOverview.tsx`
* `StatCard.tsx`

No database table, row, volume or container was removed.

## 5. Database migrations created

All are forward-only, and no historical migration was edited.

| Revision | Purpose | Verification |
| --- | --- | --- |
| `a1d4c7e2b9f3` | Retires the two cloud scan profiles: deletes them, or disables them if jobs reference them. The downgrade restores them. | up/down/up on `vapt360_migtest` |
| `b6e2f8a4c1d7` | `organizations` table and default organisation; organisation columns back-filled; per-organisation uniqueness; composite project→client foreign key; audit triggers and RESTRICT foreign keys. | up/down/up on `vapt360_migtest` |
| `c3f9a7d2e5b8` | Roles `vapt360_app` and `vapt360_worker`, row-level-security functions and policies, `platform_org_stats()`. | up/down/up on `vapt360_migtest`; `tests/test_rls.py` |
| `d4c8e1f6a2b9` | Invitations, password-reset tokens, refresh tokens, revoked access tokens, with row-level security. | applied to the test database; `tests/test_identity.py` |
| `e7a3b5c9d1f4` | `reports` table, with row-level security and no DELETE privilege. | applied to the test database; `tests/test_report_history.py` |

* **Head:** `e7a3b5c9d1f4`
* **Development database:** `f7a3c1e9b5d2`. Its migration is **BLOCKED** pending approval (section 22).

## 6. Cloud features removed: **IMPLEMENTED AND TESTED**

* **Removed:**
  * Prowler and Kubescape adapters, and the VMware import.
  * The cloud asset validators and the cloud scan-profile schemas.
  * Cloud settings and the cloud environment variables passed to the worker.
  * Cloud navigation, labels and demo data in the frontend.
* **New cloud data is refused:**
  * Projects of type `cloud` are rejected.
  * `cloud_account` and `kubernetes_cluster` assets can no longer be registered.
  * Cloud modules match no asset type in scope checks.
* **Kept, marked deprecated:** the cloud enum values, so historical rows still load.

Tests: `test_projects.py`, `test_assets.py`, `test_scan_jobs.py`, `test_scanner_adapters.py`, `test_report_imports.py` and `test_report_history.py` (a `public_cloud` report filter returns 422), plus frontend `navigation.test.ts`.

## 7. Multi-tenant architecture: **IMPLEMENTED AND TESTED** (not live)

Organisation columns, inheritance through projects, the composite foreign key, per-organisation uniqueness, suspended-organisation blocking, and 404 for anything in another organisation. Details are in `docs/multi-tenancy.md` §1.

Tests: `tests/test_multitenancy.py` (18 tests: every route family, every role, two organisations).

## 8. Role permission matrix

See `docs/multi-tenancy.md` §2. Summary:

| Role | Can do |
| --- | --- |
| Super Admin | Platform only; no tenant data |
| Organisation Admin | Everything inside one organisation |
| Security Analyst | Write access to projects they are a member of |
| Viewer | Read-only on projects they are a member of |

**IMPLEMENTED AND TESTED**: `test_multitenancy.py`, `test_project_membership.py`, `test_worker_operational.py`.

## 9. API endpoints added or modified (87 paths in total)

**New endpoints**

| Group | Endpoints |
| --- | --- |
| Auth | `/auth/refresh`, `/auth/logout`, `/auth/password-reset/request`, `/auth/password-reset/confirm`, `/auth/invitations/preview`, `/auth/invitations/accept` |
| Platform (Super Admin) | `/platform/overview`, `/platform/organizations[/{id}[/users\|/invitations]]`, `/platform/audit-events` |
| Organisation | `/organization`, `/organization/users[/{id}]`, `/organization/invitations[/{id}/revoke]`, `/organization/reports` |
| Reports | `/projects/{id}/reports`, `/reports/{id}`, `/reports/{id}/download` |
| Dashboard | `/dashboard/asset-severity`, `/scan-activity`, `/finding-trends`, `/projects`, `/top-vulnerabilities`, `/scanner-health`, `/recent-activity`; plus filters on `/dashboard/summary` |
| Findings | `POST /findings/bulk-status`; `module` and `cwe_id` filters on `GET /findings` |

**Modified behaviour**

* All tenant routes are organisation-scoped.
* `/auth/login` sets the refresh cookie.
* `/auth/change-password` ends all other sessions and issues a fresh cookie.
* `/workers` per-worker detail is Super Admin only.
* `/imports` accepts `greenbone` only.

## 10. PostgreSQL row-level security: **IMPLEMENTED AND TESTED**; activation **BLOCKED**

Policies on all tenant tables, `SET LOCAL ROLE` plus transaction-local settings applied per transaction, and a counts-only `SECURITY DEFINER` function for the platform view. `tests/test_rls.py` (10 tests) proves isolation under `vapt360_app`.

The setting `DB_SESSION_ROLE` is empty in development, so policies are bypassed there and only the API checks apply. Enabling it needs approval.

## 11. User management: **IMPLEMENTED AND TESTED** (backend); UI **IMPLEMENTED BUT NOT LIVE-VERIFIED**

* **Organisation Admin:** list users, change roles, activate or deactivate (which revokes their sessions), invite and revoke invitations.
* **Super Admin:** create, edit and suspend organisations; invite an organisation's first admin.

Tests: `test_identity.py`, `test_multitenancy.py`. The UI pages have unit tests on their logic and were not exercised against the live API.

## 12. Authentication improvements: **IMPLEMENTED AND TESTED**

* Access-token `jti` with a revocation list.
* Refresh rotation with reuse detection.
* httpOnly `SameSite=Strict` cookie scoped to `/api/v1/auth`, with a CSRF header.
* Password reset that does not reveal whether an account exists.
* Single-use, expiring invitations; only hashes are stored.
* Frontend:
  * the access token is kept in memory only;
  * refreshes run one at a time (the server treats a reused cookie as theft);
  * a failed request retries once after a refresh, then signs the user out.

Tests:

| Area | Tests |
| --- | --- |
| Backend | `test_identity.py` (11), `test_auth.py`, `test_email_service.py` (6) |
| Frontend unit | `services/session.test.ts` |
| Playwright smoke | `e2e/smoke.spec.ts` (no token in web storage; invitation token kept out of URLs) |

## 13. Reporting: **IMPLEMENTED AND TESTED**

* Generated PDFs are stored with SHA-256 and size, plus a history list (without the file bytes).
* Download by id is audited (`report.downloaded`). Viewers may download.
* After retention a download returns 410 and the history row is kept.
* Category filter (web/api/mobile/network), organisation branding ("Assessed by").
* Organisation report list with date filters.
* `purge-retention` runs as a dry run by default; `--apply` executes it.

Tests: `test_report_history.py` (7), `test_reports.py`.

## 14. Dashboard components: **IMPLEMENTED AND TESTED** (unit); **NOT LIVE-VERIFIED** in a browser

* **Widgets:**
  * KPI cards
  * risk distribution (clicking a severity opens Findings filtered to it)
  * trends
  * asset heatmap
  * scan activity
  * top vulnerabilities
  * project overview
  * scanner health
  * recent activity
* **Behaviour:**
  * filters for project, date range, module and severity
  * loading skeletons
  * Recharts is loaded only when the dashboard opens (`DashboardCharts` chunk, 417 kB, 108 kB gzipped)
  * no 3D

Tests: backend `test_dashboard_v2.py` (5); frontend `utils/dashboardData.test.ts` and others.

## 15. UI/UX improvements

| Feature | Status |
| --- | --- |
| Every page except Landing and Login loads on first visit | **IMPLEMENTED AND TESTED** (build output) |
| Contrast: `--color-text-dim` #8a99b0 (5.89:1); distinct low-severity colour #38bdf8 | **IMPLEMENTED AND TESTED** (`utils/contrast.ts` tests) |
| Accessibility: global search combobox, notification focus, labelled bulk controls, polite live region, no colour-only meaning | **IMPLEMENTED BUT NOT LIVE-VERIFIED** (no screen-reader pass) |
| Findings: category and CWE filters, filters kept in the URL, group by CWE (current page), bulk triage capped at 200 with a reason required for closing verdicts | **IMPLEMENTED AND TESTED** (backend `test_finding_bulk.py`; frontend `findingFilters`, `findingGroups`, `bulkTriage` tests) |
| Role-based navigation; "Not available for your role" page | **IMPLEMENTED AND TESTED** (`roles.test.ts`) |

## 16. Scanner fixes

| Item | Status | Evidence |
| --- | --- | --- |
| ZAP image pinned by digest (also Postgres and lab images) | **IMPLEMENTED BUT NOT LIVE-VERIFIED** | `docker-compose.yml`; `test_compose_hardening.py`. Takes effect only when containers are recreated (approval). |
| K10: changing an asset's target invalidates current scope approvals that reference it, with an audit event | **IMPLEMENTED AND TESTED** | `test_scope_address_exclusions.py`, `test_scan_history.py`, `test_e2e_workflow.py` |
| K11: MobSF `scanner_severity` fix | Source **IMPLEMENTED AND TESTED**; deployment **BLOCKED** | `test_mobsf_adapter.py`; needs a worker image rebuild |
| K13: worker health-check timeout 30 s | **IMPLEMENTED BUT NOT LIVE-VERIFIED** | `test_compose_hardening.py`; needs the worker recreated |
| APK retention (`MOBILE_ARTIFACT_RETENTION_DAYS`, default 90) | **IMPLEMENTED AND TESTED** | `test_mobile_artifacts.py::test_purge_retention_deletes_aged_apks_but_keeps_pinned_ones`. Runs manually or from cron; there is no built-in scheduler. |
| Scan management improvements | **PARTIALLY IMPLEMENTED** | Cloud profiles hidden, approval invalidation (K10), organisation-scoped job routes. No new scan-queue UI features were added in Phase 1. |

## 17. Security improvements

| Item | Status |
| --- | --- |
| Tenant isolation in the API (404 outside your organisation) plus row-level security | **IMPLEMENTED AND TESTED** |
| Audit log append-only: UPDATE/DELETE trigger, TRUNCATE trigger, RESTRICT foreign keys, privileges revoked from app and worker roles | **IMPLEMENTED AND TESTED** (`test_rls.py`, `test_authorization_audit.py`) |
| Tokens stored only as hashes; SMTP password read from a file; email failure logs show only the recipient's domain | **IMPLEMENTED AND TESTED** (`test_email_service.py`) |
| Refresh-cookie CSRF header, rate limits on reset, invitation and refresh | **IMPLEMENTED AND TESTED** |
| Worker environment allowlist reduced to proxy variables | **IMPLEMENTED AND TESTED** (`test_worker.py`) |
| Correlated-finding count limited to the same project | **IMPLEMENTED AND TESTED** (`test_finding_bulk.py`) |

## 18. Tests executed and exact results

| Suite | Command | Result |
| --- | --- | --- |
| Backend, full | `pytest -p no:warnings --cov=app` | **1601 passed, 0 failed, 1 skipped** |
| Frontend unit | `npm test` | **478 passed, 0 failed** |
| Frontend types | `npx tsc -b --noEmit` | exit 0 |
| Frontend lint | `npm run lint` | exit 0 |
| Frontend build | `npm run build` | success |
| Playwright smoke (mocked API, Edge) | `npm run e2e` | **5 passed** |

* The full backend run took 19 min 46 s. The one skip is an existing conditional skip.
* An earlier run on the same day gave 1594 passed, 0 failed, before the change-password, email and APK-retention tests were added.
* Existing tests updated for Phase 1:
  * organisation fixtures;
  * cloud cases changed to "rejected";
  * K10 reason codes;
  * the public-route allowlist;
  * the current migration revision;
  * the password-change test (now expects a fresh cookie).

## 19. Test coverage

* **Backend:** **94%** line coverage of `app` overall (10,732 statements, 697 missed), from `pytest-cov`. Lowest modules:
  * `api/routes/organization.py` 76%
  * `services/access_service.py` 81%
  * `services/email_service.py`: 46% before this phase, now 100%
* **Frontend:** **99.6% lines and 92.3% branches**, from `node --test --experimental-test-coverage`. This covers only the modules the unit tests import (logic, services and utilities). React page components are not unit-tested; they are covered only by the build, the type check and the Playwright smoke tests.

The target of at least 80% is met for backend services and API.

## 20. Known limitations

* **Not live yet:** the development stack still runs pre-Phase-1 code and schema.
* **Row-level security:** inactive until `DB_SESSION_ROLE` is set.
* **Local development:** the refresh cookie needs the app opened at `127.0.0.1:5173` when the API is at `127.0.0.1:8000` (`localhost` counts as a different site).
* **Bulk triage:**
  * Selections can span pages, but the status hints cover the current page only.
  * Bulk "accepted risk" has no expiry-date field.
  * Group-by-CWE covers the current page only.
* **Dashboard:** only the risk distribution links to filtered Findings so far; other widgets open the unfiltered list.
* **Retention:** no built-in scheduler; `purge-retention --apply` must be run by cron or an operator.
* **One-time links:** reset and invitation pages need the original link again after a reload, because the token is removed from the address bar on purpose.
* **Dependencies:** `npm install` reports moderate advisories (recharts and its transitive dependencies); these have not been audited.
* **Browser testing:** Playwright runs against a mocked API, not the live backend.

## 21. External services still required

* An SMTP provider, configured through `SMTP_HOST` and the other `SMTP_*` settings, plus a password file. Until then, production refuses to send invitations or resets (409).
* For production (out of scope here): TLS, a reverse proxy, monitoring and backups.

## 22. Pending approvals (nothing below has been done)

1. **Development database migration** `f7a3c1e9b5d2 → e7a3b5c9d1f4`, after a fresh verified backup (`pg_dump` plus a restore check). Prerequisite for 2 to 4.
2. **Restart the host API** on the new code (it fails against the old schema).
3. **Set `DB_SESSION_ROLE`** (`vapt360_app` for the API, `vapt360_worker` for the worker) and grant those roles to the login role.
4. **Rebuild the worker image and recreate the worker only** (`--no-deps`), for K9, K11 and K13.
5. **Recreate the ZAP, Postgres and lab containers** so the digest pins apply (same images; optional).
6. **Live comment demo:** the owner posts a finding comment through the UI. The comment feature exists and is tested (`test_finding_review.py`).
7. **Git commit** of the Phase 1 work.
8. **SMTP provider choice.**

## 23. Features not implemented

| Item | Status |
| --- | --- |
| Live verification on the development stack | **BLOCKED** (approvals 1–5) |
| Live comment demonstration | **BLOCKED** (needs the owner, approval 6) |
| Real email delivery | **BLOCKED** (needs an SMTP provider) |
| Organisation-wide group-by-CWE (beyond the current page); expiry date in bulk accepted risk | **NOT IMPLEMENTED** |
| Dashboard deep links beyond the risk distribution | **PARTIALLY IMPLEMENTED** |
| New scan-queue UI features | **NOT IMPLEMENTED** in Phase 1 |

## 24. Phase 1 acceptance checklist

| Requirement | Status |
| --- | --- |
| Exactly 4 categories; cloud removed; Greenbone kept | IMPLEMENTED AND TESTED |
| Organisations plus 4 roles | IMPLEMENTED AND TESTED |
| Tenant isolation on every route | IMPLEMENTED AND TESTED |
| PostgreSQL row-level security | IMPLEMENTED AND TESTED (activation BLOCKED) |
| Cross-tenant tests across roles | IMPLEMENTED AND TESTED |
| Organisation, user and Super Admin UI | IMPLEMENTED BUT NOT LIVE-VERIFIED |
| Invitations with configurable SMTP | IMPLEMENTED AND TESTED (provider BLOCKED) |
| Logout and revocation, `jti`, refresh with CSRF, reset, activation | IMPLEMENTED AND TESTED |
| Persisted reports: history, download, retention, branding, filters | IMPLEMENTED AND TESTED |
| Organisation-aware dashboard APIs plus redesign | IMPLEMENTED AND TESTED (UI not live-verified) |
| Lazy loading, accessibility, contrast, low-severity colour | IMPLEMENTED AND TESTED / accessibility NOT LIVE-VERIFIED |
| Findings filters, CWE grouping, bulk triage | IMPLEMENTED AND TESTED |
| Live comment demo | BLOCKED |
| Scan management improvements | PARTIALLY IMPLEMENTED |
| ZAP digest pin, K13 | IMPLEMENTED BUT NOT LIVE-VERIFIED |
| K10 | IMPLEMENTED AND TESTED |
| K11 deployment | BLOCKED |
| APK retention | IMPLEMENTED AND TESTED |
| Audit integrity at database level | IMPLEMENTED AND TESTED |
| Backend, frontend and Playwright tests; coverage of at least 80% | IMPLEMENTED AND TESTED (Playwright on a mocked API) |
| Documentation | IMPLEMENTED (`README.md`, `backend/README.md`, `docs/multi-tenancy.md`, `docs/frontend-conventions.md`, this report) |

## 25. Final readiness verdict

**Phase 1 is complete in source and passes its automated tests, but it is not live.** Every functional requirement except the owner-run comment demo and the extra scan-management UI is implemented and covered by passing tests, on isolated databases and with mocked browser tests.

It becomes live-verified after:

* the approved development database migration (with a verified backup);
* restarting the API;
* enabling `DB_SESSION_ROLE`;
* rebuilding and recreating the worker.

Each of these needs explicit owner approval. Then a short browser walkthrough per role should be run. No DPDPA resource, Docker volume, database row or git history was touched.

---

## Deployment verification: Approval 1 (2026-11-23)

The owner approved a fresh backup, the Phase 1 migration and an API restart, on the development environment only.
This section adds to the evidence above; it does not replace it.

**Not authorised by Approval 1, and not done:**
* activating row-level security
* rebuilding or recreating the worker
* recreating the ZAP, Postgres or lab containers
* any Docker clean-up
* any git operation

### D1. Pre-deployment inspection

| Item | Finding |
| --- | --- |
| Database container | `vapt360-postgres` (Compose project `secureroot-vapt360`, `postgres:16-alpine`, `127.0.0.1:5433`, volume `vapt360_postgres_data`) |
| Database | `vapt360`, 10 MB. Configured `DATABASE_URL`: user `vapt360`, `127.0.0.1:5433/vapt360`; the password was never displayed. |
| Test database | `vapt360_test`, a separate database in the same container |
| DPDPA | Compose project `dpdpa-platform`, its own `postgres:16` on `127.0.0.1:5432`. Not touched. |
| Revision before | `f7a3c1e9b5d2`; head `e7a3b5c9d1f4` |
| Running API | `uvicorn app.main:app --host 127.0.0.1 --port 8000` (PIDs 7640 and 23460); `/health` healthy, `/health/db` connected |
| Scan jobs | 6, all completed; none queued or running |
| Disk | D: 15 GB free |
| Already unhealthy before deployment (unchanged, not touched) | `vapt360-egress-proxy`, `dpdpa-web` |

### D2. Backup

| Item | Value |
| --- | --- |
| File | `D:\VAPT360-db-backups\vapt360-dev-pre-phase1-deploy-e7a3b5c9d1f4-20261123-135600.dump` |
| Format | PostgreSQL custom format, gzip; pg_dump 16.15; created 2026-11-23 08:26:00 UTC |
| Size | 124,960 bytes. Earlier backups are 79–90 KB; data has been added since. |
| SHA-256 | `7e7513a8490ee5b6b82396d5ed8d8166e92ce0f3b9487a622e9d10ac9012723a` |
| `pg_restore --list` | Readable: 181 TOC entries, 19 tables, 19 TABLE DATA entries |
| Row counts, live vs backup (`infra/offline-refresh/verify_backup_counts.py`) | 19 tables, **0 mismatches**: users 5, clients 1, projects 1, assets 5, findings 65, finding_occurrences 67, finding_status_changes 69, scan_jobs 6, audit_events 85, scan_profiles 7, mobile_artifacts 1, api_specifications 1, and the rest |
| Full restore test | Restored without errors into a new scratch database `vapt360_phase1_rehearsal` (same container) |

All earlier backups in `D:\VAPT360-db-backups` are preserved.

### D3. Migration rehearsal on the restored copy

* `alembic upgrade head` on `vapt360_phase1_rehearsal`: `f7a3c1e9b5d2 → a1d4c7e2b9f3 → b6e2f8a4c1d7 → c3f9a7d2e5b8 → d4c8e1f6a2b9 → e7a3b5c9d1f4`, exit 0.
* All post-migration checks passed (same checks as D5).

`vapt360_phase1_rehearsal` was left in place. Removing it needs the owner's decision.

### D4. Live migration

* Re-checked just before migrating: 0 queued or running jobs, 85 audit events, 65 findings, revision `f7a3c1e9b5d2`. Unchanged since the backup.
* `alembic upgrade head` on `vapt360` applied the 5 migrations above. Exit 0, no errors in the log.
* `alembic current`: **`e7a3b5c9d1f4 (head)`**.

### D5. Schema and data checks (live; output identical to the rehearsal)

**Schema**

* 19 → **25 tables**. New: `organizations`, `invitations`, `password_reset_tokens`, `refresh_tokens`, `revoked_access_tokens`, `reports`.
* `organization_id` columns on `users`, `clients`, `projects`, `audit_events`, `invitations`, `reports`.
* Constraints not validated: **none**. Every foreign key and check constraint is validated, so referential integrity holds.
* Audit triggers `trg_audit_events_immutable` and `trg_audit_events_no_truncate` are enabled.
* 22 tables have row-level security enabled, with 22 policies.
  * Roles `vapt360_app` (NOBYPASSRLS, NOLOGIN) and `vapt360_worker` (BYPASSRLS, NOLOGIN) exist.
  * The policies are **not enforced yet**: `DB_SESSION_ROLE` is unset (Approval 2).

**Organisations and backfill**

* One organisation: `secureroot` "SecureRoot", id `5ec00700-0000-4000-8000-000000000001`, active.
* Rows still without an organisation:

| Check | Count |
| --- | --- |
| Non-super-admin users | 0 |
| Clients | 0 |
| Projects | 0 |
| Projects whose organisation differs from their client's | 0 |
| Audit events | 27 |

* The 27 audit events are all worker lifecycle events with no actor, project or job (`worker.registered` 14, `worker.stopped` 10, `worker.stale_detected` 3). By design these are platform events.

**Data preserved**

| Table | Rows (before = after) |
| --- | --- |
| users (1 admin, 4 analysts) | 5 |
| clients | 1 |
| projects | 1 |
| assets | 5 |
| authorizations | 1 |
| scope_entries | 5 |
| scope_approvals | 1 |
| scan_jobs | 6 |
| findings | 65 |
| finding_occurrences | 67 |
| finding_status_changes | 69 |
| audit_events | 85 |
| api_specifications | 1 |
| mobile_artifacts | 1 |
| project_members | 1 |
| worker_instances | 14 |

* `scan_profiles` went from 7 to **5**: the two cloud profiles were retired and no job referenced them. The remaining modules are web, api, mobile and network.

### D6. API deployment

* The previous API process was stopped; port 8000 was then confirmed free.
* Restarted with the same command and configuration: `uvicorn app.main:app --host 127.0.0.1 --port 8000`. It listens on loopback only. No dependency changes were needed: `pip check` is clean and `requirements.txt` is already satisfied.
* While verifying, one gap turned up: `GET /findings?module=public_cloud` returned 200 with 0 results. Retired categories are now refused with 422 (`app/api/routes/findings.py`; test added in `tests/test_finding_bulk.py`).
* The API was restarted once more to load that fix. Final process: **PID 27124**.
* The startup log shows "Application startup complete", with 0 error, traceback or exception lines.
* The worker still runs pre-Phase-1 code. It is healthy, with no errors in its log since the migration; its rebuild belongs to Approval 2.

### D7. Live API verification: 40 / 40 passed

Method: `scratchpad/live_verify.py`, a session-local script.
* Short-lived access tokens were issued in-process for the existing Organisation Admin and an analyst. No password was used and no token was displayed.
* Calls were read-only, except two: one logout (to prove revocation) and one wrong-password login.

| Area | Result |
| --- | --- |
| Health | `/health` healthy; `/health/db` connected |
| Authentication | wrong password → 401; refresh without the CSRF header → 403; refresh without a cookie → 401; invitation preview with a bad token → 400; `/auth/me` returns role and organisation |
| Organisation (admin) | `/organization` → slug `secureroot`, active; `/organization/users` → 5 users; `/organization/invitations` → 0; `/organization/reports` → 0; `/audit-events` → 58 visible organisation events (85 total less the 27 platform events) |
| Role boundaries | analyst → `/organization/users` 403; organisation admin → `/platform/overview` 403 |
| Findings | total 65 = web 34 + api 19 + mobile 10 + network 2; `module=public_cloud` → 422; `cwe_id=CWE-693` → 20; malformed CWE → 422; bulk-status with an empty list → 422 (validation only, nothing changed) |
| Dashboard | `summary` active high 3 / medium 15 / low 29 / informational 17, security score 40.5; `asset-severity` 4, `finding-trends` 90 days, `projects` 1, `top-vulnerabilities` 10, `scanner-health` 6, `recent-activity` 19, `scan-activity` OK |
| Reports | project history 0 (no report generated since deployment); unknown id → 404 |
| Scan profiles | modules = api, mobile, network, web |
| Session termination | fresh token → 200; logout → 204; same token → **401** |

**Live verification status by feature**

| Status | Features |
| --- | --- |
| **Live-verified** | organisation endpoints; role boundaries; category and CWE filters; dashboard APIs; report history listing; four-category scan profiles; logout and access-token revocation; refresh CSRF check |
| **Not exercised live** (no live data created, to avoid writing records) | sending an invitation, password-reset email, PDF generation and download, bulk status changes, organisation branding in a newly generated PDF, Super Admin pages (no super admin account exists in the development database) |

All of these are covered by the automated suite (D8).

### D8. Automated tests after deployment

| Suite | Result | Baseline |
| --- | --- | --- |
| Backend, full (`pytest --cov=app`, 20 min 39 s) | **1601 passed, 0 failed, 1 skipped** | 1601 / 0 / 1 |
| Backend coverage | **94%** (10,734 statements, 694 missed) | 94% |
| Frontend unit (`npm test`) | **478 passed, 0 failed** | 478 / 0 |
| TypeScript, ESLint | exit 0 / exit 0 | clean |
| Production build | success (`DashboardCharts` lazy chunk 416.6 kB, 107.9 kB gzipped) | success |

No regressions were found.

### D9. Warnings and observations

* `ALLOW_PUBLIC_REGISTRATION` is **enabled** in the development `.env` (`/auth/registration` → `enabled=true`). This was already the case before deployment and has not been changed; consider turning it off.
* `vapt360-egress-proxy` and `dpdpa-web` reported "unhealthy" before deployment and still do. Neither was touched.
* The scratch database `vapt360_phase1_rehearsal` (a copy of development data) remains in the VAPT360 Postgres container.

### D10. Environment protection

No DPDPA container, image, network, volume, database, Compose file or environment variable was touched; DPDPA containers still show "Up 3 days".

No VAPT360 container was recreated or restarted: all still show "Up 3 days". The only process restarted was the host API.

None of the following were run:
* `docker compose down` or `docker compose up`
* any prune command
* a volume or image removal
* a Docker or WSL restart

No database was reset or dropped, and no historical migration was edited. There were no git operations.

### D11. Status after Approval 1

| Item | Status |
| --- | --- |
| Development database at Phase 1 schema | **IMPLEMENTED AND TESTED, live** |
| API serving Phase 1 code | **IMPLEMENTED AND TESTED, live** (40/40 live checks) |
| Row-level security enforcement | **BLOCKED**: Approval 2 |
| Worker rebuild (K9/K11/K13) | **BLOCKED**: Approval 2 |
| Container recreation for digest pins | **BLOCKED**: Approval 2 |

---

## Deployment verification: Approval 2 (2026-11-23)

The owner approved four things:
1. activating row-level security;
2. rebuilding and recreating the worker only;
3. live multi-tenant verification;
4. a local commit.

The owner also made two decisions during this approval:
* **Worker under RLS:** the worker role loses BYPASSRLS, which needs a new forward-only migration.
* **Super Admin bootstrap:** the owner runs the CLI for the real account. A test-only Super Admin was used for verification and then deactivated.

This section adds to the Approval 1 evidence; it does not replace it.

### E1. Starting state (matched Approval 1)

| Item | Value |
| --- | --- |
| Database revision | `e7a3b5c9d1f4` |
| API | healthy |
| Backup SHA-256 | `7e7513a8…723a` (re-verified) |
| Worker container | `c0f8d155…` |
| Worker image | `c056938c…` |

### E2. Database changes (forward-only; rehearsed on `vapt360_phase1_rehearsal`; a fresh verified backup before each)

| Revision | Purpose | Backup taken before it (all checked: 25 tables, 0 row-count mismatches) |
| --- | --- | --- |
| `f9b2d6e4a8c3` | Worker under RLS: `vapt360_worker` NOBYPASSRLS; `worker` queue-scope policies (SELECT/UPDATE `scan_jobs`, INSERT platform audit) granted to the worker role only; `scan_job_organization()` SECURITY DEFINER lookup; worker loses `platform_org_stats()` | `vapt360-dev-pre-approval2-f9b2d6e4a8c3-20261123-150959.dump`, 177,852 B, SHA-256 `ace9b5229aede1bf234d4f2c781a9abde4ef5406abae3b2315ee841a0c8ef307` |
| `a3e5c7b9d2f6` | INSERT-only audit policy for `vapt360_app` in the `auth` and `platform` scopes. **Found by the live run:** the Super Admin's invitation failed with HTTP 500 under RLS. | `vapt360-dev-pre-a3e5c7b9d2f6-20261123-153125.dump`, 180,413 B, `1fd77e862ba4b2b3dad204c9159dcb1704768c372d4ff8dc7772802e77d1c3dd` |
| `b8d1f3a5c7e9` | `organizations` check also allows `tenant` scope for the caller's own row. **Found by the live run:** `PATCH /organization` failed with HTTP 500. | `vapt360-dev-pre-b8d1f3a5c7e9-20261123-153518.dump`, 530,631 B, `70d2a20a850fec2647188d9c68845c2bce8d1ee10aca5be889199abff374643e` |

* **Development database now:** `b8d1f3a5c7e9 (head)`.
* **Row-level security:** 22 tables protected, by 22 `tenant_isolation` policies plus 4 additional policies.
* **Existing data:** unchanged (findings 65; scan jobs as before).

### E3. Row-level security activation: **DEPLOYED AND VERIFIED**

* **API:** `backend/.env` sets `DB_SESSION_ROLE=vapt360_app`. Final API process: PID 25576, on 127.0.0.1:8000.
* **Worker:** `docker-compose.yml` now sets `DB_SESSION_ROLE: vapt360_worker`. Not yet live; see E5.
* **Context handling:**
  * The context is applied with `SET LOCAL` / `set_config(..., true)` on every transaction.
  * Without a session role, no context SQL is sent.
  * The operator CLI always connects as the owner.
  * `FORCE ROW LEVEL SECURITY` is not set. The owner login is a superuser, which bypasses RLS regardless; a dedicated non-superuser login is the production hardening step.

Fixes made during activation, with tests:

| Fix | File |
| --- | --- |
| CORS now allows `X-VAPT360-Request`. Without it the browser blocked `/auth/refresh`, so a reload signed the user out. Found by the live Playwright run. | `app/main.py` |
| The operator CLI never assumes the API's RLS role | `app/cli.py` |
| `GET /findings?module=public_cloud` returns 422 | `app/api/routes/findings.py`; the change was part of Approval 1 |
| `test_password_hash_never_in_responses` now opts in to registration explicitly | `tests/test_auth.py` |

### E4. Live multi-tenant verification against the running API with RLS enforced: **75 / 75 passed**

The test records are controlled and labelled `zz-verify-20261123`. They were created through the real workflows: the Super Admin CLI bootstrap, then invitations from the Super Admin and from each Organisation Admin.

**Cross-tenant**
* Each of organisation A's admin, analyst and viewer called organisation B's resources on 40 route/method pairs (read, update, delete, members, scope, approvals, scan jobs, findings, comments, reports). Every call returned 404 or 403; none returned 2xx.
* A's finding, project, user and audit lists exclude B's records. A's audit list excludes platform worker events.
* A manipulated `project_id` filter returns 404.
* Bulk status with B's IDs returned "Finding not found" for every item and changed 0 findings.
* A's admin cannot deactivate a B user.
* B sees exactly its own 2 findings and cannot open A's finding or scan job.

**Roles**
* A viewer cannot generate a report; an analyst cannot list organisation users.
* An Organisation Admin cannot use the platform API, and cannot invite or promote anyone to `super_admin` (422).
* The Super Admin sees no tenant findings. Their platform overview shows counts only, and their platform audit includes the worker platform events.

**Organisations**
* The Super Admin created and renamed organisation B.
* B's admin updated B's profile (after the `b8d1f3a5c7e9` fix) and is refused (403) when trying to change its status.

**Reports**
* A PDF is generated, stored, listed in history and downloaded byte-identical by a viewer.
* The branding text "Assessed by" and "SecureRoot" is present.
* Organisation B gets 404 on A's report and its download, and vice versa.
* The organisation report list is tenant-scoped.

**Findings**
* Category filter works; a malformed CWE returns 422.
* Bulk confirm of 2 of B's findings succeeded and is audited, attributed to B's analyst; a viewer gets 403.

**Authentication**
* Login sets an httpOnly refresh cookie. Refresh rotates the session, and replaying a rotated cookie returns 401.
* After a password change the old access token is rejected.
* Password reset: requested, confirmed, the link is single-use, and the new password works. An unknown email gets the same answer and no link.
* Logout revokes the access token.
* Deactivation blocks both the token and login; re-activation works.

**Connection pool:** 200 interleaved parallel requests from A and B returned 200 / 200 correct results, with no leaked context.

**Direct SQL on the live `vapt360` database**

| Role and context | Result |
| --- | --- |
| `vapt360_app`, organisation A | 0 of B's findings |
| `vapt360_app`, organisation B | B's findings only |
| `vapt360_app`, forged organisation id | 0 rows |
| `vapt360_app`, no context | 0 findings, 0 users |
| `vapt360_app`, `worker` scope | 0 jobs |
| `vapt360_worker`, queue scope | all jobs, 0 findings |
| `vapt360_worker`, job scope B | B's findings only |
| Both roles: `UPDATE audit_events` | denied |
| Owner (superuser): `DELETE audit_events` | blocked by trigger |

Also passing on the live stack: the earlier 41-check API suite, run again with RLS enforced (41 / 41, including "public registration refused: 403").

**Cleanup**
* The test memberships on the existing project were removed.
* All 7 `zz-verify` accounts were deactivated: through the API by their Organisation Admins, or by the operator with an audit record.
* Test organisation B is suspended.
* Nothing was deleted, because the append-only audit log references these records by design.
* Test reports remain in report history.
* The scratch credentials file was deleted.

### E5. Worker rebuild and recreation: **BLOCKED (Docker engine)**

1. The old image was tagged for rollback: `secureroot-vapt360-worker:pre-approval2-20261123` = `sha256:c056938c0cfe727b91eb39ae7e9d605f24bed0827db07acfb35525ecf1b93dc6`.
2. **Offline build** (`--network none`, `infra/offline-refresh/Dockerfile.worker`): new image `sha256:ec6b579a4f302d949f524451dfc314dac99815389b343ef4ff81ce5ceacaba14`.
3. `verify_worker_image.py`: **PASS**. 141 of 141 source files identical, K11/K9 markers present, 0 secret-looking variables, non-root user.
4. `docker compose --profile worker up -d --no-deps worker`:
   * Compose created the replacement container `c0f8d1555419_vapt360-worker`. It has stayed in **Created** state and never started.
   * A one-off `--network none` container (`funny_johnson`) is stuck the same way.
   * The old worker process received SIGTERM and stopped cleanly (its registry row is `stopped`). Its container, still on the old image, cannot finish stopping, and `docker logs` times out.
   * This matches the 2026-11-19 incident: a kernel `rtnl_lock` hang in the Docker WSL VM.

As a result **no worker is processing jobs**; there were no queued or running jobs, so nothing was lost. No Docker Desktop restart, WSL shutdown or process kill was attempted; those need owner approval.

Blocked by this: the live worker heartbeat, queue polling and leases under RLS, and the scanner verification of section 7 (ZAP, Nuclei, OpenAPI, MobSF/K11, Nmap). The worker's RLS behaviour is covered by the automated tests: 5 worker-role policy tests in `tests/test_rls.py`, and `test_worker*.py` passing with the new context handling.

**Known flaky test (pre-existing):** `test_job_outcome_and_cancel.py::test_cancel_while_running_stops_the_process_tree` fails about 1 run in 4. The cause is a race in the test harness: the main thread and the lease-keeper thread share one session. It fails 2 runs in 8 with the pre-Phase-1 worker too.

### E6. Public self-registration and Super Admin

* **Registration:** `ALLOW_PUBLIC_REGISTRATION=false` in `backend/.env`, the documented default. Live: `/auth/registration` reports `enabled=false` and `POST /auth/register` returns 403. No user was modified or deleted.
* **Super Admin bootstrap:** **requires the owner.** On the server, run:

  ```powershell
  cd D:\SecureRoot-VAPT360\backend
  .\venv\Scripts\python.exe -m app.cli create-super-admin --email <owner email> --full-name "<name>"
  ```

  The password is prompted twice and never shown. Organisation Admins cannot create or promote a `super_admin` (verified live, 422).

### E7. Image pins (section 10: no recreation performed)

The running ZAP (`9624669d…`), Postgres (`0cefaabd…`), lab-web and lab-net (`b18b261e…`) and MobSF (`cf1465a3…`) images are **identical to the pinned digests**. No image update is needed.

### E8. Automated tests (Approval 2)

| Suite | Result |
| --- | --- |
| Backend, full (`pytest --cov=app`) | **1609 passed, 0 failed, 1 skipped**: 1608 passed in the full run, plus the registration-dependent test fixed and re-run with its files (36 / 36) |
| Backend coverage | **93%** (10,773 statements, 701 missed) |
| Frontend unit | **478 passed, 0 failed**; type check, lint and build clean |
| Playwright, **mocked API** (`npm run e2e`, Edge) | 5 / 5 (earlier run; unchanged) |
| Playwright, **live API and frontend** (`playwright.live.config.ts`) | **4 / 4**: analyst sign-in, dashboard, server-filtered findings, role restriction, reload keeps the session; admin users list tenant-only; organisation B sees only its 2 findings; Super Admin platform pages and no tenant navigation |

### E9. Git

* Local commit **`7ab91b6`**: "feat: complete SecureRoot VAPT360 phase 1 multi-tenancy", on `main`.
* 422 files staged from an explicit list. It also contains the previously uncommitted Day 21–28 and acceptance work that Phase 1 builds on (stated in the commit body).
* Excluded: `infra/lab/synthetic-apk/src/build/` (binary build output), `.env` files, backups, logs, `node_modules`, build output, coverage data.
* Secret scan: the only hits were synthetic test fixtures. Not pushed and not tagged.
* `docs/multi-tenancy.md` (worker RLS design, extra policies, known limits) is included in the commit. Only this Approval 2 section of the report, which quotes the commit hash, was written afterwards and is uncommitted.

### E10. Status after Approval 2

| Category | Items |
| --- | --- |
| **Deployed and verified** | development database at `b8d1f3a5c7e9`; RLS enforced for the API; tenant isolation (75/75 live); roles; organisations; invitations; password reset; sessions and revocation; reports (generate, store, history, download, branding, isolation); findings filters and bulk triage with audit; audit immutability; registration off |
| **Implemented and tested, not live** | worker RLS context handling (new image built and verified, not running); K11 MobSF severity fix and K13 health-check timeout (same image / Compose) |
| **Blocked: Docker engine** | worker recreation; live scanner verification (ZAP, Nuclei, OpenAPI, MobSF, Nmap) |
| **Requires owner** | real Super Admin bootstrap (CLI); live analyst comment demonstration; SMTP provider |
| **Partially implemented** | dashboard deep links (risk distribution only); CWE grouping is per page |
| **Not implemented** | scan-queue screens; accepted-risk expiry in bulk triage; scheduled retention (manual `purge-retention`); review of npm moderate advisories; production deployment (out of scope) |
| **Environment** | No DPDPA container, image, network, volume, database, Compose file or environment variable was touched; all DPDPA containers still show "Up 3 days". The only VAPT360 container operation was the worker-only `up --no-deps`. ZAP, Postgres, lab, MobSF and proxy were untouched, and the scratch database `vapt360_phase1_rehearsal` is kept. |

---

## Docker / WSL recovery and worker deployment (2026-11-23, owner-approved)

### R1. Before the recovery
The approved `docker compose --profile worker up -d --no-deps worker` hung at around 15:5x:
* the replacement container never started;
* the old worker process stopped, but its container could not be torn down;
* `docker logs` timed out.

Diagnosis: the kernel `rtnl_lock` hang inside Docker Desktop's WSL VM, as on 2026-11-19.

**Read-only inventory** (`D:\VAPT360-recovery-20261123\pre_recovery_inventory.txt`):

| Item | Recorded |
| --- | --- |
| DPDPA containers | 9 (8 running, `dpdpa-minio-init` exited), all `unless-stopped` except `minio-init` |
| DPDPA networks | 2 |
| DPDPA named volumes | 5 |
| Anonymous volumes | 33 |
| Worker images | `ec6b579a…` (`latest`), `c056938c…` (`pre-approval2-20261123`) |

**Fresh backup before the recovery:** `D:\VAPT360-db-backups\vapt360-dev-pre-docker-recovery-b8d1f3a5c7e9-20261123-162218.dump`
* 533,300 bytes; SHA-256 `5175bc33a12c7a5ddbfb98b8647f2f524240119031eb075e2745391ad5034425`
* 25 tables, 0 mismatches against the live database

### R2. Recovery steps

| Step | Result |
| --- | --- |
| `docker desktop stop` | clean |
| `wsl --shutdown` (16:28) | **hung**: `vmmemWSL` and `vmwp` still alive after 14 minutes. Stopped and reported. |
| Owner approved one Windows restart | Evidence, logs and scripts copied to `D:\VAPT360-recovery-20261123\` first. Host API and dev server stopped cleanly (Postgres was already down, so no writes possible). `shutdown /r /t 180`. |
| Windows up at 16:49 | WSL clean: only `wslservice`, no VM |
| `docker desktop start` | engine healthy: Docker 29.7.2, 17 containers, 14 running |

### R3. DPDPA after the recovery: **fully recovered, unchanged**
* All 9 DPDPA containers keep their **original container IDs**.
* `dpdpa-api`, `-web`, `-postgres`, `-redis` and `-minio` are healthy with 0 restarts. `dpdpa-web` was *unhealthy* before the recovery and is healthy now.
* `-proxy` and `-scanner` are up; `-minio-init` is exited (0), as before.
* Both DPDPA networks have identical IDs, the named volumes are identical, and the anonymous volumes number 33 before and after.
* Read-only checks:
  * `dpdpa-postgres` `pg_isready`: accepting connections;
  * Redis answers (authentication required);
  * API `/api/health` 200, web `/` 200, MinIO `/minio/health/live` 200.

No DPDPA resource was rebuilt, recreated, restarted individually or modified.

### R4. VAPT360 after the recovery
* **Containers:** all keep their original IDs. Postgres, ZAP, MobSF and the egress proxy are healthy (the proxy was *unhealthy* before). Neither lab container has a health check; both are up.
* **Database:** revision `b8d1f3a5c7e9 (head)`. Row counts are **identical** to the pre-recovery backup in all 25 tables.
* **API:** restarted with its existing configuration (PID 3324, RLS role `vapt360_app`). `/health/db` connected.
* **Worker:** `docker compose --profile worker up -d --no-deps worker`.
  * Compose removed the old exited container `c0f8d1555419` (image `c056938c…`) and started the replacement created during the hang.
  * The replacement had kept its temporary name, so it was renamed to `vapt360-worker`. `docker rename` changes only the name.

| | Before | After |
| --- | --- | --- |
| Container | `c0f8d1555419` | **`025127934a76`** |
| Image | `c056938c…` | **`ec6b579a4f302d949f524451dfc314dac99815389b343ef4ff81ce5ceacaba14`** |
| Environment | owner role | `DB_SESSION_ROLE=vapt360_worker` |
| Restart policy | — | `unless-stopped` |

* **Rollback image** `pre-approval2-20261123` (`c056938c…`) is preserved.
* **Worker health:** container *healthy*; registered as `worker-8e9954b143ba`; heartbeat every 30 s; `GET /workers/status` → `operational`.
  * Registration writes an organisation-less audit event, which only the worker role's queue scope may insert. A successful registration therefore also shows the worker running under RLS.

### R5. Live scanner verification (sequential, lab targets of `SYNTHETIC-LAB-AUTH-2026-001` only)
Actor: the test Organisation Admin A, temporarily re-activated with an audit record and deactivated again afterwards. All jobs run by the new worker under RLS.

| Scanner (profile) | Target | Result | Time | Findings (occurrences) | Severity mapping (scanner → platform) |
| --- | --- | --- | --- | --- | --- |
| Nmap (`network-discovery`) | `10.250.250.20` | **succeeded** | 51 s | 2 (2) | none given by scanner → low:1, medium:1 |
| ZAP (`web-passive`) | `http://10.250.250.10/` | **succeeded** | 30 s | 34 (34) | Low→low:23, Medium→medium:9, Informational→informational:2 |
| Nuclei (`api-passive`) | `http://10.250.250.10/api/` | **succeeded** | 10 s | 11 (11) | info→informational:11 |
| OpenAPI (`api-openapi-checks`) | lab API | **failed** (`adapter_unavailable`) | 10 s | 0 | (none) |
| MobSF (`mobile-static`) | lab APK `vapt360-lab.apk` | **succeeded** | 20 s | 10 (10) | high→high:3, warning→medium:3, info→informational:2, low→low:2 |

* **Every job and every audit event** belongs to organisation A. Each completed job has the full audit chain: queued → claimed → authorization.revalidated → execution.started → findings.ingested → execution.completed.
* **Deduplication:** organisation A's findings stayed at **65** while occurrences grew from 69 to 126. All re-detections attached to the existing findings, and no asset has duplicate fingerprints.
* **K11 verified live:** MobSF findings now keep the scanner's own severity label (`high`, `warning`, `info`, `low`).
* **OpenAPI failure, a real bug:** the OpenAPI adapter's document loader opens its own session without the job's tenant context, so under `vapt360_worker` the specification is invisible. On 2026-11-20 the worker ran as the owner, which hid the bug.
  * **Fixed in source** (`app/scanners/api/openapi_checks.py`, the same pattern as the APK loader), with a test (`tests/test_rls.py::test_worker_side_loaders_read_in_the_current_job_organisation`).
  * **Not deployed:** the running worker image `ec6b579a…` predates the fix. Deploying it needs another offline worker rebuild and recreation, which requires owner approval.
* **Greenbone** (import-only) was **not run live**, to avoid importing synthetic findings into the real project. It is covered by `tests/test_report_imports.py` and the scope tests.

### R6. Regression after the recovery

| Check | Result |
| --- | --- |
| Live API checks (`live_verify.py`, RLS enforced) | **41 / 41** |
| Frontend: unit tests, type check, lint | **478 / 478**; clean |
| Backend full suite with coverage | **1611 passed, 0 failed, 1 skipped**; coverage **94%** (10,775 statements, 688 missed) |

### R7. Status

| Status | Items |
| --- | --- |
| **Recovered and verified** | DPDPA (all original containers, networks and volumes; healthy); VAPT360 database (revision and row counts identical); API under RLS; worker on the Phase 1 image under RLS (healthy, heartbeat, queue processing); Nmap, ZAP, Nuclei and MobSF live with organisation ownership, deduplication, audit and K11 |
| **Fixed in source, needs a worker redeploy (approval)** | OpenAPI loader tenant context |
| **Not run live** | Greenbone import (automated tests only) |

**Not done in this recovery:**
* no Docker prune or cleanup;
* no volume, network or image deleted;
* no DPDPA resource touched;
* no database reset;
* no unrestricted Compose command; the only Compose action was the worker-only `up --no-deps`;
* Postgres, ZAP and the lab containers were not recreated;
* no git history change, push or tag.

### R8. OpenAPI loader fix deployed and verified (owner-approved, 2026-11-23)

**Deployment**
* **Rollback image:** the previous working image `ec6b579a…` was tagged `secureroot-vapt360-worker:pre-openapi-fix-20261123`. The earlier rollback tag `pre-approval2-20261123` (`c056938c…`) is also kept.
* **Offline rebuild** (`--network none`): new image **`sha256:1d0f5b5e9c18b5caf186f19caf7b96d9d70ee80b5da9fa4e40107756656be5f1`**.
  * `verify_worker_image.py`: **PASS**. 141 of 141 source files identical, 0 secret-looking variables, user `vapt`.
  * The fix is confirmed inside the image.
* **Worker-only restart:** `docker compose --profile worker up -d --no-deps worker`, with 0 jobs queued or running at the time.
  * New container **`36d2d6c2a00c`**, healthy, 0 restarts.
  * Registered as `worker-d86bea60e298`, heartbeat 3 s old, `workers/status` = `operational`.
* **Other containers:** every DPDPA and VAPT360 container was untouched (all "Up 55 minutes" at the time).

**OpenAPI scan** (`api-openapi-checks`, lab API asset `c48ef0bb…`, job `1793c286`)
* **Succeeded** in 10 s, under `vapt360_worker` with RLS enforced.
* 8 findings ingested: informational 3, low 3, medium 2.
* All 8 were de-duplicated onto existing findings: organisation A's findings stayed at 65, while occurrences went from 126 to 134. No asset has duplicate fingerprints.
* The job and all of its audit events belong to organisation A, with the full chain: queued → claimed → authorization.revalidated → execution.started → findings.ingested → execution.completed.
* After the scan the worker is still healthy, with 0 error lines in its log.

**Result:** all five live scanners (Nmap, ZAP, Nuclei, OpenAPI, MobSF) now pass under the RLS-enforced worker. Greenbone import is covered by the automated tests only.

---

## Corrections (documentation review, 2026-11-25)

Earlier sections are kept unchanged as historical evidence. These statements
were found inaccurate during the 2026-11-23 acceptance audit:

* **"Scan-queue screens / new scan-queue UI features: NOT IMPLEMENTED"** (§16,
  §23, E10). Scan management UI already exists from Day 26:
  `frontend/src/pages/ScanJobs.tsx`, `components/scans/JobDetailDrawer.tsx` and
  `components/scans/JobComparison.tsx` provide scan history, job detail, status
  (including queued and running), rerun, cancellation, comparison and scanner
  version display. No *new* queue screen was added in Phase 1, which is the
  only accurate reading of the earlier statement.
* **Role matrix: Viewer read access.** Earlier tables implied that Viewers read
  projects, assets and scans. In the code they do not: those read routes require
  `analyst_or_admin`. See the corrected matrix in
  [multi-tenancy.md](multi-tenancy.md) and the open item in
  [known-limitations.md](known-limitations.md).
* **Backend suite after the OpenAPI fix.** R8 recorded only the 229 relevant
  tests. The full suite was re-run during the 2026-11-23 acceptance audit:
  **1611 passed, 0 failed, 1 skipped**. Coverage was not re-measured in that run.

## Master completion sprint (2026-11-26)

Account management, Super Admin onboarding, the Team Members page, employee
invitations with project access, a full role-permission sweep, the dashboard
chart fix, Task 6 (multi-organisation testing), Task 7 and Task 8 (database
least privilege) are reported in [master-sprint-20261126.md](master-sprint-20261126.md),
together with the deployment evidence (development database at
`f1b3d5e7a9c2`, verified backup, rehearsal) and the deferred
fresh-organisation browser test plan.
