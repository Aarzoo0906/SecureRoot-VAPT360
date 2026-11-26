# Master completion sprint, 2026-11-26

Scope: account management and test-account handling; Super Admin onboarding;
the Team Members page; employee invitations with project access; Analyst and
Viewer permissions; dashboard charts; Task 6 (multi-user, multi-organisation
testing); Task 7 (remaining functionality); Task 8 (production database
security). Browser testing with a fresh organisation is deliberately deferred
(section 9). Nothing was committed or pushed.

Status labels: COMPLETE = implemented and verified; PARTIAL = implemented, not
fully verified; BLOCKED = could not safely proceed.

## 1. Phase status

| Phase | Status | Notes |
| --- | --- | --- |
| 1. Account management and test accounts | COMPLETE | No SecureRoot fallback; invitation-only sign-up; audited account creation; cross-tenant invitation privacy; admin confirmation and last-admin rule; four QA accounts deactivated (reversible) |
| 2. Super Admin onboarding | PARTIAL | Implemented and tested (API, unit, mocked browser). Live only after the API and frontend restart (D5) |
| 3. Team Members page | PARTIAL | Same: verified with unit and mocked browser tests; live after the restart |
| 4. Invitations with role and project access | PARTIAL | Same; migration `e6a8c0b2d4f7` is applied to the development database |
| 5. Analyst and Viewer permissions | COMPLETE | Every route swept per role from the OpenAPI document |
| 6. Dashboard charts | PARTIAL | Root cause found and fixed in code; the running 5173 dev server must be restarted to serve the fix (D5) |
| 7. Task 6, multi-organisation testing | COMPLETE | Automated, on the test database |
| 8. Task 7, remaining functionality | COMPLETE (items listed in 5) | Remaining gaps documented (A10, A11, F3 asset filter, F5 date/CWE) |
| 9. Task 8, database security | COMPLETE for the development database | Production login separation (H1) remains a deployment step |

## 2. Root causes

* **Unexplained Analyst accounts.** Created by self-registration (then on in
  development) and verification runs into the seeded SecureRoot organisation,
  the fallback for any account without an organisation; account creation was
  not audited.
* **Dashboard charts not loading.** Not the backend (all chart endpoints
  return 200 under RLS). The 5173 Vite dev server answered the lazily loaded
  Recharts bundle with `504 Outdated Optimize Dep` after a second Vite process
  (the mocked Playwright server) shared and rewrote `node_modules/.vite`; and
  the chart loader used a module-level `React.lazy`, which caches a rejected
  import for good, so "Retry" could never recover. Fixes: Playwright uses its
  own cache (`VITE_CACHE_DIR`), Recharts is pre-bundled (`optimizeDeps`), and
  both chart loaders download per attempt with a real Retry and "Reload page"
  for chunk failures.
* **Worker over-privilege.** Default privileges had given the worker full DML
  on every table, including users and session tokens.

## 3. Database changes

| Revision | Change |
| --- | --- |
| `e6a8c0b2d4f7` | `invitations.full_name`; `invitation_project_grants` (RLS, tenant scope of the same organisation only; no worker access); `users.last_login_at`; membership origin `invitation` |
| `f1b3d5e7a9c2` | worker least privilege; no default worker DML on new tables; `platform_org_stats()` platform scope only; PUBLIC loses CONNECT/TEMP on the database |

Development database: revision `d5f7a9c1e3b2` → **`f1b3d5e7a9c2`** (2026-11-26).

* Backup before: `D:\VAPT360-db-backups\vapt360-dev-pre-e6a8c0b2d4f7-f1b3d5e7a9c2-20261126-125145.dump`,
  543,974 bytes, SHA-256 `928f0674f525a7771da7bdb874a3a5aa868fc53234126b2abb3a1f453df51ef1`
  (local and container copies identical), `pg_restore --list` 318 entries
  (25 tables, 25 data, 26 policies), full read OK, row counts 25 tables / 0
  mismatches. The container copy stays in `/tmp`.
* Rehearsal on `vapt360_phase1_rehearsal`: both upgrades, downgrade back to
  `d5f7a9c1e3b2` with columns, constraints, policies, grants, functions,
  default and database ACLs and row counts identical to the start, re-upgrade.
* After the upgrade: worker grants exactly as designed (14 tables, none of
  users / invitations / tokens); `platform_org_stats()` answers only in the
  platform scope; every table's row count unchanged; NexaTech fingerprint
  identical (section 8).
* Rollback: `alembic downgrade d5f7a9c1e3b2` (rehearsed); the backup is the
  last resort.

QA accounts deactivated (reversible; reason `test_account_cleanup_20261126`,
one audit event each, sessions revoked, nothing deleted):
`qa.analyst.1794829441@example.com` (keeps its NexaTech membership row),
`qa.walk.1794829523@example.com`, `qa.ui.1794830116@example.com`,
`qa.day1.20261117101500@example.com`. Genuine accounts untouched: the
Existing Organisation Admin and the Existing Super Admin.

## 4. Test results

| Run | Result |
| --- | --- |
| Backend, full suite (final run) | 1926 passed, 0 failed, 1 skipped (the opt-in destructive migration round trip) |
| Backend, new suites | onboarding 15, permission sweep 139, multi-organisation 5, dashboard metrics 16, least privilege 32 (all passed in focused runs) |
| Frontend unit tests (`npm test`) | 704 passed, 0 failed |
| ESLint | clean |
| TypeScript (`tsc -b`) | clean |
| Production build | exit 0 |
| Playwright, mocked API (`npm run e2e`) | 19 passed, 0 failed |

Two pre-existing worker RLS tests asserted "0 rows visible" on tables the
worker no longer may read at all; they now assert "permission denied" (a
stronger guarantee). Two new mocked browser tests had ambiguous selectors and
were scoped to the right element. No assertion was weakened.

## 5. Task 7 items completed

Notifications open their own project; the Findings page follows the selected
project; bulk "accepted risk" can set an expiry; Audit Activity has an
optional project filter; Greenbone XML import has a UI on Network Assessment;
a Platform Audit page; corrected text (Register / invitation-only, project
membership hint, landing-page report and IPA claims, placeholder page,
Settings for the Super Admin, scanner-status comment); "Get Started" leads to
sign-in.

## 6. Security verification

Cross-tenant access (both directions), Viewer write denial on every route,
Analyst/Viewer administration denial, Super Admin boundary (no tenant reads,
no project names in platform data), invitation tokens hashed, single use,
expiring and absent from audit data, deactivation ending sessions at once,
database grants and RLS (including the worker under its reduced role). See
`docs/testing.md` for the suites.

## 7. Outstanding

* **D5:** restart the API and the frontend dev server (stopping processes was
  not permitted in this session):

  ```powershell
  # API (PID 22248, launcher 27760) and Vite (PID 22460, cmd 19060)
  Stop-Process -Id 22248, 27760, 22460, 19060
  ```
  ```bash
  cd /d/SecureRoot-VAPT360/backend && venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 > /d/VAPT360-recovery-20261123/logs/api-sprint-20261126.log 2>&1 &
  cd /d/SecureRoot-VAPT360/frontend && npm run dev -- --host 127.0.0.1 --strictPort > /d/VAPT360-recovery-20261123/logs/frontend-dev-20261126.log 2>&1 &
  ```
  Then hard-reload the browser.
* H1: a dedicated non-superuser database login for the API and worker
  (production). T1/T3/T4 follow from it.
* SMTP sender (H3/U2); until then invitations show a development link.
* A10, A11, F3 (asset filter), F5 (date/CWE in links).

## 8. NexaTech preservation

Fingerprint (SHA-256 over every row) of the NexaTech project, its findings,
occurrences, history, scan jobs, assets, authorisations, scope, reports and
memberships, taken before the deployment, after the migration and after the
account clean-up: identical each time (65 findings, 12 scan jobs, 5 assets,
1 membership; organisation `secureroot`).

## 9. Fresh-organisation browser test (after the restart; not yet started)

Test-account plan (create only when instructed): organisation "VAPT360 Demo
Client"; one Organisation Admin; two Analysts; two Viewers; two test
projects. Use example.com addresses you control or development links.

1. Sign in as the existing Super Admin. Platform Overview shows real counts
   and both charts (or "No activity in the last 14 days.").
2. Organisations → Create Organisation → "VAPT360 Demo Client"; check the
   suggested identifier and the duplicate check.
3. Invite the first Organisation Admin in step 2; confirm the page says no
   e-mail was sent and shows the development link.
4. Open the link in a private window; choose a password; sign in; the new
   organisation's empty dashboard loads (no NexaTech data).
5. As the new admin: create a client and two projects.
6. Team Members → Invite Employee: two Analysts (one project / both projects)
   and two Viewers (one / both), with project access; try Organisation Admin
   to see the confirmation.
7. Accept all four invitations (separate private windows).
8. Each employee sees exactly their projects; a Viewer has no write controls
   and direct URLs to other projects show "not found".
9. An Analyst can work on assigned projects but has no Team Members page.
10. Organisation isolation: the new admin cannot open NexaTech URLs; the
    NexaTech admin does not see the new organisation's people.
11. Dashboards: charts load (Vulnerability Trend, Scan Activity) with real or
    empty data; no "Chart could not be loaded".
12. Lifecycle: resend, revoke, an expired invitation, a role change (admin
    promotion asks for confirmation), deactivate an employee (their session
    ends), last-admin protection.
13. Super Admin: organisation detail shows users, pending invitations and
    platform activity; Platform Audit lists the events; suspend and
    re-activate the test organisation.
14. Browser console: no errors; network: no 5xx.

---

## 10. Manual Browser QA – 26 November 2026

**Type: manual browser testing, performed and confirmed by the project owner.**
These are not automated tests and are not part of the automated results in
section 4, which are unchanged. They were run in a browser against the
restarted development services (API on 127.0.0.1:8000, frontend on
127.0.0.1:5173; restart and health checks recorded below). The results are
as reported by the owner; no screenshots, timestamps or further test detail
were recorded with them.

| # | Area | Result |
| --- | --- | --- |
| 1 | Super Admin dashboard and Platform Overview | PASS (manual) |
| 2 | Dashboard charts and trends | PASS (manual) |
| 3 | Organisation Admin login and dashboard | PASS (manual) |
| 4 | Client and project creation | PASS (manual) |
| 5 | Employee invitation creation and project assignments | PASS (manual) |
| 6 | Analyst role-based access | PASS (manual) |
| 7 | Viewer role-based access | PASS (manual) |
| 8 | Cross-organisation tenant isolation between VAPT360 Demo Client and NexaTech | PASS (manual) |
| 9 | Platform audit logs and organisation activity tracking | PASS (manual) |
| 10 | Organisation suspension and reactivation | PASS (manual) |
| 11 | NexaTech regression | PASS (manual) |

Checklist items in section 9 that are not listed above (for example the
invitation resend, revoke and expiry flows, admin-promotion confirmation,
last-admin protection, deactivation ending a session, and the browser console
and network review) were not reported as part of this manual QA; they remain
covered by the automated suites only.

Services under test (restart before the QA): the API (previously PID 22248,
launcher 27760) and the Vite dev server (previously PID 22460, parent 19060)
were stopped after their identity was verified and restarted with their
existing commands; new PIDs 19364 (API) and 23456 (Vite). `/health` and
`/health/db` returned 200; the frontend served the updated code; the chart
library pre-bundle (`recharts.js`) returned 200 instead of the previous
`504 Outdated Optimize Dep`. This resolves outstanding item D5.

Outstanding limitations are unchanged by this QA and remain recorded in
`docs/known-limitations.md`, notably H1 (dedicated non-superuser database
login for production), H3 (SMTP sender), A10, A11, F3 (asset filter in the
UI), F5 (date range and CWE in dashboard links) and R8 (automated live
Playwright accounts).
