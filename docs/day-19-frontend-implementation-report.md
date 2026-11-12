# Day 19 — Phase 2: authorization management frontend

Date: 12 November 2026. Git HEAD `0b6f892` (unchanged); nothing staged,
committed or pushed. No backend file was modified in this phase; no
migration; development database untouched (1 user, all other tables 0,
revision `c41f7b92d5e8`, verified read-only at the end).

## Files created

- `frontend/src/services/authorizations.ts` — typed client for the 10 endpoints
- `frontend/src/utils/authorizations.ts` — status labels/hints, local⇄ISO datetime conversion, validity-window validation, create/PATCH-diff bodies, approve blockers, snapshot diff, error mapping
- `frontend/src/components/authorizations/AuthorizationFormDrawer.tsx` — create/edit with invalidation warning
- `frontend/src/components/authorizations/ScopeEditor.tsx` — included/excluded lists, add (reason required for exclusions), remove with confirmation
- `frontend/src/components/authorizations/ApproveDialog.tsx` — consequences, blockers, snapshot comparison, type APPROVE
- `frontend/src/components/authorizations/RevokeDialog.tsx` — mandatory reason, type the reference
- `frontend/src/pages/Authorizations.tsx` — list, server status filter, search, detail drawer (record · scope · approval history), actions
- `frontend/src/services/authorizations.test.ts` (5 tests), `frontend/src/utils/authorizations.test.ts` (12 tests)
- this report

## Files modified

- `frontend/src/components/ui/StatusBadge.tsx` — `Draft`, `Pending`, `Expired`, `Revoked` added (`Active` shared); existing usages unchanged
- `frontend/src/components/ui/ConfirmDialog.tsx` — optional `confirmDisabled` prop (Cancel/Escape stay available); used by the approve and revoke dialogs
- `frontend/src/types/index.ts`, `frontend/src/components/navigation/navigation.ts` — `authorizations` page under Security Assessment
- `frontend/src/App.tsx` — `#/authorizations`, `#/authorizations/:id`; cross-navigation wiring
- `frontend/src/pages/Projects.tsx` — "Authorizations (N)" section in the project drawer: references, status badges, approval version, Manage, Record, Open
- `frontend/src/pages/Assets.tsx` — the decision's authorization reference and each evaluation's reference now link to `#/authorizations/<id>` (ids come from the existing response fields `authorization_id` / `evaluations[].authorization_id`)

## API endpoints used (verified in `routes/authorizations.py`, `routes/scope.py`)

`POST/GET /projects/{id}/authorizations` (GET with `limit`, `offset`, `status`), `GET/PATCH /authorizations/{id}`, `POST …/revoke`,
`POST/GET …/scope`, `DELETE …/scope/{entry_id}`, `POST …/approve` (no body), `GET …/approvals`,
plus existing `GET /projects/{id}/assets` (scope editor asset picker) and `GET /assets/{id}/authorization-status` (unchanged).

## Actual role permissions (followed, not assumed)

| Action | Backend guard | UI |
| --- | --- | --- |
| list / detail / scope list / approvals | analyst, admin | visible to both; viewers get 403 → error state |
| create, edit, revoke, approve, **add/remove scope** | **admin only** | controls shown to admins only |

Discrepancy with the brief's expectation ("Analyst: permitted scope
operations"): the backend guards `add_scope_entry` and `remove_scope_entry`
with `require_admin`. The UI follows the backend; analysts see the scope
read-only with the note "Only administrators can change scope."

## Features

| Feature | Status |
| --- | --- |
| Project-scoped page, no-project empty state → Projects | Implemented |
| List: reference/party/signatory, effective-status badge, validity window, current approval version | Implemented (scope-entry count is **not** in the list response, so not shown per row) |
| Server-side status filter (draft/pending/active/expired/revoked), client-side search, refresh | Implemented (labelled "server filter"; no pagination controls — list ≤200, no total) |
| Create / edit drawer with local-time `datetime-local` → aware ISO, window validation, 409 duplicate reference on the field, 422 field errors | Implemented |
| Edit warning when a current approval exists (exact wording from the brief) + button "Save and invalidate approval" | Implemented |
| Scope editor: included/excluded lists with type/target/reason/date, add from project assets only, exclusion reason required, remove with confirm, invalidation warnings, revoked = frozen | Implemented (entries immutable: change = remove + add, as the backend requires) |
| Approve dialog: snapshot/invalidation/out-of-scope explanations, blockers mirrored from backend rules, comparison with previous revision, type APPROVE; 403/409/network shown | Implemented |
| Approval history: version, approver name/e-mail, time, current vs invalidated, invalidation reason, authorization + entries snapshot, expandable | Implemented (diff shown in the approve dialog from the actual `entries_snapshot`; no invented API) |
| Revoke dialog: admin only, reason required, type the reference, irreversibility and invalidation explained; afterwards Edit/Approve/Revoke/scope controls disappear | Implemented |
| Project drawer integration, asset decision → authorization links | Implemented |
| Deep links `#/authorizations/<id>`, replace-state selection, protected route | Implemented |

Not implemented (out of scope / no backend): reactivation, scope-entry
editing in place, server pagination/total, snapshot-diff endpoint.

## Datetime strategy

`parseLocalDateTime` builds the instant with the local-time `Date`
constructor (rejecting malformed/impossible values), `localDateTimeToIso`
serialises it as UTC `…Z`, and `isoToLocalDateTime` converts API instants
back to local wall-clock for editing. Round-trip tested; the PATCH diff
compares instants so an untouched time is not re-sent. The zone name
(`Intl` resolved) is shown under the inputs.

## Tests and checks

| Check | Result |
| --- | --- |
| `npm test` | **120 passed, 0 failed** (103 → +5 service, +12 utils) |
| `npx tsc -b --noEmit` | OK |
| `npm run lint` | 0 problems |
| `npm run build` | OK |
| Backend regression suite | **796 passed** (Phase 1 run, 12 Nov; no backend change since) |

Component/page behaviour (loading/empty/error, filter, admin-only
visibility, exclusion reason, approval confirmation, revocation reason) is
covered by typing/lint/build and by the prepared browser journey below — **not
by DOM unit tests** (the project has no DOM test runner).

## Browser verification — PERFORMED (12 Nov 2026, second run)

Isolation established before anything ran: `api_testdb.py` asserts the
configured name is `vapt360_test` and overrides `DATABASE_URL` with it for
`create`, `roles` and `serve`; `assert_safe_test_database()` confirmed test ≠
dev (`127.0.0.1:5433/vapt360_test` vs `…/vapt360`); the synthetic admin
(created only in the test DB) logged in successfully against the API on
port 8001; the development DB had 0 users with the synthetic domain.

Headless Edge via DevTools protocol, `vite preview` on 4173 serving a bundle
built with `VITE_API_BASE_URL=http://127.0.0.1:8001`; the served bundle
hash was checked against `dist` before the recorded run (a stale preview
process from an earlier session had been found serving an old bundle and
was stopped; its run is not counted).

**Result: 32 passed, 0 failed, 1 step skipped.** Console: no runtime
exceptions; the only HTTP error was the one provoked by the journey.

| Step | Result |
| --- | --- |
| 1 admin login | PASS |
| setup client/project/2 assets via API | PASS |
| 2 project drawer: "Authorizations (0)", Manage + Record | PASS |
| 3 Manage → `#/authorizations`, project in context, empty state | PASS |
| 4 create: required fields flagged; end-before-start rejected; draft stored with timezone-aware window equal to the local input; drawer opens with Draft badge | PASS (4a–4d) |
| 5 include asset A | PASS |
| 6 exclude asset B: reason required client-side; added with reason | PASS (6a, 6b) |
| 7 exclusion precedence (backend): A approved; B `asset_excluded` even though a second approved authorization includes it | PASS |
| 8 approve dialog explains and is blocked while draft; set active; "No current approval" banner | PASS (8a, 8b) |
| 9 approve v1 → "revision v1 is current" | PASS |
| 10 edit shows invalidation warning; after edit no current approval, reason "edited" | PASS (10a, 10b) |
| 11 approve dialog compares with v1; re-approve v2 | PASS (11a, 11b) |
| 12 history: v2 current, v1 invalidated (edited), snapshot entries incl. exclusion reason | PASS |
| 13 revoke: Confirm disabled until a reason is given | PASS (after hardening `RevokeDialog` with `confirmDisabled`) |
| 14 revoked state, reason shown, approval invalidated | PASS |
| 15 scope frozen; Edit/Approve/Revoke/Add entry absent | PASS |
| audit: `authorization.created/updated/approved/revoked`, `scope.entry_added` present via `GET /audit-events` | PASS |
| 16 analyst and viewer permissions | **SKIPPED — not verified**: the tool permission layer refused `api_testdb.py roles` (synthetic analyst/viewer creation) even after the user's authorization; no workaround was attempted |
| 17 Clients, Projects, Assets, Vulnerabilities, Dashboard render | PASS (5/5) |
| responsive 360 / 768 / 1366 px: no horizontal overflow | PASS (3/3) |

Defect found and fixed by the run: the Revoke confirm button was enabled
with an empty reason (it errored on click); it is now disabled until a
reason is entered, then requires typing the reference.

Cleanup: test API and preview stopped; the journey's client, project,
assets, authorizations, scope entries, approvals and audit events were
deleted from `vapt360_test` (authorization history correctly blocks the API
delete of the project, so rows were removed directly in the test DB); the
synthetic admin was deleted; `dist` rebuilt with the default API URL (0
references to 8001). **Verified afterwards: `vapt360_test` has 0 rows in
users, clients, projects, assets, authorizations, scope_entries,
scope_approvals and audit_events; the development DB is unchanged (1 user,
all else 0, revision `c41f7b92d5e8`).**

## Step 16 follow-up (12 Nov 2026) — incident, remediation and final role verification

### Incident
A user-authorised run of the scratchpad helper's `roles` command wrote the
two synthetic accounts to the **development** database: the branch ran
in-process and set `DATABASE_URL` after `get_settings()` had already been
evaluated (and cached) with the development URL, so `SessionLocal` was bound
to `vapt360`. Detected before any UI check ran (the test API rejected the
logins with 401; a read-only count showed 2 synthetic users in dev). Impact:
two rows in dev `users` only; no other dev table changed.

### Part A — development database remediation (user-authorised, executed)
Preflight (read-only): `DATABASE_URL → 127.0.0.1:5433/vapt360`,
`current_database() = vapt360`; exactly 2 rows matched the two exact
e-mails (analyst, viewer, created 06:50:55 UTC); dependents across all 11
FK columns referencing `users` = 0; one unrelated user present; all other
tables 0. Deletion ran in a transaction restricted to the two exact e-mails
and the `day19-%@secureroot-vapt360-test.com` pattern, committing only on
`rowcount == 2` → **2 rows deleted**. After: 0 synthetic rows, the original
development user remains, every other table unchanged, revision
`c41f7b92d5e8`.

### Corrected helper — verification before use
`roles` now runs `subprocess.run([py, "-c", …], env=env)` with
`env["DATABASE_URL"] = TEST_DATABASE_URL` (same mechanism as `create`/`serve`);
the child asserts its bound database name is `vapt360_test` before importing
the session, and the top-level guard still asserts the configured name.
Identity check **through the child's own `SessionLocal`** (read-only):
`get_settings().database_url → …/vapt360_test`, `engine.url → …/vapt360_test`,
`current_database() = vapt360_test` on `127.0.0.1:5433`; the parent's
`DATABASE_URL` stayed `…/vapt360`. After creation, the test DB held the
3 synthetic users and the dev DB had 0 with that domain; all three logged
in against the API on 8001.

### Final run — 42 passed, 0 failed, 0 skipped
All earlier steps re-passed. Step 16 results (actual, not assumed):

| Check | Result |
| --- | --- |
| Analyst login | PASS |
| Analyst sees the list (2 rows) and detail; scope editor shows "Only administrators can change scope"; approvals tab readable; project drawer shows authorizations without "Record" | PASS |
| Analyst: no admin action buttons in the DOM | PASS — after fix: the Approve/Revoke dialogs are now mounted only for admins (previously a closed, non-interactive dialog's button existed in the DOM) |
| Analyst direct API: list/detail/scope/approvals **200**; create, PATCH, add scope, approve, revoke **403** | PASS |
| Viewer login | PASS |
| Viewer: authorization pages show the backend 403 as an error state; no admin controls | PASS |
| Viewer direct API: authorization list/detail **403**, approve **403**, findings **200** | PASS |
| Regression renders (clients, projects, assets, vulnerabilities, dashboard) after re-selecting the project (a viewer visit clears the stored project because the provider forgets a project that answers 403 — by design) | PASS |

Two product fixes came out of this phase's verification: Revoke confirm
disabled until a reason exists; admin-only dialogs not mounted for other
roles. `tsc`, ESLint (0), `npm test` (120/120) and the production build
were re-run afterwards.

### Cleanup verification
Test API and preview stopped; journey records (client, project, assets,
authorizations, scope entries, approvals, audit events) and the three
synthetic accounts deleted from `vapt360_test`; `dist` rebuilt with the
default API URL (0 references to 8001). **`vapt360_test`: all eight tables
0 rows. Development DB: 1 user, every other table 0, revision
`c41f7b92d5e8` — unchanged from the Day-19 baseline after Part A.**

## Security checks

- Backend remains the authority: the UI never computes approval, never
  writes `is_in_scope`, and shows the backend's `effective_status`.
- Admin-only controls hidden for others; every mutation still hits
  `require_admin`; 403 is shown, never swallowed; 409s mapped to specific
  messages (duplicate reference, revoked, already approved, no entries,
  expired, concurrent approval).
- Approval and revocation require explicit typed confirmation; revocation
  reason is sent to the API and stored on the row (audit records only that
  it was given — Phase 1).
- No document contents are handled; `document_reference` is a label.
- 5xx/network messages are generic (tested).

## Known limitations / backend contract gaps

1. No scope-entry count or total in list responses; no server pagination.
2. Scope entries cannot be edited in place (backend design) — the UI says to remove and re-add.
3. Approval cannot be revoked separately from the authorization (backend design).
4. Permission tests use synthetic accounts in the test database; they are created and removed by a scratchpad helper, not by the application (registration is disabled by default).

## Git

HEAD `0b6f892`; staged 0; 47 modified, 82 untracked (Phase 2 added 10
frontend files + this report and touched 6 existing frontend files). No
commit, push, branch, reset, stash or checkout.
