# Day 28: Project-Level Access Control Implementation

**Date:** 2026-11-16
**Branch / HEAD:** `main` @ `5c5dc7cb6ffc8a323ebc17f257045b4e55b8204e` (nothing staged, committed or pushed)

**Status: implemented and verified on the isolated test database; awaiting approval to migrate the development database.**
- Project isolation is **enforced in code** and tested against `vapt360_test` (migration applied there with your approval on 2026-11-16).
- It is **not operational in the development environment** until revision `a9c3e1f7d2b4`, plus the three revisions before it, are applied there and verified (§9).

Evidence tags: **[test]** passed automated test · **[exec]** command run · **[code]** read or typechecked.

---

## 1. Architecture

```
request ─▶ global role guard (unchanged: require_admin / require_analyst_or_admin / get_current_user)
        ─▶ app/api/access.py  ensure_project / ensure_resource
              └─ app/services/access_service.py  (policy: admin = all; others = membership; level = min(global, member))
        ─▶ service (unchanged business logic and in-project checks)
```

- **Two layers.** The existing **global role** decides what kind of action a user may attempt at all. The new **project membership** decides *where*. Membership can only narrow access, never widen it.
- **The project is always taken from the database row** of the resource (asset, authorization, specification, job, finding). The client-supplied project id is used only to look the project up, then checked.
- **Uniform 404:** missing **or** invisible resource → the same 404 body. A member with too low a role → 403.
- **Rollback switch:** `PROJECT_ISOLATION_ENABLED=false` restores pre-Day-28 behaviour without a schema change [test].

## 2. Membership model (`project_members`)

| Column | Type | Rule |
|---|---|---|
| `id` | UUID PK | `gen_random_uuid()` default |
| `project_id` | UUID | FK → `projects.id` **ON DELETE CASCADE**; indexed |
| `user_id` | UUID | FK → `users.id` **ON DELETE CASCADE**; indexed |
| `role` | varchar(16) | CHECK `IN ('analyst','viewer')` |
| `origin` | varchar(16) | CHECK `IN ('backfill','manual')`; default `manual`. Marks the broad initial grants for review |
| `created_by_id` | UUID null | FK → `users.id` **ON DELETE SET NULL** |
| `created_at`, `updated_at` | timestamptz | server defaults |
| — | — | **UNIQUE (project_id, user_id)**: one membership per project [test] |

**Review of the brief's proposed fields:**
- `created_by` is kept as `created_by_id`.
- **`origin` was added**, so backfilled rows are distinguishable from deliberate grants.
- A `lead` role was **not** added, because no endpoint needs it yet.
- Admins are **never** members: they reach every project by policy, and adding one is refused (422) [test].

**Deletion behaviour:**
- **Project deleted:** its memberships go with it. In practice the API blocks project deletion once history exists.
- **User deleted:** their memberships go with it [test]. Their historical actions keep `SET NULL` actor references, as before.
- **Membership changes are audited** as `project.member_added`, `project.member_role_changed` and `project.member_removed`, with ids and roles only [test].

## 3. Role matrix (effective role = min(global role, membership role))

| Action | Admin (any project) | Analyst member | Analyst with viewer membership | Viewer member | Non-member (any role) |
|---|---|---|---|---|---|
| See project, client, assets, authorizations, scope, specifications | ✓ | ✓ | ✓ | ✗ (403, global limit kept) | 404 |
| Read findings, occurrences, history, comments | ✓ | ✓ | ✓ | ✓ | 404 / excluded from lists |
| Scan history, comparison | ✓ | ✓ | ✓ | ✗ (403, global) | 404 |
| Queue scan, rerun, cancel | ✓ | ✓ | **403** | ✗ | 404 |
| Change finding status, comment | ✓ | ✓ | **403** | **403** | 404 |
| Spec validate/import, report preview/PDF | ✓ | ✓ | **403** | ✗ | 404 |
| Create or modify clients, projects, assets, authorizations, scope; archive specs | ✓ | ✗ | ✗ | ✗ | ✗ |
| Manage memberships | ✓ | ✗ (403) | ✗ | ✗ | ✗ |

Viewers' existing *global* limits are deliberately **not** widened: they still cannot read projects, assets or scan history. Membership only decides which projects' findings they see.

## 4. API changes

**New:**
- `GET /api/v1/projects`: member-filtered list (all for admins); optional `client_id`, paginated.
- `GET /api/v1/projects/{id}/members` (admin).
- `POST /api/v1/projects/{id}/members` `{user_id, role}` (admin): 409 duplicate, 422 admin or elevation, 404 unknown.
- `PATCH /api/v1/projects/{id}/members/{user_id}` `{role}` (admin).
- `DELETE /api/v1/projects/{id}/members/{user_id}` (admin).

Responses include the user's email, name, global role and active flag, plus `role`, `effective_role` and `origin`.

**Changed behaviour (non-admins):**
- `GET /clients` lists only clients with a visible project.
- `GET /clients/{id}` and `/clients/{id}/projects` return 404 unless a visible project exists; the project list is filtered.
- `GET /findings` and `/findings/summary` without `project_id` are restricted to visible projects; an explicit `project_id` must be visible.
- All project-owned routes in §6 are guarded.
- The comparison service now resolves both jobs in the project **before** other validation, so a foreign job id always returns 404 (previously a "same job" 422 could answer first) [test].

## 5. Frontend changes

| Area | Change |
|---|---|
| Project switcher / context | Unchanged code. It lists clients → projects, both now server-filtered. `ProjectProvider` already clears a remembered selection on 404/403, which also covers a project id left in `localStorage` by another user. Resource caches are component state, discarded on sign-out |
| Membership management | `components/projects/ProjectMembersPanel.tsx` in the project drawer, **admins only**: list (with origin note for backfilled grants), add (picker from the admin user directory; offers only roles ≤ the user's global role), change role, remove behind a confirmation that explains immediate loss of access and that already-queued jobs still run |
| Services / utils | `services/projectMembers.ts`, `utils/membership.ts` |
| Action buttons | Existing role checks unchanged. The server returns 403 or 404, which the pages already surface; the UI is never the security boundary |

## 6. Route audit (every project-owned route)

| Route family | Ownership source | Guard | Tested |
|---|---|---|---|
| `GET /projects/{id}` | path → row | READ | 404 non-member [test] |
| `GET /clients`, `/clients/{id}`, `/clients/{id}/projects` | memberships → projects → clients | filter / 404 | [test] |
| `GET /projects/{id}/assets`, `GET /assets/{id}`, `/assets/{id}/authorization-status` | asset row | READ | [test] |
| `GET /projects/{id}/authorizations`, `GET /authorizations/{id}`, `/scope`, `/approvals` | authorization row | READ | [test] |
| `POST /assets/{id}/specifications[/validate]` | asset row | WRITE | [test] |
| `GET /assets/{id}/specifications`, `/specifications/{id}[/document\|/inventory]` | asset / spec row | READ | [test] |
| `POST /projects/{id}/scan-jobs` | path | WRITE (+ existing in-project asset check) | [test] |
| `GET /projects/{id}/scan-jobs`, `…/comparison` | path (+ jobs re-checked in project) | READ | [test] |
| `GET /scan-jobs/{id}`, `POST …/rerun`, `POST …/cancel` | job row | READ / WRITE | [test] |
| `GET /findings`, `/findings/summary` | filter by visible projects | READ | [test] |
| `GET /findings/{id}[/occurrences\|/history\|/comments]` | finding row | READ | [test] |
| `PATCH /findings/{id}/status`, `POST …/comments` | finding row | WRITE | [test] |
| `POST /projects/{id}/reports/{preview,pdf}` | path (+ asset ids checked in project) | WRITE | [test] |
| Admin-only writes (clients, projects, assets, authorizations, scope, spec archive) | — | global admin = all projects | existing tests |
| `GET /audit-events` | — | admin only | existing tests |
| `GET /scan-profiles`, `/users`, `/auth/*` | not project-owned | unchanged | — |

**Cross-project identifier substitution** [test]:
- A's ids under B's path: comparison returns 404.
- A's asset in a B job: 422 (asset belongs to a different project).
- A's asset in a B report: 422, without echoing the id.
- `asset_id` filter on B's findings: empty.

**Indirect path checked:** `correlated_count` in finding detail counts by `correlation_key`. The key includes the asset id, so it can only match findings on the same asset and project. No leak [code].

**No route found that remains vulnerable once the migration is applied.** The only remaining caveat is §10.1.

## 7. Worker authorization

The worker is **unchanged** and deliberately does **not** consult memberships. Execution is authorized by the client's authorization and scope approval captured on the job and re-validated before execution:
- project and asset still matching
- authorization active, not expired or revoked
- approval unchanged
- target unchanged since approval (Day 26)
- profile enabled and adapter implemented (Day 28)

**If the requester loses membership after queueing, the job still runs** [test]. The requester then can't see the job or its findings (404) [test]. The rationale: the permission to assess comes from the client authorization, not from an individual analyst, and re-checking a person's current membership would make execution depend on staffing changes rather than on the authorization.

Admins who want to stop such work cancel the queued job; the removal dialog says so. Auto-cancelling a removed member's queued jobs is a possible future option, if you prefer that policy.

## 8. Test results [exec]

Engine identity: `current_database()` = **`vapt360_test`** via `tests/db_guard`. It was at `f4a1c9e7b2d6` before the first run and at **`a9c3e1f7d2b4`** afterwards.

| Check | Result |
|---|---|
| `tests/test_project_membership.py` (new) | **16 passed** |
| **Full backend suite** | **1,063 passed, 0 failed, 0 skipped** (Day 28 hardening: 1,047; +16) |
| Migration round-trip (`test_finding_models`, down to `a3c368f65aad` and back through `a9c3e1f7d2b4`) | passed |
| `alembic check` (test DB) | No new upgrade operations detected |
| `compileall`, `pip check` | OK |
| Frontend `npm test` | **260 passed** (+7) |
| `tsc -b --noEmit`, `npm run lint`, `npm run build`, `npm ls` | exit 0 ×4 |

**New backend tests by area:**
- **Non-members:** 404 on 24 read routes and 8 write routes of project A; no data leakage.
- **Lists:** unfiltered findings and summary hidden; project switcher and client lists filtered.
- **Cross-project substitution.**
- **Members:** analyst member full access; viewer member read-only; analyst with viewer membership read-only; admin reaches all.
- **Membership management:** add, change role and remove, each taking effect immediately and audited; validation (duplicate, admin, elevation, unknown user or project, bad role, extra fields); only admins manage; DB uniqueness and role CHECK.
- **Deletion:** user deletion cascades.
- **Backfill:** the exact migration SQL reproduces every non-admin × project pair at global role, without admins, idempotent.
- **Rollback switch.**
- **Worker:** still runs after the requester's membership is removed.

**Existing tests adapted to the new rule** (behaviour change, not weakened):
- `test_clients`, `test_projects`: invisible before membership, visible after; other clients hidden.
- E2E setup: the admin assigns the team via the new API.
- Migration head pin updated.
- Shared fixture users are explicitly members of the shared fixture projects (mirroring the backfill). Projects created over the API get no automatic members.

## 9. Migration details and approval requirements

| Item | Value |
|---|---|
| File | `backend/alembic/versions/2026_11_16_0900-a9c3e1f7d2b4_project_members.py` |
| Revision | `a9c3e1f7d2b4`, down_revision `f4a1c9e7b2d6` |
| Tables affected | **New** `project_members` only. No existing table altered |
| Constraints / indexes | PK; FKs (CASCADE, CASCADE, SET NULL); `uq_project_members_project_id (project_id, user_id)`; CHECKs `ck_project_members_role_values`, `ck_project_members_origin_values`; indexes on `project_id`, `user_id` |
| Backfill | `INSERT … SELECT gen_random_uuid(), p.id, u.id, u.role, 'backfill', NULL, now(), now() FROM projects p CROSS JOIN users u WHERE u.role IN ('analyst','viewer') ON CONFLICT (project_id, user_id) DO NOTHING` |
| Why this backfill | Before isolation, every non-admin could already read every project, so granting each one membership at **their current global role** adds no privilege. Admins need none. Inactive users are included so that reactivation restores exactly their former access, and they still can't sign in while inactive |
| Effect on existing users | **None at deploy time.** Access shrinks only as admins remove `origin='backfill'` memberships. **New** users and projects after the migration start with **no** membership (secure default) |
| Rollback | (1) Instant: `PROJECT_ISOLATION_ENABLED=false`. (2) Schema: `alembic downgrade f4a1c9e7b2d6` drops the table; no other data affected |
| Development DB | **Not connected; not migrated.** Last observed (read-only, Day 24) at `c41f7b92d5e8`. Pending there in order: `d7e2a9c4b1f3` (Day 23), `e8f3b0d5c2a4` (Day 23 seed), `f4a1c9e7b2d6` (Day 24 comments), `a9c3e1f7d2b4` (this) |
| Exact command (operator, after approval) | `cd D:\SecureRoot-VAPT360\backend` then `venv\Scripts\python.exe -m alembic upgrade head`, then verify with `venv\Scripts\python.exe -m alembic current` (expect `a9c3e1f7d2b4 (head)`) and `venv\Scripts\python.exe -m alembic check` |
| Post-migration verification | Sign in as an analyst and as a viewer; confirm the switcher shows the expected projects; open a project's Members panel as admin; prune `backfill` grants that aren't needed; confirm a removed member gets "not found" |

## 10. Security limitations

1. **Backfill is broad by design.** It preserves today's over-sharing until admins prune. It is not least privilege on day one. The alternative (no backfill, explicit assignment) is available on request.
2. **Admins see everything.** There is no per-client admin scoping.
3. **Viewers' global limits are unchanged.** They still cannot browse projects in the UI (the switcher stays disabled for viewers) and see only member projects' findings. Changing that is a separate product decision.
4. **Removing a member does not cancel their queued jobs** (§7).
5. **Audit events stay admin-only and are not membership-filtered**; admins see all.
6. **Rate limiting** remains per process (Day 28 hardening report).
7. **Isolation is not operational in development** until the migration is applied there.

## 11. Files

**Backend, new:**
- `app/models/project_member.py`
- `app/services/access_service.py`, `app/services/membership_service.py`
- `app/api/access.py`, `app/api/routes/members.py`
- `app/schemas/project_member.py`
- the migration
- `tests/test_project_membership.py`

**Backend, modified:**
- `app/models/__init__.py`, `app/api/__init__.py`, `app/core/config.py`
- routes: `clients`, `projects`, `assets`, `authorizations`, `scope`, `specifications`, `scan_jobs`, `findings`, `reports`
- `app/services/client_service.py`, `project_service.py`, `scan_history_service.py`
- tests: `conftest.py`, `test_clients.py`, `test_projects.py`, `test_e2e_workflow.py`, `test_finding_models.py`

**Frontend, new:** `components/projects/ProjectMembersPanel.tsx`, `services/projectMembers.ts`, `utils/membership.ts`, `utils/membership.test.ts`

**Frontend, modified:** `pages/Projects.tsx`
