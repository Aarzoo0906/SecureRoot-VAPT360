# Multi-tenancy, roles and identity (Phase 1, 2026-11-23)

This document describes how SecureRoot VAPT360 separates customer
organisations, what each role may do, and how the database enforces the same
boundary as the API.

## 1. Organisations

* Table `organizations` (`id`, `name`, `slug`, `status` active/suspended,
  branding fields). Migration `b6e2f8a4c1d7` created it and a **default
  organisation** (`slug = secureroot`, id `5ec00700-0000-4000-8000-000000000001`)
  and back-filled every existing row into it. No data was deleted.
* `organization_id` is a direct column on `users`, `clients`, `projects`,
  `audit_events` and `reports`. Every other tenant table (assets,
  authorizations, scope entries and approvals, scan jobs, findings, finding
  occurrences, comments, status changes, API specifications, mobile
  artifacts, project members) inherits the organisation through its project.
* A project's organisation always equals its client's: composite foreign key
  `(client_id, organization_id) → clients(id, organization_id)`. The
  `before_flush` hook in `app/db/tenancy.py` fills it in automatically.
* `users.organization_id` is NULL only for `super_admin`
  (`CHECK ck_users_org_matches_role`).
* Client names and project codes are unique **per organisation**.
* Suspending an organisation blocks sign-in and returns 403 on every
  authenticated request for its users.

## 2. Roles

| Role (`users.role`) | Display name | Scope |
| --- | --- | --- |
| `super_admin` | Super Admin | The platform. No organisation, **no tenant data**. |
| `admin` | Organisation Admin | One organisation, all of its projects. |
| `analyst` | Security Analyst | Projects of their organisation they are a member of. |
| `viewer` | Viewer | Read-only on projects they are a member of. |

### Role matrix

| Capability | Super Admin | Org Admin | Analyst | Viewer |
| --- | :-: | :-: | :-: | :-: |
| Create / suspend organisations | ✔ | – | – | – |
| Platform overview (counts only), platform audit | ✔ | – | – | – |
| Invite the first Org Admin of an organisation | ✔ | – | – | – |
| List users across organisations; activate or deactivate Org Admin accounts | ✔ | – | – | – |
| See which projects a user can access (user-to-project overview) | ✔ (any tenant user; no project names or codes) | ✔ (own organisation, with names and codes) | – | – |
| Read clients, projects, assets, authorizations, scope, scan jobs, scan profiles, specifications, APK metadata | – | ✔ (all own-org) | ✔ (member) | ✔ (member) |
| Read findings, finding history and comments, dashboard, search, notifications | – | ✔ (all own-org) | ✔ (member) | ✔ (member) |
| Create / edit clients and projects | – | ✔ | – | – |
| Manage project members | – | ✔ | – | – |
| Register assets, authorizations, scope | – | ✔ | ✔ (write member) | – |
| Approve scope | – | ✔ | per existing rules | – |
| Queue / cancel scans | – | ✔ | ✔ (write member) | – |
| Triage findings, bulk status, comments | – | ✔ | ✔ (write member) | – |
| Generate reports | – | ✔ | ✔ | – |
| List / download project reports | – | ✔ | ✔ (member) | ✔ (member) |
| Organisation report history | – | ✔ | – | – |
| Invite users, activate / deactivate, change roles | – | ✔ (own org) | – | – |
| Organisation audit log | – | ✔ | – | – |
| Worker detail list | ✔ | – | – | – |

**Viewer scope (Task 4, 2026-11-25).** A Viewer reads every project-level
resource of the projects they are a **member** of, and writes nothing. That
covers:

* projects and their clients, assets, authorizations, scope and approvals;
* scan profiles, scan jobs and comparisons;
* specifications and APK metadata;
* findings, history, occurrences and comments;
* dashboard figures, search and notifications;
* report history and downloads.

How it is enforced:

* Read routes use the guard `require_tenant_member` (Organisation Admin,
  Analyst or Viewer). What a caller may read is then decided by
  `access_service`: organisation first, then project membership.
* Unassigned projects of the same organisation, and anything of another
  organisation, return 404. A Viewer never gets organisation-wide reads.
* Write routes keep `require_analyst_or_admin` or `require_admin` and return
  403 to Viewers.
* A project membership never raises the account role: a Viewer account with
  an `analyst` membership is still read-only.

Tests: `tests/test_viewer_read_only.py`, plus the updated viewer cases in
`test_day28_security.py`, `test_project_membership.py`,
`test_search_notifications_authz.py` and `test_dashboard_*.py`.

**One organisation per user.** `users.email` is unique across the platform,
so one person cannot belong to two organisations.

Resources in another organisation always return **404** (never 403), so their
existence is not disclosed. Implementation: `app/services/access_service.py`
(organisation check first, then membership), `app/api/deps.py`
(`require_admin` excludes super admin, `require_super_admin`).

## 3. Database row-level security

Migration `c3f9a7d2e5b8` adds defence in depth below the API:

* Roles `vapt360_app` (NOBYPASSRLS) and `vapt360_worker` (BYPASSRLS, the
  scanner worker processes every organisation's queue), both NOLOGIN.
* Functions `app_current_org()` and `app_current_scope()` read the
  transaction-local settings `app.org_id` and `app.scope`
  (`auth`, `tenant`, `platform` or `none`).
* A `tenant_isolation` policy on every tenant table (see `POLICIES` in the
  migration). `platform_org_stats()` is a `SECURITY DEFINER` function that
  returns counts only, so the super admin never reads tenant rows.
* `app/db/rls.py` runs `SET LOCAL ROLE <DB_SESSION_ROLE>` and the two
  `set_config(..., true)` calls at the start of **every transaction**, so a
  pooled connection can never carry one tenant's context into another
  request. `get_db` starts in `auth` scope; `get_current_user` switches to
  `tenant` or `platform`.

**Activation.** `DB_SESSION_ROLE` defaults to empty, in which case the API
connects as the table owner and the policies are bypassed (the API checks
still apply). Set `DB_SESSION_ROLE=vapt360_app` for the API and
`DB_SESSION_ROLE=vapt360_worker` for the worker to enforce them. The
connecting login must be a member of those roles. `tests/test_rls.py` proves
the policies with the app role.

**Enforced since Approval 2 (2026-11-23).** The development API runs with
`DB_SESSION_ROLE=vapt360_app` (`backend/.env`); the worker's Compose
environment sets `DB_SESSION_ROLE=vapt360_worker`. Without a session role,
`app/db/rls.py` sends no context SQL at all (the owner bypasses RLS anyway).
The operator CLI (`python -m app.cli ...`) always connects as the owner,
whatever `.env` says: bootstrap and retention act across organisations.

**Worker under RLS** (migration `f9b2d6e4a8c3`). `vapt360_worker` no longer
has BYPASSRLS. The worker works in two phases:

* *Queue scope* (`app.scope = 'worker'`, policies granted **to
  `vapt360_worker` only**): `SELECT`/`UPDATE` on `scan_jobs` of every
  organisation (claim with `SKIP LOCKED`, lease renewal, cancellation check,
  expired-lease recovery) and `INSERT` of platform audit events
  (`organization_id IS NULL`). Findings, assets, users, reports and every
  other tenant table are invisible.
* *Job scope*: right after a claim the worker resolves the job's
  organisation with `scan_job_organization(job)` (SECURITY DEFINER, returns
  one UUID) and switches the session to `tenant` + that organisation. All
  further work (revalidation, execution, finding ingestion, audit) runs
  under the ordinary `tenant_isolation` policies. The APK loader, which opens
  its own session, reads the job organisation from a context variable.

**Additional policies found by the live RLS run (Approval 2):**

| Migration | Policy | Why |
| --- | --- | --- |
| `a3e5c7b9d2f6` | `identity_scope_audit_insert` on `audit_events`: INSERT only, `vapt360_app` only, scope `auth` or `platform` | invitation accept / password reset (before a tenant context exists) and super admin actions write audit events that belong to an organisation |
| `b8d1f3a5c7e9` | `organizations` WITH CHECK also allows `tenant` scope for the caller's own organisation | `PATCH /organization` (Organisation Admin profile edit); status changes stay platform-only in the API |
| `c2e4a6b8d0f1` | function `platform_user_projects(user)`: SECURITY DEFINER, EXECUTE for `vapt360_app` only, answers only in the `platform` scope when an RLS context is set; returns one tenant user's membership metadata (project id, name, code, status, organisation, role, origin, assigned date), never assessment data | Task 5: the Super Admin's user-to-project overview (the `platform` scope cannot read `projects` / `project_members`) |
| `d5f7a9c1e3b2` | function `platform_user_projects(user)` dropped and recreated after the security review: answers ONLY when `app_current_scope() = 'platform'` and `app_current_org() IS NULL` (an unset or empty scope is refused); returns project id, status, organisation, membership role, origin and assigned date, **no project name or code**; owner kept, EXECUTE revoked from PUBLIC and granted to `vapt360_app` only; downgrade restores the `c2e4a6b8d0f1` definition and grants | Owner decisions 2026-11-25: strict platform scope; minimum platform visibility. The route re-asserts its authentication-established platform context with `app.db.rls.apply_platform_scope()` |
| `e6a8c0b2d4f7` | `invitations.full_name`; new table `invitation_project_grants` (organisation-scoped, RLS `tenant` scope of the same organisation only, no worker access); `users.last_login_at`; `project_members.origin` also allows `invitation` | Employee onboarding (2026-11-26): project access chosen at invitation time, applied only on acceptance; last sign-in on Team Members |
| `f1b3d5e7a9c2` | worker least privilege (only the tables and operations the worker code uses); no default DML for the worker on new tables; `platform_org_stats()` platform scope only; PUBLIC loses CONNECT/TEMP on the database | Task 8, production database security (2026-11-26) |

**Verified live** (see `docs/phase1-completion-report.md`, Approval 2): two
organisations, every route family, manipulated identifiers, 200 interleaved
pooled requests, and direct SQL under both roles on the development database.

**Known limits.** The application login is a PostgreSQL superuser that
switches role with `SET LOCAL ROLE`. A raw connection that bypasses the
session hook would run as the owner; a dedicated non-superuser login that is
only a member of `vapt360_app` / `vapt360_worker` is the production hardening
step. FORCE ROW LEVEL SECURITY is not set: the owner is that superuser, which
bypasses RLS regardless.

## 4. Identity lifecycle (migration `d4c8e1f6a2b9`)

Only SHA-256 hashes of tokens are stored.

* **Invitations**: Org Admins invite into their organisation; the Super Admin
  invites an organisation's first admin. One valid invitation per email
  (an expired one no longer blocks a new invite), expiry
  (`INVITATION_TTL_HOURS`), single use, resend rotates the token (the old link
  stops working), audited. With SMTP configured
  the link is emailed; in development without SMTP the API returns
  `dev_invite_url`; in production without SMTP it refuses (409) and nothing is
  stored.
* **Password reset**: `POST /auth/password-reset/request` always answers the
  same way (no account enumeration); confirming a reset ends all sessions.
* **Refresh tokens**: httpOnly, `SameSite=Strict` cookie `vapt360_refresh`,
  path `/api/v1/auth`. Every refresh rotates the token; reuse of a rotated
  token revokes the whole family. Refresh requires the header
  `X-VAPT360-Request: 1` (CSRF; logout instead requires the Bearer access
  token and does not check the header); CORS allows that header (fixed during the
  Approval 2 live browser run, without it a reload could not restore the
  session).
* **Logout / revocation**: access tokens carry a `jti`; logout adds it to
  `revoked_access_tokens`. Deactivating a user or changing their password
  revokes their refresh tokens.

SMTP settings: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`,
`SMTP_PASSWORD_FILE` (the password is read from a file, never an env value),
`SMTP_FROM`, `SMTP_STARTTLS`, plus `PUBLIC_APP_URL` for links.

## 5. Audit integrity

Migration `b6e2f8a4c1d7` makes `audit_events` append-only in the database:
UPDATE and DELETE are rejected by trigger `audit_events_immutable` (the only
exception is the `ON DELETE SET NULL` of `asset_id`), TRUNCATE is rejected,
and the actor / project / scan-job foreign keys are `RESTRICT`. The app and
worker roles have no UPDATE, DELETE or TRUNCATE privilege on the table.

## 6. API surface

* `/api/v1/platform/*` (super admin): `overview`, `organizations` (list,
  create, get, patch), `organizations/{id}/users`,
  `organizations/{id}/invitations`, `audit-events`.
* `/api/v1/organization/*` (own organisation): `GET` (any member), `PATCH`,
  `users`, `users/{id}`, `invitations`, `invitations/{id}/resend`, `invitations/{id}/revoke`, `reports`
  (Org Admin).
* `/api/v1/auth/*`: `login`, `refresh`, `logout`, `me`, `change-password`,
  `password-reset/request`, `password-reset/confirm`, `invitations/preview`,
  `invitations/accept`.

## 7. Tests

`tests/test_multitenancy.py` (cross-tenant access for every role across all
route families), `tests/test_rls.py` (policies under `vapt360_app`),
`tests/test_identity.py` (invitations, reset, refresh rotation, logout),
`tests/test_report_history.py`, `tests/test_finding_bulk.py`.
