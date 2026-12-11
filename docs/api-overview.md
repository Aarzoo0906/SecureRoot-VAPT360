# API overview

Every HTTP endpoint of the SecureRoot VAPT360 backend, with the role guard
that protects it. Taken from `backend/app/main.py`, `backend/app/api/__init__.py`,
`backend/app/api/deps.py`, `backend/app/api/access.py` and every file in
`backend/app/api/routes/` as of 2026-11-25. Request and response schemas are
not repeated here: use the generated OpenAPI documentation.

---

## 1. Base URL and documentation

* All application routes are mounted under **`/api/v1`** (`api_router =
  APIRouter(prefix="/api/v1")`).
* Development server (`backend/README.md`): `uvicorn app.main:app --reload
  --host 127.0.0.1 --port 8000`.
* Interactive documentation uses the FastAPI defaults (`app/main.py` does not
  change `docs_url`, `redoc_url` or `openapi_url`):
  * Swagger UI: `http://127.0.0.1:8000/docs`
  * ReDoc: `http://127.0.0.1:8000/redoc`
  * Schema: `http://127.0.0.1:8000/openapi.json`
* Outside `/api/v1` (`app/main.py`, no authentication):

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` | name, `running`, version |
| GET | `/health` | process liveness |
| GET | `/health/db` | `SELECT 1` against PostgreSQL; 503 `{"status":"unavailable","database":"disconnected"}` on failure; never echoes the URL or driver error |

---

## 2. Authentication

* **Access token.** `POST /api/v1/auth/login` returns a JWT access token
  (default lifetime 15 minutes, `ACCESS_TOKEN_EXPIRE_MINUTES`). Send it on
  every request as `Authorization: Bearer <token>`. The user is reloaded from
  the database on every request, so deactivation and role changes apply
  immediately. A token is rejected (401) when it is missing, malformed,
  expired, revoked by logout (`jti`), or issued before the user's latest
  password change.
* **Refresh cookie.** Login (and password change) also sets an httpOnly
  cookie `vapt360_refresh` (`REFRESH_COOKIE_NAME`), `SameSite=Strict`,
  `Path=/api/v1/auth`, `Secure` outside development, default lifetime 7 days.
* **`POST /api/v1/auth/refresh`** needs the header **`X-VAPT360-Request: 1`**
  (otherwise 403 "Missing request header") and the refresh cookie (otherwise
  401). It returns a new access token and rotates the cookie; reuse of an old
  refresh token ends the session family.
* **`POST /api/v1/auth/logout`** needs a valid Bearer token; it revokes that
  token and the refresh session named by the cookie, and clears the cookie.
  CORS allows `X-VAPT360-Request` and the frontend sends it, but the logout
  handler itself does not check the header (only `refresh` calls
  `_require_csrf_header`).
* A user whose organisation is not active gets 403 "Organisation is
  suspended" on login and on every authenticated request.
* Rate limits (in-process, `app/core/rate_limit.py`) apply to login,
  registration, refresh, password reset and change, invitation preview and
  accept, scan job creation and rerun, PDF generation, report import, APK
  upload and comments. Exceeding one returns 429. They can be switched off
  with `RATE_LIMIT_ENABLED` (default `true`).

---

## 3. Guards and roles

| Guard in this document | Code | Who passes |
| --- | --- | --- |
| public | no user dependency | anyone |
| signed-in | `Depends(get_current_user)` | any active user with a valid token |
| analyst_or_admin | `Depends(require_analyst_or_admin)` | `analyst`, `admin` |
| admin | `Depends(require_admin)` | `admin` = **Organisation Admin** only |
| super_admin | `Depends(require_super_admin)` | `super_admin` (platform operator) only |

Failing a role guard returns 403 "Insufficient permissions". `super_admin` is
**not** accepted by `require_admin` or `require_analyst_or_admin` and has no
access to tenant assessment data.

On top of the role guard, project-owned resources are checked with
`ensure_project` / `ensure_resource` (`app/api/access.py`,
`app/services/access_service.py`):

* the resource's project is taken from the database row, never from the
  client;
* projects of another organisation, and projects where an analyst or viewer
  has no membership, are reported as **404**, identical to a missing id;
* an Organisation Admin reaches every project of their organisation without
  membership;
* the effective project level of an analyst or viewer is the lower of the
  global role and the membership role; a member whose level is too low for a
  write gets **403** "Your project role does not allow this action".

**Viewers (Task 4, 2026-11-25).** Read routes are guarded by
`require_tenant_member` (Organisation Admin, Analyst or Viewer; shown as
**tenant member** below). The handler then applies organisation-then-membership
checks, so a Viewer reads only the projects they are a member of; anything else
returns 404. Every write route returns 403 to Viewers.

---

## 4. Error conventions

| Status | Meaning |
| --- | --- |
| 400 | invalid token or password in identity flows (reset, invitation, change-password) |
| 401 | not authenticated (missing/invalid/revoked/expired token; `WWW-Authenticate: Bearer`); wrong credentials on login; no refresh cookie |
| 403 | role guard failed; project membership level too low for the action; organisation suspended; missing `X-VAPT360-Request` on refresh; public registration disabled |
| 404 | resource does not exist **or** is outside the caller's organisation or project membership. Never 403 for these, so existence is not disclosed |
| 409 | conflict: duplicate, illegal state change (e.g. cancelling a finished job), stale `expected_status` on a finding, scan not authorized (`Scan not authorized (<reason>): ...`), profile disabled or unusable |
| 410 | stored report content expired under retention (`GET /reports/{id}/download`) |
| 411 / 413 / 415 | mobile upload without length / too large / wrong type; import with the wrong content type (415) |
| 422 | request validation (FastAPI) and service validation (`ValidationFailed`), e.g. missing reason for a closing verdict, illegal finding transition, retired module value |
| 429 | rate limit |
| 503 | scan job recorded but queue submission failed; PDF renderer unavailable |

---

## 5. Endpoints by module

Paths are relative to `/api/v1`.

### Auth (`routes/auth.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/auth/registration` | public | whether self-registration is enabled |
| POST | `/auth/register` | public | closed: always 403, invitation-only onboarding (2026-11-26); never creates an account |
| POST | `/auth/login` | public | access token + refresh cookie |
| POST | `/auth/refresh` | public (refresh cookie + `X-VAPT360-Request: 1`) | new access token, cookie rotated |
| POST | `/auth/logout` | signed-in | revoke the access token and refresh session |
| POST | `/auth/password-reset/request` | public | always 202 with the same body |
| POST | `/auth/password-reset/confirm` | public | set a new password with a reset token |
| POST | `/auth/invitations/preview` | public | show the organisation, e-mail and role of an invitation token |
| POST | `/auth/invitations/accept` | public | create the invited account |
| POST | `/auth/change-password` | signed-in | change own password; other sessions end, new token returned |
| GET | `/auth/me` | signed-in | current user |

### Users (`routes/users.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/users/me` | signed-in | current user |
| GET | `/users` | admin | users of the caller's own organisation |

### Organization (`routes/organization.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/organization` | signed-in | own organisation |
| PATCH | `/organization` | admin | update own organisation profile (status change: 403) |
| GET | `/organization/users` | admin | users of the organisation, with `last_login_at`, `invited_by_name`/`invited_by_email` ("SecureRoot platform", no e-mail, for platform invitations), `invited_at` and `project_count` (null for Organisation Admins: all projects) |
| GET | `/organization/users/{user_id}/activity` | admin | recent audit events by or about one user of the organisation; 404 for other organisations |
| GET | `/organization/users/{user_id}/projects` | admin | user-to-project overview of a user in the caller's organisation: organisation-wide access flag, project count, explicit memberships with project and effective role; 404 for other organisations |
| PATCH | `/organization/users/{user_id}` | admin | change a user of the organisation |
| GET | `/organization/invitations` | admin | list invitations, with `full_name`, inviter and `project_access` [{project_id, project_name, role}] |
| POST | `/organization/invitations` | admin | invite a user: `email`, `role`, optional `full_name`, optional `project_access` [{project_id, role: analyst/viewer}] (same organisation, never above the role; applied on acceptance), `confirm_admin: true` required for an Organisation Admin |
| POST | `/organization/invitations/{invitation_id}/resend` | admin | new link and fresh expiry for an open or expired invitation; the old link stops working; 409 accepted, revoked or undelivered (nothing changed); 429 rate limit |
| POST | `/organization/invitations/{invitation_id}/revoke` | admin | revoke an open or expired invitation |
| GET | `/organization/reports` | admin | every stored report of the organisation (filters `project_id`, `generated_from`, `generated_to`) |

### Platform (`routes/platform.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/platform/overview` | super_admin | platform counts plus `active_users`, `pending_invitations`, `recent_organizations`, `recent_activity` (administrative platform events), `daily_activity` (14 days) and `users_by_organization`; never tenant finding text |
| GET | `/platform/organizations` | super_admin | list organisations |
| POST | `/platform/organizations` | super_admin | create an organisation |
| GET | `/platform/organizations/{org_id}` | super_admin | one organisation |
| PATCH | `/platform/organizations/{org_id}` | super_admin | update an organisation (including status) |
| GET | `/platform/organizations/{org_id}/users` | super_admin | users of an organisation |
| GET | `/platform/users` | super_admin | organisation users across the platform, with organisation; filters `organization_id`, `role`, `is_active`, `search`; never lists Super Admins |
| GET | `/platform/users/{user_id}` | super_admin | user details (timestamps, inviter, invitation acceptance); 404 for unknown ids or Super Admin accounts |
| GET | `/platform/users/{user_id}/projects` | super_admin | the same overview for any tenant user, read through `platform_user_projects()` (strict platform scope; membership metadata only: `project_name` and `project_code` are always `null`; migrations `c2e4a6b8d0f1`, `d5f7a9c1e3b2`) |
| PATCH | `/platform/users/{user_id}` | super_admin | `{"is_active": bool}` for **Organisation Admin** accounts only: 403 for analysts, viewers and other Super Admins; 409 for your own account or the last active admin of an active organisation; deactivation ends sessions; audited twice |
| POST | `/platform/organizations/{org_id}/invitations` | super_admin | invite an Organisation Admin |
| GET | `/platform/invitations` | super_admin | Organisation Admin invitations across organisations (`organization_id`, `status` = open/accepted/revoked/expired); no tokens |
| POST | `/platform/invitations/{invitation_id}/resend` | super_admin | resend an Organisation Admin invitation (same rules as the organisation route) |
| POST | `/platform/invitations/{invitation_id}/revoke` | super_admin | revoke an Organisation Admin invitation |
| GET | `/platform/audit-events` | super_admin | platform audit events; optional exact `event_type` filter |

### Clients (`routes/clients.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| POST | `/clients` | admin | create a client |
| GET | `/clients` | tenant member | list visible clients |
| GET | `/clients/{client_id}` | tenant member | one client |
| PATCH | `/clients/{client_id}` | admin | update a client |
| DELETE | `/clients/{client_id}` | admin | delete a client |
| POST | `/clients/{client_id}/projects` | admin | create a project under the client (the only project-creation route) |
| GET | `/clients/{client_id}/projects` | tenant member | projects of the client |

### Projects (`routes/projects.py`, `routes/members.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/projects` | tenant member | projects the caller can access (optional `client_id`) |
| GET | `/projects/{project_id}` | tenant member | one project |
| PATCH | `/projects/{project_id}` | admin | update a project |
| DELETE | `/projects/{project_id}` | admin | delete a project |

### Members (`routes/members.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/projects/{project_id}/members` | admin | list members |
| POST | `/projects/{project_id}/members` | admin | add a member (`user_id`, `role`) |
| PATCH | `/projects/{project_id}/members/{user_id}` | admin | change a member's role |
| DELETE | `/projects/{project_id}/members/{user_id}` | admin | remove a member |

### Assets (`routes/assets.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| POST | `/projects/{project_id}/assets` | admin | register an asset |
| GET | `/projects/{project_id}/assets` | tenant member | assets of a project |
| GET | `/assets/{asset_id}` | tenant member | one asset |
| PATCH | `/assets/{asset_id}` | admin | update an asset (a target change invalidates scope approvals that include it); since the Phase 2 completion also `criticality` and `exposure` (null = unknown; audited before/after) |
| DELETE | `/assets/{asset_id}` | admin | delete an asset |

### Authorizations (`routes/authorizations.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| POST | `/projects/{project_id}/authorizations` | admin | record a written client authorization |
| GET | `/projects/{project_id}/authorizations` | tenant member | authorizations of a project |
| GET | `/authorizations/{authorization_id}` | tenant member | one authorization |
| PATCH | `/authorizations/{authorization_id}` | admin | update (invalidates the current approval) |
| POST | `/authorizations/{authorization_id}/revoke` | admin | revoke |

### Scope (`routes/scope.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| POST | `/authorizations/{authorization_id}/scope` | admin | add an include/exclude scope entry |
| GET | `/authorizations/{authorization_id}/scope` | tenant member | list scope entries |
| DELETE | `/authorizations/{authorization_id}/scope/{entry_id}` | admin | remove a scope entry |
| POST | `/authorizations/{authorization_id}/approve` | admin | approve the current scope (new approval version) |
| GET | `/authorizations/{authorization_id}/approvals` | tenant member | approval history |
| GET | `/assets/{asset_id}/authorization-status` | tenant member | whether the asset may be assessed now, and why |

### Scan profiles (`routes/scan_profiles.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/scan-profiles` | tenant member | list profiles (`module`, `include_disabled`); read-only, seeded by migration |
| GET | `/scan-profiles/{profile_id}` | tenant member | one profile |

### Scan jobs (`routes/scan_jobs.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| POST | `/projects/{project_id}/scan-jobs` | analyst_or_admin (WRITE) | queue a scan of one asset with one profile |
| GET | `/projects/{project_id}/scan-jobs` | tenant member | scan history with filters; total in `X-Total-Count` |
| GET | `/projects/{project_id}/scan-jobs/{job_id}/comparison` | tenant member | compare with `baseline_job_id` (read-only) |
| GET | `/scan-jobs/{job_id}` | tenant member | one job |
| POST | `/scan-jobs/{job_id}/rerun` | analyst_or_admin (WRITE) | queue a new job repeating a finished one |
| POST | `/scan-jobs/{job_id}/cancel` | analyst_or_admin (WRITE) | cancel queued / request cancel of running; analysts only their own jobs |

### Findings (`routes/findings.py`)

See [vulnerability-management.md](vulnerability-management.md) for rules.

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/findings/summary` | signed-in | counts by status, severity, scanner |
| GET | `/findings` | signed-in | list with filters (`project_id`, `asset_id`, `severity`, `status`, `module`, `cwe_id`, `scanner`, `search`, `sort`, `order`, `limit` <= 200, `offset`) |
| GET | `/findings/{finding_id}` | signed-in | detail with latest redacted evidence |
| GET | `/findings/{finding_id}/occurrences` | signed-in | occurrences, newest first |
| GET | `/findings/{finding_id}/history` | signed-in | status history |
| PATCH | `/findings/{finding_id}/status` | analyst_or_admin (WRITE) | change status (`reason`, `risk_accepted_until`, `expected_status`) |
| POST | `/findings/bulk-status` | analyst_or_admin (WRITE per item) | one status for up to 200 findings, per-item results |
| GET | `/findings/{finding_id}/comments` | signed-in | comments, oldest first |
| POST | `/findings/{finding_id}/comments` | analyst_or_admin (WRITE) | add a comment (append-only) |

### Specifications (`routes/specifications.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| POST | `/assets/{asset_id}/specifications/validate` | analyst_or_admin | parse and validate an OpenAPI document; nothing stored |
| POST | `/assets/{asset_id}/specifications` | analyst_or_admin | import as the next version for an `api` asset (201); `spec_url` is never fetched |
| GET | `/assets/{asset_id}/specifications` | tenant member | specification versions of an asset |
| GET | `/specifications/{specification_id}` | tenant member | one specification |
| GET | `/specifications/{specification_id}/document` | tenant member | the stored (redacted) document |
| GET | `/specifications/{specification_id}/inventory` | tenant member | operations inventory |
| POST | `/specifications/{specification_id}/archive` | admin | logical deletion with a reason |

### Mobile artifacts (`routes/mobile.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| POST | `/assets/{asset_id}/mobile-artifacts` | analyst_or_admin (WRITE) | upload an APK (raw body, `?file_name=`, `Content-Length` required) for a `mobile_application` asset |
| GET | `/assets/{asset_id}/mobile-artifacts` | tenant member | uploaded artifacts of an asset |
| GET | `/mobile-artifacts/{artifact_id}` | tenant member | one artifact (metadata) |
| DELETE | `/mobile-artifacts/{artifact_id}` | admin | delete an artifact |

### Imports (`routes/imports.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| POST | `/projects/{project_id}/assets/{asset_id}/imports/{kind}` | analyst_or_admin (WRITE) | import a report; `kind` must be `greenbone`; body is the raw XML (`application/xml` or `text/xml`, at most 10 MiB); synchronous, scope-checked; 201 |

### Reports (`routes/reports.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| POST | `/projects/{project_id}/reports/preview` | analyst_or_admin (WRITE) | what a report with these options would contain (counts only) |
| POST | `/projects/{project_id}/reports/pdf` | analyst_or_admin (WRITE) | generate, store and return a PDF |
| GET | `/projects/{project_id}/reports` | signed-in (READ) | report history of the project |
| GET | `/reports/{report_id}` | signed-in (READ) | one report record |
| GET | `/reports/{report_id}/download` | signed-in (READ) | stored PDF; 410 after retention (`REPORT_RETENTION_DAYS`, default 365) |
| GET | `/organization/reports` | admin | listed under Organization above |

### Dashboard (`routes/dashboard.py`)

All routes are authenticated through the `filters` dependency, which takes
`get_current_user` and the optional query parameters `project_id` (404 if not
visible), `date_from`, `date_to`, `module` (`web`/`api`/`mobile`/`network`),
`severity`. Viewers see the figures of their assigned projects (since Task 4).

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/dashboard/summary` | signed-in | finding counts, security score, asset and scan figures of visible projects |
| GET | `/dashboard/asset-severity` | signed-in | active findings per asset and severity (heatmap rows) |
| GET | `/dashboard/scan-activity` | signed-in | scans per day (`days` 1-180) |
| GET | `/dashboard/finding-trends` | signed-in | findings per day |
| GET | `/dashboard/projects` | signed-in | per-project overview; scan figures zero/null for viewers |
| GET | `/dashboard/top-vulnerabilities` | signed-in | active findings grouped by title, CWE and severity |
| GET | `/dashboard/scanner-health` | signed-in | registered scanners with their last run, last success and version |
| GET | `/dashboard/recent-activity` | signed-in | selected audit events of visible projects |

### Search and notifications (`routes/search.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/search` | signed-in | `q` 2-100 characters; clients, projects, assets, findings in visible projects |
| GET | `/notifications` | signed-in | last 7 days, at most 30: finished jobs and cancel requests (analyst/admin), new critical/high findings |
| GET | `/notifications/count` | signed-in | number newer than `since` |

### Workers (`routes/workers.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/workers/status` | signed-in | worker availability (`operational`, `stale`, `unavailable`) and counts; per-worker list only for super_admin |

### Audit (`routes/audit.py`)

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/audit-events` | admin | audit events of the caller's organisation (filters `project_id`, `scan_job_id`, `event_type`; `limit` <= 500); read-only, no write routes |

### Optional modules (`app/modules/`)

Mounted only when the module's feature flag is on; with every flag off these
routes do not exist.

| Method | Path | Guard | Purpose |
| --- | --- | --- | --- |
| GET | `/modules` | signed-in | enabled modules (`key`, `name`, `description`, `version`); mounted only when at least one module is enabled |
| POST | `/sbom/documents` | analyst or admin + project write | upload one SBOM (raw body, not multipart) |
| GET | `/sbom/documents`, `/sbom/documents/{id}` | tenant member + project read | document list and metadata |
| GET | `/sbom/documents/{id}/download` | tenant member + project read | original file (audited) |
| GET | `/sbom/documents/{id}/components`, `/sbom/documents/{id}/dependencies` | tenant member + project read | one document's components and relationships |
| GET | `/sbom/components`, `/sbom/components/{identity_key}`, `/sbom/components/{identity_key}/relationships` | tenant member + project read | project component inventory, component detail with occurrences, dependencies and dependents |

| GET | `/sbom/vulnerabilities`, `/sbom/vulnerabilities/{vuln_id}`, `/sbom/vulnerabilities/{vuln_id}/findings`, `/sbom/components/{identity_key}/vulnerabilities`, `/sbom/vulnerability-analyses/latest` | tenant member + project read | Phase 2A module `sbom-vulnerabilities` (needs `sbom` too): analysis results, vulnerability detail, related findings (read-only, at most 50) |
| POST | `/sbom/vulnerability-analyses` | analyst or admin + project write | start a project analysis (202; 409 one already active, 429 rate limit, 503 capacity busy) |
| GET | `/sbom/vulnerability-intelligence/status` | tenant member | catalogue counts per source; no live synchronisation |
| GET | `/sbom/vulnerabilities?…&risk_level=&exploited=&vex_state=&sort=risk` | tenant member + project read | Phase 2 completion: prioritised list (contextual risk, KEV/EPSS, analyst VEX status, linked findings); see [phase2-completion.md](phase2-completion.md) |
| GET | `/sbom/vulnerabilities/{vuln_id}/promotion`, `/sbom/findings/{finding_id}/sbom-links` | tenant member + project read | promotion eligibility; SBOM evidence of a finding with suggested (never automatic) status changes |
| POST | `/sbom/vulnerabilities/{vuln_id}/promote`, `/sbom/vulnerabilities/{vuln_id}/links`; DELETE `/sbom/finding-links/{link_id}` | analyst or admin + project write | promote a pair to Finding Management (idempotent; uncertain matches need confirmation and a reason), link to an existing finding, remove a manual link (rate limit 60 / 10 min) |
| POST | `/sbom/vex/documents`, `/sbom/vex/documents/{id}/withdraw`, `/sbom/vex/documents/{id}/correlate`, `/sbom/vex/decisions`, `/sbom/vex/decisions/{id}/reopen`; PATCH `/sbom/vex/decisions/{id}` | analyst or admin + project write | Phase 2B module `sbom-vex` (needs `sbom` and `sbom-vulnerabilities`): VEX upload (raw JSON ≤ 5 MiB; since the Phase 2 completion **202** with a queued document, processed in the background; `reimport=true` for withdrawn bytes), withdrawal, re-correlation, analyst decisions with `expected_version` |
| GET | `/sbom/vex/documents[/{id}]`, `/sbom/vex/statements[/{id}]`, `/sbom/vex/reconciliation`, `/sbom/vex/vulnerabilities/{vuln_id}`, `/sbom/vex/components/{identity_key}`, `/sbom/vex/overview`, `/sbom/vex/status`, `/sbom/vex/decisions/{id}/history` | tenant member + project read | VEX documents, statements, reconciled pairs, intelligence, decision history |

Parameters, responses and status codes: [sbom-management.md](sbom-management.md), section 5;
vulnerability analysis: [vulnerability-intelligence.md](vulnerability-intelligence.md), section 9; VEX: [vex.md](vex.md), section 8.

---

## 6. Notes

* There is no HTTP route to create, edit or delete scan profiles, to start a
  scanner directly, or to change a job's status other than cancel and
  rerun. Scanners run only in the worker (see
  [scanners-and-worker.md](scanners-and-worker.md)).
* Organisation boundaries are also enforced by PostgreSQL row-level security
  underneath the API (`DB_SESSION_ROLE=vapt360_app`, `app/db/rls.py`).
