# Security controls

Status as of 2026-11-25. This document describes the security controls of
SecureRoot VAPT360 as they are implemented in the source tree, and states
where the development configuration differs from what production needs.
Organisation isolation, the role matrix and the row-level-security (RLS)
policy list are in [multi-tenancy.md](multi-tenancy.md) and are not repeated
here. Open items are collected in [known-limitations.md](known-limitations.md).
The optional SBOM Management module (upload limits, hardened XML parsing,
parser limits, duplicate detection, its RLS policies and audit events) is
covered in [sbom-management.md](sbom-management.md), section 6. The Phase 2A
vulnerability analysis module (`sbom-vulnerabilities`, off by default: tenant
RLS on its three tables, bounded executor, rate limit, fixed error codes,
plain-text source data, http(s)-only reference links, no finding changes) is
covered in [vulnerability-intelligence.md](vulnerability-intelligence.md),
section 9. It is verified on disposable PostgreSQL databases (2026-12-01); its
migrations are not applied to `vapt360` or `vapt360_test`; its browser UI is
verified by mocked and real-browser tests (vulnerability-intelligence.md,
section 9.7). The Phase 2B VEX module (`sbom-vex`, off by default: tenant
RLS on its five tables, no DELETE on documents, statements, decisions or the
append-only decision history, worker without access, exact-identity
correlation only, no URL fetching, provenance always unverified, imported
statements advisory: only an analyst decision is ever the effective status,
fixed error codes, plain-text rendering) is covered in [vex.md](vex.md),
sections 5 and 9. It is
verified on a disposable PostgreSQL database (2026-12-02); migration
`a4c6e8f0b2d1` is not applied to `vapt360` or `vapt360_test`.

The Phase 2 completion (2026-12-03, same modules, migration `b6d8f0a2c4e6`, not applied to `vapt360` or
`vapt360_test`) adds: promotion to Finding Management only by analysts/admins with project write access, through the
existing finding ingestion (no second finding system), serialised by the project row lock and a unique constraint;
the link table `sbom_finding_links` under tenant RLS with the worker denied; imported VEX statements never change a
finding (analyst decisions only produce a suggestion that a user applies through the audited status workflow);
KEV/EPSS imports by the operator CLI with the catalogue's target safety (no application network access); advisory
references rendered as links only for https URLs on an allow-listed advisory host (never fetched by the server);
bound SQL parameters for the analysis abandonment interval; asynchronous VEX imports bounded per API process.
Details: [phase2-completion.md](phase2-completion.md).

## 1. Authentication

### 1.1 Password hashing

* Argon2id through `argon2-cffi` with its default `PasswordHasher()`
  (`backend/app/core/security.py`). The comment there records the defaults
  as time_cost=3, memory_cost=64 MiB, parallelism=4, 16-byte salt, 32-byte
  hash. The parameters are not set explicitly in code, so they follow the
  installed library version.
* `password_needs_rehash()` reports hashes made with weaker parameters.
* Login against an unknown e-mail verifies a dummy hash
  (`DUMMY_PASSWORD_HASH`), so response timing does not reveal whether the
  account exists.

### 1.2 Password policy

Defined in `backend/app/schemas/auth.py` and reused by every path that sets a
password: public registration, `POST /api/v1/auth/change-password`,
`POST /api/v1/auth/invitations/accept`, `POST /api/v1/auth/password-reset/confirm`
(`backend/app/schemas/organization.py`) and the operator CLI (`app/cli.py`).

| Rule | Value |
| --- | --- |
| Minimum length | 12 (`PASSWORD_MIN_LENGTH`) |
| Maximum length | 128 (`PASSWORD_MAX_LENGTH`) |
| Leading or trailing whitespace | refused |
| Only lowercase letters | refused |

There is no breached-password check and no password expiry.

### 1.3 Access tokens (JWT)

* Signed with `JWT_SECRET_KEY` using `JWT_ALGORITHM` (default `HS256`;
  `HS384` and `HS512` are the only other accepted values). Decoding accepts
  only the configured algorithm, never the one named in the token.
* Claims: `sub` (user id), `type` = `access`, `iat`, `exp`, `pwd` and `jti`
  (32 hex characters). `sub`, `exp`, `iat` and `type` are required on decode.
* Lifetime: `ACCESS_TOKEN_EXPIRE_MINUTES`, default 15, allowed 1 to 1440.
* `pwd` is the password version: microseconds since the epoch of
  `users.password_changed_at` (0 if never changed). A token issued before the
  latest password change is refused.
* On every request `app/api/deps.py::get_current_user` reloads the user and
  refuses the token (401) if the user is missing or inactive, the `jti` is on
  the deny-list, or `pwd` does not match. If the user's organisation is
  suspended the response is 403. Role changes and deactivation therefore take
  effect on the next request, not at token expiry.
* The frontend keeps the access token in memory only (stated on the Settings
  page and in `docs/phase1-completion-report.md` §12).

### 1.4 Revocation

* `POST /api/v1/auth/logout` adds the token's `jti` to `revoked_access_tokens`
  and revokes the refresh-token family of the presented cookie.
* Deactivating a user, changing a password, confirming a password reset and
  suspending an organisation revoke the affected refresh tokens. A password
  change or reset also invalidates every access token through the `pwd` claim.
* No job deletes expired rows from `revoked_access_tokens` or
  `refresh_tokens` (the model says they "can be purged"; no code does it).

### 1.5 Refresh tokens and cookies

* Issued at login, 32 random bytes, stored only as a SHA-256 hash
  (`app/services/identity_service.py`). Lifetime `REFRESH_TOKEN_TTL_DAYS`,
  default 7, allowed 1 to 90.
* Cookie `REFRESH_COOKIE_NAME` (default `vapt360_refresh`): `HttpOnly`,
  `SameSite=Strict`, `Path=/api/v1/auth`. `Secure` is set whenever
  `APP_ENV` is not `development` (`app/api/routes/auth.py`).
* Every `POST /api/v1/auth/refresh` rotates the token. Presenting an already
  rotated or revoked token revokes the whole family (reuse detection) and
  returns 401.
* CSRF: `/auth/refresh` requires the header `X-VAPT360-Request: 1`; without it
  the response is 403. `SameSite=Strict` plus this custom header, which a
  cross-site form cannot send and CORS refuses from foreign origins, is the
  CSRF protection for the cookie.
* CORS (`app/main.py`): origins from `CORS_ORIGINS` (comma-separated, default
  `http://localhost:5173,http://127.0.0.1:5173`), credentials allowed,
  methods GET/POST/PUT/PATCH/DELETE/OPTIONS, request headers `Content-Type`,
  `Authorization`, `X-VAPT360-Request`.

### 1.6 One-time links

Invitation and password-reset tokens are 32 random bytes, stored as SHA-256
hashes, single use and time-limited (`INVITATION_TTL_HOURS` default 72,
`PASSWORD_RESET_TTL_MINUTES` default 30). Tokens are sent in request bodies
(`/auth/invitations/preview`, `/auth/invitations/accept`,
`/auth/password-reset/confirm`), and are never written to audit metadata.
`POST /auth/password-reset/request` returns the same 202 answer whether or not
the account exists.

### 1.7 Account creation: invitation-only (2026-11-26)

Public self-registration was **removed**. `POST /api/v1/auth/register` always
returns 403 ("Accounts are created by invitation…") and never creates an
account; it gives the same answer for known and unknown e-mail addresses.
`GET /api/v1/auth/registration` always reports `{"enabled": false}`. The old
`ALLOW_PUBLIC_REGISTRATION` setting no longer exists; a leftover `.env` entry
is ignored and cannot reopen registration.

Accounts are created only by:

| Path | Organisation | Audit event |
| --- | --- | --- |
| Invitation acceptance | the invitation's organisation | `user.created` (`created_via=invitation`, inviter id) and `invitation.accepted` |
| `python -m app.cli create-admin --organization <slug>` | the named organisation (required) | `user.created` (`created_via=cli`) |
| `python -m app.cli create-super-admin` | none (platform) | `user.created` (`created_via=cli`), platform event |

There is **no fallback** to the internal SecureRoot organisation: an
organisation account without an explicit organisation is refused
(`auth_service.OrganizationRequired`). Audit events never contain passwords,
hashes or tokens.

### 1.8 Invitation privacy across organisations (2026-11-26)

An Organisation Admin is never told that an address belongs to **another**
organisation: that invitation is created and answered exactly as for a new
address (it cannot be accepted, because the address already has an account).
Only an account in the admin's own organisation is reported ("This person
already has an account in your organisation"). The Super Admin, who operates
the platform, still gets the explicit message. Tenants see an invitation sent
by the platform as "SecureRoot platform", never the operator's name or e-mail.

### 1.9 Role safety (2026-11-26)

* Only Organisation Admins change roles or account status, in their own
  organisation only (others: 404). Analysts and Viewers get 403.
* Making someone an Organisation Admin (by invitation or by promotion) needs an
  explicit confirmation (`confirm_admin: true`; the UI asks first).
* The last active Organisation Admin can never be demoted or deactivated, and
  nobody can demote or deactivate themselves.
* Project access chosen at invitation time is validated against the inviting
  organisation and the invited role, and takes effect only when the
  invitation is accepted.

## 2. Rate limits

In-process sliding windows (`backend/app/core/rate_limit.py`), switched by
`RATE_LIMIT_ENABLED` (default `true`). A refused request gets 429 with
`Retry-After`.

| Name (bucket) | Limit | Window | Keyed by |
| --- | --- | --- | --- |
| `login-failures` | 5 failures | 15 min | client IP + SHA-256 of the e-mail |
| `login-ip` | 30 attempts | 5 min | client IP |
| `register-ip` | 5 | 60 min | client IP |
| `scan-job-create` | 30 (includes reruns) | 10 min | user |
| `report-pdf` | 6 | 5 min | user |
| `comment-create` | 30 | 1 min | user |
| `password-change` | 5 | 15 min | user |
| `mobile-upload` | 10 | 10 min | user |
| `report-import` | 10 | 10 min | user |
| `password-reset` | 5 (requests and confirmations) | 15 min | client IP |
| `invite-accept` | 10 (previews and acceptances) | 15 min | client IP |
| `invite-create` | 30 | 60 min | administrator |
| `token-refresh` | 60 | 5 min | client IP |

Limitations: counters live in each API process, so several processes
multiply the effective limit; the client IP is the direct peer and
`X-Forwarded-For` is not trusted, so behind a reverse proxy every client
would share one key until proxy handling is added.

## 3. Authorization

Three layers, each enforced independently:

1. **Route guards** (`backend/app/api/deps.py`): `require_admin`
   (Organisation Admin only; Super Admin is deliberately excluded),
   `require_super_admin`, `require_analyst_or_admin`, and
   `get_current_user` for any signed-in user.
2. **Service checks** (`backend/app/services/access_service.py`): the
   organisation boundary first, then project membership. Organisation Admins
   reach every project of their organisation; analysts and viewers only
   projects they are members of, at the lower of their account role and
   project role. Anything outside the caller's scope returns **404**, the same
   as a non-existent id, so existence is not disclosed; a member whose role is
   too low gets 403.
3. **PostgreSQL RLS** underneath (section 4).

The scan worker does not use `access_service`; it re-validates the job's
client authorization and scope approval before execution (section 7).

## 4. Row-level security (runtime design)

Policy details: [multi-tenancy.md §3](multi-tenancy.md#3-database-row-level-security).
The runtime mechanism (`backend/app/db/rls.py`):

* An SQLAlchemy `after_begin` hook runs at the start of **every**
  transaction: `SET LOCAL ROLE <DB_SESSION_ROLE>`, then
  `set_config('app.org_id', …, true)` and `set_config('app.scope', …, true)`.
  All settings are transaction-local, so a pooled connection cannot carry one
  request's context into another. (multi-tenancy.md calls the first setting
  `app.current_org`; the code and migration `c3f9a7d2e5b8` use `app.org_id`.)
* Scopes: `auth` (until the user is known), `tenant`, `platform` (Super
  Admin), `worker` (worker queue phase), `none`.
* When `DB_SESSION_ROLE` is empty, no role switch or context SQL is sent and
  the connecting role (the table owner) bypasses RLS; only layers 1 and 2
  apply.
* The operator CLI (`python -m app.cli …`) clears `DB_SESSION_ROLE` and always
  runs as the owner, because bootstrap and retention act across organisations.

### Database roles

Created by migration `c3f9a7d2e5b8`, adjusted by `f9b2d6e4a8c3`:

| Role | Login | Superuser | BYPASSRLS | Used by |
| --- | --- | --- | --- | --- |
| `vapt360_app` | NOLOGIN | no | no | API (`DB_SESSION_ROLE=vapt360_app`) |
| `vapt360_worker` | NOLOGIN | no | no (removed by `f9b2d6e4a8c3`) | scan worker (`DB_SESSION_ROLE=vapt360_worker`) |

Both are also created NOCREATEDB and NOCREATEROLE. Because they are NOLOGIN,
a separate login role must be a member of them and switch with
`SET LOCAL ROLE`.

**Least privilege (Task 8, migration `f1b3d5e7a9c2`, 2026-11-26).**

* `vapt360_worker` keeps only what the worker code uses: SELECT/UPDATE on
  `scan_jobs` and `projects` (the project row lock needs UPDATE); SELECT on
  `assets`, `authorizations`, `scope_entries`, `scope_approvals`,
  `scan_profiles`, `api_specifications`, `mobile_artifacts`;
  SELECT/INSERT/UPDATE on `findings`; SELECT/INSERT on `finding_occurrences`,
  `finding_status_changes` and `audit_events`; full DML on `worker_instances`.
  It has **no** privilege on `users`, `invitations`,
  `invitation_project_grants`, `refresh_tokens`, `password_reset_tokens`,
  `revoked_access_tokens`, `organizations`, `clients`, `project_members`,
  `reports` or `finding_comments`, even with a forged scope. The full worker
  pipeline is tested under this role
  (`tests/test_database_least_privilege.py`).
* New tables no longer grant DML to the worker by default; a migration must
  grant worker access explicitly.
* `platform_org_stats()` answers only in the platform scope (scope `platform`,
  no organisation), like `platform_user_projects()`.
* PUBLIC has no CONNECT or TEMPORARY on the database.
* Still open (production): the runtime logins are the superuser owner (see
  known limitations T1/H1). Until a dedicated non-superuser login is used,
  RLS and these grants protect against application bugs, not against a
  compromised process that can run arbitrary SQL.

## 5. Audit logging

* Single write path: `app/services/audit_service.py::record`, which redacts
  metadata values and the detail text before insert.
* Each row (`app/models/audit_event.py`) records: `occurred_at`, `event_type`
  (dotted, e.g. `user.updated`, `scan_job.claimed`), `actor_type`
  (user/worker/system), `actor_id`, `worker_id`, `organization_id` (NULL only
  for platform events), `project_id`, `scan_job_id`, `asset_id`, `outcome`
  (success/failure/denied), `detail`, and `metadata` (JSONB).
* Append-only in the database (migration `b6e2f8a4c1d7`): trigger
  `trg_audit_events_immutable` rejects UPDATE and DELETE, and
  `trg_audit_events_no_truncate` rejects TRUNCATE. The only permitted update
  is the `ON DELETE SET NULL` of `asset_id`. Foreign keys to users, projects,
  scan jobs and organisations are `RESTRICT`.
* `vapt360_app` and `vapt360_worker` have UPDATE, DELETE and TRUNCATE revoked
  on `audit_events`.
* Maintenance escape: both triggers let a **superuser** session that sets
  `app.audit_maintenance = 'on'` through (used for test clean-up). A
  superuser can also disable triggers. While the application login is a
  superuser (section 9), the audit log is append-only against the
  application roles, not against someone holding that login.
* Viewing: Organisation Admins via `GET /api/v1/audit-events` (Audit
  Activity page); Super Admin via `GET /api/v1/platform/audit-events`
  (platform-level events only).

## 6. Secrets handling

* `JWT_SECRET_KEY` is read from the environment (`backend/app/core/config.py`)
  and validated: at least 32 characters, at least 10 distinct characters, and
  none of the placeholder markers `change`, `example`, `secret`,
  `placeholder`, `replace`. The API refuses to start without it
  (`app/main.py`). The worker runs without it.
* `ZAP_API_KEY` and `MOBSF_API_KEY` can be supplied as files
  (`ZAP_API_KEY_FILE`, `MOBSF_API_KEY_FILE`, used when the plain variable is
  unset). Both keys must be at least 32 characters and free of the
  placeholder markers. Compose mounts them as Docker secrets.
* The SMTP password is read only from `SMTP_PASSWORD_FILE`, never from an
  environment value (`app/services/email_service.py`). A failed delivery logs
  the recipient's domain and the exception type only.
* Settings validation errors do not echo values (`hide_input_in_errors=True`).
* `infra/offline-refresh/verify_worker_image.py` fails a worker image whose
  configured environment contains secret-looking variables (markers `KEY=`,
  `SECRET`, `PASSWORD`, `TOKEN`, `CREDENTIAL`, except `*_FILE` names).
* `backend/.env` holds local secrets and is excluded from git.
* Not in place: a secret store, key rotation procedure for `JWT_SECRET_KEY`,
  or encryption of secrets at rest (Phase 2).

## 7. Scanner safety

* **Authorization before execution.** A scan job is queued against a client
  authorization and a scope approval. The worker re-validates both before
  running (`app/workers/scan_worker.py::_revalidate`) and fails the job if the
  asset left the project, the authorization is no longer valid, or the
  authorization or approval revision changed since queueing.
* **Executable allowlist.** `SCANNER_EXECUTABLES` (`name=/abs/path;…`) is
  empty by default, so no executable can start. Paths are never taken from API
  callers (`app/workers/execution.py`).
* **Egress proxy.** HTTP scanners use `SCANNER_EGRESS_PROXY_URL`; when unset,
  the proxy-dependent adapter reports `adapter_unavailable` and nothing runs.
  The Squid configuration (`infra/egress-proxy/squid.conf`) denies loopback,
  RFC 1918, link-local, CGNAT, documentation, multicast and reserved ranges
  and local DNS suffixes, except the lab range on port 80.
* **Private targets off by default.** `ZAP_ALLOW_PRIVATE_TARGETS` and
  `SCANNER_ALLOW_PRIVATE_TARGETS` default to `false`; `SCANNER_LAB_NETWORKS`
  is empty. These are operator settings and cannot be set through the API or
  a scan profile. Loopback, link-local, multicast and unspecified space can
  never be listed as lab networks (`app/core/netpolicy.py`).
* **Lab isolation.** Compose places the lab targets on a dedicated
  `scanner_lab` network; the worker joins only internal networks.
* **No external targets.** All live scanner verification (2026-11-23) used
  the synthetic lab targets only. No scan of an external system has been run
  or authorised.
* Worker resource limits, lease and duration ceilings: see
  `docs/worker-operational-readiness.md`.

## 8. Transport and hosting

Development serves the API on `127.0.0.1:8000` and the Vite dev server on
`127.0.0.1:5173` over plain HTTP. There is no TLS, reverse proxy or security
headers configuration in this repository. These are Phase 2 items.

## 9. Development configuration vs production requirements

| Area | Development (current) | Production requirement |
| --- | --- | --- |
| Database login | A PostgreSQL superuser that owns the tables and switches to `vapt360_app` / `vapt360_worker` with `SET LOCAL ROLE` per transaction. | A dedicated non-superuser login that owns nothing and is only a member of the restricted role it needs. |
| Raw connections | Three runtime paths open connections outside the session hook and therefore run as the login, not the restricted role: `GET /health/db` (`SELECT 1`, `app/main.py`), and the ZAP and MobSF advisory-lock connections (`app/scanners/web/zap_baseline.py`, `app/scanners/mobile/mobsf.py`, `pg_try_advisory_lock` / `pg_advisory_unlock`). None of them reads or writes a table. | With a non-superuser login these connections lose owner privileges automatically. Review any new raw connection. |
| FORCE ROW LEVEL SECURITY | Not set. The owner is the superuser login, which bypasses RLS regardless. | After the login change, consider `ALTER TABLE … FORCE ROW LEVEL SECURITY` on tenant tables so the owner is also subject to policies. |
| Audit maintenance escape | Available to the superuser login (section 5). | Not available once the login is not a superuser. |
| `APP_ENV` | `development`: refresh cookie without `Secure`; invitation and reset links returned in the API response when SMTP is unset. | `production`: `Secure` cookie; invitations refused (409) and reset e-mails not sent without SMTP. |
| Hosts | App must be opened at `127.0.0.1:5173` while the API is at `127.0.0.1:8000`; `localhost` is a different site for the `SameSite=Strict` cookie. | One public origin behind TLS; `CORS_ORIGINS` and `PUBLIC_APP_URL` set to it. |
| TLS, reverse proxy | None. | Phase 2. Rate-limit IP handling must then trust the proxy's forwarded address explicitly. |
| SMTP | Not configured. | Phase 2 / owner: configure `SMTP_HOST` and `SMTP_PASSWORD_FILE`. |
| Secret storage | `backend/.env` and local secret files. | Phase 2: secret manager or orchestrator secrets. |
| Backups | Manual `pg_dump` files under `D:\VAPT360-db-backups`. | Phase 2: scheduled, tested backups. |
| Monitoring | Worker heartbeat registry and `/health`, `/health/db`; no alerting. | Phase 2. |
| Dependencies | `npm install` reports moderate advisories (recharts and its transitive dependencies); not reviewed. | Review or upgrade before production. |
