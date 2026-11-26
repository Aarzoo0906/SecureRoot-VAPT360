# SecureRoot VAPT360 — Backend

FastAPI + SQLAlchemy 2 + Alembic on PostgreSQL 16. All commands are for
Windows PowerShell, run from the `backend/` directory with the venv active.

> **Read this first (2026-11-25).** This is a detailed reference that grew day
> by day. Sections titled "(Day N)" describe a feature as it was added, and
> "planned" or "not implemented" statements in them can be out of date. All
> five scanner adapters and Greenbone import are now implemented; cloud
> adapters were removed. Current state:
> [../docs/scanners-and-worker.md](../docs/scanners-and-worker.md),
> [../docs/multi-tenancy.md](../docs/multi-tenancy.md),
> [../docs/testing.md](../docs/testing.md) and
> [../docs/known-limitations.md](../docs/known-limitations.md).

## Layout

```
app/
├── main.py            FastAPI app, CORS, /, /health, /health/db, mounts /api/v1
├── cli.py             Operational commands (create-admin, create-super-admin, purge-retention)
├── core/
│   ├── config.py      Pydantic Settings (DB, CORS, JWT)
│   └── security.py    Argon2id hashing, JWT create/decode
├── api/
│   ├── deps.py        get_current_user, require_roles, require_admin
│   └── routes/        auth.py, users.py, clients.py, projects.py, assets.py
├── schemas/           Pydantic request/response models (no password_hash anywhere)
├── services/          auth, client, project, asset services; exceptions.py
├── db/
│   ├── base.py        DeclarativeBase, naming convention, UUID + timestamp mixins
│   └── session.py     engine, SessionLocal, get_db() dependency
└── models/            One file per table + enums.py; __init__ imports them all
alembic/               Migration environment (env.py reads DATABASE_URL from settings)
alembic/versions/      Migration scripts
alembic.ini            Alembic config (no credentials inside)
tests/                 pytest suite; every test rolls back its own transaction
```

## Environment

```powershell
Copy-Item .env.example .env
```

| Variable       | Purpose                                                      |
| -------------- | ------------------------------------------------------------ |
| `APP_ENV`      | `development`, `staging` or `production`                     |
| `DATABASE_URL` | `postgresql+psycopg://USER:PASS@127.0.0.1:PORT/DB`. Must match the root `.env` used by Docker Compose, including `POSTGRES_PORT`. |
| `CORS_ORIGINS` | Comma-separated browser origins allowed to call the API      |
| `JWT_SECRET_KEY` | **Required for the API** (not given to the worker). Random signing key, at least 32 characters. The app refuses to start with a short or placeholder value. Generate: `python -c "import secrets; print(secrets.token_hex(32))"` |
| `JWT_ALGORITHM` | `HS256` (default), `HS384` or `HS512` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Access-token lifetime, default `15` |
| `ALLOW_PUBLIC_REGISTRATION` | **`false` by default.** Registration returns 403 unless this is explicitly `true`. Bootstrap the first admin with the CLI. |
| `TEST_DATABASE_URL` | Optional. Separate database for pytest; migrated automatically. See Testing. |
| `QUEUE_BACKEND` | `database` (default and only available value). See Scan profiles and scan jobs. |
| `SCANNER_EXECUTABLES` | Allowlist `name=/abs/path;...` for the worker's process runner. Empty by default: nothing can be started. |
| `WORKER_*`, `EXECUTION_*` | Worker lease, polling and execution limits. See Worker, safe execution and audit. |

`.env` is git-ignored. Settings are loaded once per process by
`app.core.config.get_settings()`; a plain `postgresql://` URL is upgraded to
the psycopg 3 driver automatically.

## Install and run

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Endpoints: `GET /` (banner), `GET /health` (process liveness, no DB),
`GET /health/db` (runs `SELECT 1`; returns 503 if PostgreSQL is unreachable,
never exposes the URL or driver error). Swagger UI at `/docs`.

## Authentication

Stateless bearer tokens. Passwords are hashed with **Argon2id** (argon2-cffi
defaults: 64 MiB, 3 iterations, 4 lanes); only `users.password_hash` is ever
stored and no schema exposes it. Access tokens are **HS256 JWTs** signed with
`JWT_SECRET_KEY`, 15-minute lifetime, claims `sub` (user id), `iat`, `exp`,
`type=access`. The token carries no role: on every request the user is loaded
from the database, so deactivating a user or changing a role takes effect
immediately. There are no refresh tokens; with a 15-minute lifetime and an
internal user base, re-login is acceptable and keeps revocation trivial.

### Endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| POST | `/api/v1/auth/register` | none | Create an **analyst** account (`email`, `full_name`, `password` ≥ 12 chars). 201, or 409 if the e-mail exists, 403 if registration is disabled. |
| POST | `/api/v1/auth/login` | none | `{email, password}` → `{access_token, token_type, expires_in}`. 401 on bad credentials, 403 if the account is inactive. |
| GET | `/api/v1/auth/me` | bearer | The authenticated user. |
| GET | `/api/v1/users/me` | bearer | Same as above, under the users resource. |
| GET | `/api/v1/users` | **admin** | List users (`limit`, `offset`). 403 for analysts. |

Send the token as `Authorization: Bearer <token>`. Missing or invalid tokens
return 401 with `WWW-Authenticate: Bearer`; valid tokens without the required
role return 403. E-mails are lower-cased before storage and lookup.

### Roles and guards

`UserRole` has `admin`, `analyst` and `viewer`; `viewer` is reserved for later.
Use the dependencies in `app/api/deps.py`:

```python
from app.api.deps import get_current_user, require_admin, require_roles

@router.get("/thing")
def read_thing(user: User = Depends(get_current_user)): ...

@router.delete("/thing")
def delete_thing(user: User = Depends(require_admin)): ...

@router.post("/thing")
def create_thing(user: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST))): ...
```

### Provisioning the first administrator

Public registration can only create analysts and rejects a `role` field. The
only way to create an admin is the CLI, run on the server by an operator:

```powershell
python -m app.cli create-admin --email admin@yourdomain.com --full-name "Site Admin" --organization <slug>
```

The password is prompted twice and never passed on the command line. For
automation, pipe it in: `echo <password> | python -m app.cli create-admin ... --password-stdin`.
The same validation rules as the API apply. Self-registration is **off by
default**; set `ALLOW_PUBLIC_REGISTRATION=true` only while analysts are being
onboarded, then remove it again.

Since Phase 1 (2026-11-23) the `admin` role is an **Organisation Admin**:
`create-admin` places the account in the default organisation, or in another
one with `--organization <slug>`. The platform operator is created with
`python -m app.cli create-super-admin --email ... --full-name ...`; a super
admin has no organisation and cannot read any tenant data. After that, prefer
invitations (`POST /api/v1/organization/invitations`) over the CLI. Retention
is applied with `python -m app.cli purge-retention` (dry run) and
`purge-retention --apply`. See [../docs/multi-tenancy.md](../docs/multi-tenancy.md).

## Clients and projects

Every endpoint requires a bearer token. **Admin** may create, update and
delete; **admin and analyst** may list and read. Analysts receive 403 on
write operations.

| Method | Path | Role | Response |
| --- | --- | --- | --- |
| POST | `/api/v1/clients` | admin | 201 client |
| GET | `/api/v1/clients?limit=50&offset=0` | admin, analyst | 200 list |
| GET | `/api/v1/clients/{client_id}` | admin, analyst | 200 client |
| PATCH | `/api/v1/clients/{client_id}` | admin | 200 client |
| DELETE | `/api/v1/clients/{client_id}` | admin | 204 |
| POST | `/api/v1/clients/{client_id}/projects` | admin | 201 project |
| GET | `/api/v1/clients/{client_id}/projects` | admin, analyst | 200 list |
| GET | `/api/v1/projects/{project_id}` | admin, analyst | 200 project |
| PATCH | `/api/v1/projects/{project_id}` | admin | 200 project |
| DELETE | `/api/v1/projects/{project_id}` | admin | 204 |

Create a client:

```json
POST /api/v1/clients
{ "name": "Acme Retail", "industry": "Retail",
  "contact_name": "Jo Buyer", "contact_email": "jo@acme.example.com",
  "notes": "Annual VAPT engagement" }

201
{ "id": "7f0c…", "name": "Acme Retail", "industry": "Retail",
  "contact_name": "Jo Buyer", "contact_email": "jo@acme.example.com",
  "notes": "Annual VAPT engagement", "created_by_id": "2b1a…",
  "created_at": "2026-11-02T11:30:00+00:00", "updated_at": "2026-11-02T11:30:00+00:00" }
```

Create a project under that client (the parent comes from the URL; a
`client_id` in the body is rejected with 422):

```json
POST /api/v1/clients/7f0c…/projects
{ "name": "Q4 Web Assessment", "description": "External web test",
  "status": "active", "start_date": "2026-11-10", "end_date": "2026-11-28" }

201
{ "id": "9d3e…", "client_id": "7f0c…", "name": "Q4 Web Assessment",
  "description": "External web test", "status": "active",
  "start_date": "2026-11-10", "end_date": "2026-11-28",
  "created_by_id": "2b1a…", "created_at": "…", "updated_at": "…" }
```

`status` is one of `planning` (default), `active`, `on_hold`, `completed`,
`archived`. PATCH bodies contain only the fields to change; `null` clears an
optional field; an empty body is 422. Only `name` is required on create.

Errors use FastAPI's `{"detail": "..."}` shape:

| Code | When |
| --- | --- |
| 401 | missing or invalid token |
| 403 | wrong role, or inactive account |
| 404 | client or project id does not exist |
| 409 | duplicate client name (case-insensitive), duplicate project name within a client, invalid date range against stored values, or a **deletion blocked by child records** |
| 422 | malformed UUID in the path, unknown or internal fields in the body, validation failure |

**Deletion policy.** The database cascades client → projects → assets → scan
jobs → findings, which is correct for integrity but far too destructive for
an API call. The service layer therefore refuses to delete a client that has
projects, or a project that has assets or scan jobs, and returns 409 with the
counts. Set the project `status` to `archived` to retire it without losing
assessment history.

## Assets (inventory)

An asset is a thing in a project that may later be assessed. **Registering an
asset is inventory only.** It does not approve the asset for scanning, does
not create scan jobs, and never touches the target: no DNS lookups, no HTTP
requests, no port probes. Every new asset has `is_in_scope: false`, and the
inventory API cannot change that field. Scope approval is a separate workflow
(Day 7). Scanners only ever run against assets that workflow has approved.

Same role model as clients and projects: admin writes, admin and analyst read.

| Method | Path | Role | Response |
| --- | --- | --- | --- |
| POST | `/api/v1/projects/{project_id}/assets` | admin | 201 asset |
| GET | `/api/v1/projects/{project_id}/assets?limit=50&offset=0` | admin, analyst | 200 list |
| GET | `/api/v1/assets/{asset_id}` | admin, analyst | 200 asset |
| PATCH | `/api/v1/assets/{asset_id}` | admin | 200 asset |
| DELETE | `/api/v1/assets/{asset_id}` | admin | 204 |

### Asset types and target rules

The roadmap's six categories map onto `asset_type` as follows. Validation is
syntactic only and is performed with the standard library (`ipaddress`,
`urllib.parse`, `idna`).

| Roadmap | `asset_type` | `target` | Required `attributes` |
| --- | --- | --- | --- |
| DOMAIN | `domain` | Bare hostname, e.g. `shop.example.com`. No scheme, path, port, userinfo or wildcard. At least two labels, lower-cased, IDNA allowed. | none |
| IP_ADDRESS | `ip_address` | IPv4 or IPv6 literal, normalised (`2001:db8::1`). | none |
| CIDR | `network_range` | CIDR with explicit prefix and host bits zero: `10.0.0.0/24` yes, `10.0.0.1/24` and `10.0.0.0` no. Never expanded. | none |
| API | `api` | Absolute `http://` or `https://` URL with a host, no userinfo, no fragment. HTTP is allowed because internal lab targets often lack TLS; prefer HTTPS. | optional `spec_url` (http(s) URL, not fetched) |
| MOBILE | `mobile_application` | Reverse-DNS application id, e.g. `com.example.banking`. | `platform`: `android` or `ios`. Optional `file_name` (plain `name.apk` / `name.ipa`, no path) and `version`. Binaries are not uploaded or processed. |

`web_application`, `host` and `other` remain in the enum for later modules but
cannot be registered through this API yet (422). `cloud_account` and
`kubernetes_cluster` are retired (Phase 1): existing rows load, new ones are
refused.

`attributes` is a flat JSON object: at most 20 snake_case keys, scalar values
up to 500 characters, 4 KiB total. Any key containing `secret`, `password`,
`token`, `credential`, `private` or `api_key` is rejected.

Uniqueness: one `target` per project (case-insensitive, after normalisation).
The same target may exist under different projects.

### Examples

```json
POST /api/v1/projects/9d3e…/assets
{ "name": "Banking app", "asset_type": "mobile_application",
  "target": "com.example.banking",
  "attributes": { "platform": "android", "file_name": "banking-1.4.2.apk", "version": "1.4.2" } }

201
{ "id": "c1a2…", "project_id": "9d3e…", "name": "Banking app",
  "asset_type": "mobile_application", "target": "com.example.banking",
  "description": null,
  "attributes": { "platform": "android", "file_name": "banking-1.4.2.apk", "version": "1.4.2" },
  "is_in_scope": false, "created_at": "…", "updated_at": "…" }
```

```json
PATCH /api/v1/assets/c1a2…
{ "description": "Customer banking app, Play Store build" }
```

PATCH may change `name`, `description`, `target` and `attributes`. `target`
and `attributes` are re-validated against the stored `asset_type`, which
itself cannot change (delete and re-create instead). `is_in_scope`,
`project_id`, ids and timestamps are never writable; the parent project comes
from the URL on create and a `project_id` in the body is a 422.

Errors: 401 no/invalid token; 403 wrong role; 404 unknown project or asset;
409 duplicate target in the project, or **deletion blocked**; 422 invalid
UUID, unknown field, or any target/attribute rule above.

**Deletion.** An asset with any scan job or finding cannot be deleted (409
with the counts). The database would cascade through that history; the API
refuses instead. Assets without history delete normally.

## Authorization and scope (Day 7)

Registering an asset says nothing about whether it may be assessed. Permission
comes from three further records, and **the decision is always derived from
them at the moment it is needed**; no stored boolean is ever trusted on its own.

### Authorization model

An `authorizations` row records that a written permission exists for a
project: `reference` (unique per project), `authorized_party`,
`authorized_by_name`, `valid_from` / `valid_until` (timezone-aware; the
database enforces `valid_from <= valid_until`), an optional
`document_reference`, `status`, `created_by_id`, and revocation fields
(`revoked_at`, `revoked_by_id`, `revoke_reason`).

**This is metadata, not verification.** `document_reference` is a label the
administrator types (contract number, ticket id, file name). The platform does
not upload, store, parse or authenticate the document, and the existence of a
row is not evidence that the document is genuine or legally sufficient. That
remains a human responsibility outside the system.

### Authorization lifecycle

| Stored `status` | Meaning | How it changes |
| --- | --- | --- |
| `draft` | Being prepared; never grants anything | `PATCH status=active` |
| `active` | May grant, subject to validity window and approval | `PATCH status=draft`, or revoke |
| `revoked` | Terminal; scope frozen, nothing is granted again | `POST /revoke` with a reason |

Responses also carry `effective_status`, computed server-side at read time:
`draft`, `pending` (before `valid_from`), `active`, `expired` (after
`valid_until`) or `revoked`. "Expired" is never stored, so a stale status
cannot keep a target approved.

An authorization can never be moved to another project, and `revoked` cannot
be set through `PATCH` (the revoke endpoint records who and why). **Every
`PATCH` invalidates the current scope approval**, because the approval was
given against the previous wording or validity window.

### Scope model

A `scope_entries` row ties one asset to one authorization with a `decision`
of `included` or `excluded`, an optional `reason` (mandatory for exclusions),
and `created_by_id`. Rules:

* **Same project only.** Two composite foreign keys,
  `(authorization_id, project_id)` and `(asset_id, project_id)`, make the
  database itself refuse an entry whose asset belongs to a different project
  than the authorization. The service also returns 422 before reaching the DB.
* **One entry per asset per authorization** (unique constraint). An
  authorization can therefore never hold an ambiguous include+exclude pair.
  To change a decision, delete the entry and add a new one.
* **Exclusions override inclusions across authorizations.** If any
  non-revoked authorization in the project explicitly excludes an asset, the
  asset is rejected even when another authorization includes and approves it.
  Exclusions are honoured eagerly (no approval or validity window needed);
  inclusions are honoured strictly.
* Adding or removing an entry invalidates the current approval.

### Approval and versioning

Only an admin can approve, and only an `active`, unexpired authorization with
at least one entry. Each approval inserts an immutable `scope_approvals` row:
`version` (1, 2, 3 ... per authorization), `approved_by_id`,
`approved_by_name` and `approved_by_email` (copied so the record survives user
removal), `approved_at`, a frozen `authorization_snapshot` and
`entries_snapshot` (asset id, type, target, decision, reason), plus
`invalidated_at` / `invalidation_reason`.

Approval rows are never edited or deleted by the application. When the scope
or the authorization changes, the current row is only *marked* invalidated
(`scope_entry_added`, `scope_entry_removed`, `authorization_updated`,
`authorization_revoked`) and a later approval gets the next version number. A
partial unique index guarantees at most one current approval per
authorization even under concurrent requests, and approval takes a row lock on
the authorization. Approving an unchanged, already-approved scope is a 409.

The history therefore answers: what targets were approved (`entries_snapshot`),
under which authorization (`authorization_snapshot`), by whom, when, and
whether anything changed since (`invalidated_at`).

### Asset `is_in_scope`

`is_in_scope` is a **cached projection** of the derived decision, never a
source of truth. It is recomputed for every asset in the project whenever an
authorization, scope entry or approval changes, and again when the
authorization-status endpoint is read. It cannot be written through the asset
API (422), and a hand-edited `true` is ignored by validation and corrected on
the next evaluation. Because there is no scheduler, the flag may read `true`
for a while after `valid_until` passes; the validation function never does.

### Scanner enforcement contract

`app.services.scope_service.validate_asset_for_scan(db, asset_id, module)` is
the single gate. Scan-job creation (Day 8) and any worker must call it and
must not proceed unless it returns. It raises `ScanNotAuthorized` with a
reason code otherwise. The checks, in order:

1. the asset exists;
2. authorizations are looked up by the asset's own project (cross-project
   entries are impossible by schema);
3. an explicit exclusion in any non-revoked authorization rejects;
4. for each inclusion: not revoked, not draft, `valid_from <= now <=
   valid_until` (UTC), a current approval exists, and the approval snapshot
   lists the asset as included;
5. the asset type is supported by the requested module (`web`: domain,
   web_application; `api`: api; `mobile`: mobile_application; `network`:
   domain, ip_address, network_range, host). The retired `public_cloud` and
   `private_cloud` modules support no asset type, so they always refuse.

Reason codes: `no_authorization`, `not_in_scope`, `asset_excluded`,
`revoked`, `not_active`, `not_yet_valid`, `expired`, `not_approved`,
`approval_invalidated`, `not_in_approved_snapshot`, `asset_type_unsupported`,
`approved`.

Nothing in this module resolves DNS, opens sockets, sends HTTP requests, runs
a scanner or creates scan jobs.

### Endpoints

| Method | Path | Role | Response |
| --- | --- | --- | --- |
| POST | `/api/v1/projects/{project_id}/authorizations` | admin | 201 authorization |
| GET | `/api/v1/projects/{project_id}/authorizations?limit=50&offset=0` | admin, analyst | 200 list |
| GET | `/api/v1/authorizations/{id}` | admin, analyst | 200 authorization |
| PATCH | `/api/v1/authorizations/{id}` | admin | 200 (invalidates approval) |
| POST | `/api/v1/authorizations/{id}/revoke` | admin | 200 (terminal) |
| POST | `/api/v1/authorizations/{id}/scope` | admin | 201 scope entry |
| GET | `/api/v1/authorizations/{id}/scope` | admin, analyst | 200 list |
| DELETE | `/api/v1/authorizations/{id}/scope/{entry_id}` | admin | 204 |
| POST | `/api/v1/authorizations/{id}/approve` | admin | 201 approval revision |
| GET | `/api/v1/authorizations/{id}/approvals` | admin, analyst | 200 history, newest first |
| GET | `/api/v1/assets/{asset_id}/authorization-status?module=web` | admin, analyst | 200 decision |

Status codes: 401 without a token, 403 for the wrong role, 404 for unknown
project / authorization / asset / entry, 409 for duplicates and invalid
workflow state (revoked, draft, already approved, no entries, expired), 422
for invalid bodies including naive datetimes, `valid_from > valid_until`,
exclusions without a reason, a `project_id` in any body, approver or
timestamp fields, and assets from another project.

The authorization-status response explains the decision: `approved`,
`reason`, `detail`, the granting or excluding `authorization_id` and
`authorization_reference`, `approval_id` / `approval_version` /
`approved_by_id` / `approved_at` when approved, and one `evaluations` item per
authorization in the project with its outcome.

### Limitations

* Expiry is enforced on every evaluation but the cached `is_in_scope` flag is
  only refreshed on mutation or status read; there is no background job.
* No document upload or e-signature integration; `document_reference` is text.
* A revoked authorization's exclusions no longer apply (its inclusions do not
  either). Record an exclusion in a live authorization if it must persist.
* Changing a decision means delete-and-re-add; entries are immutable.
* Approval compares the live scope with the stored approval only through
  invalidation events, not by diffing snapshots; direct SQL edits that bypass
  the service are caught by the snapshot check for inclusions.
* Scan-job creation does not exist yet (Day 8); the contract above is what it
  must call.

## Scan profiles and scan jobs (Day 8)

Day 8 is **orchestration only**. Jobs are created, queued, listed and
cancelled; nothing is executed. No scanner adapter is implemented, no network
activity happens, and no findings are produced. Every profile response says
`adapter_implemented: false` for that reason.

### Scan profiles

A profile is a predefined, safe way of running one module. It names a
`scanner_adapter` from the server-side registry
(`scan_profile_service.ADAPTERS`: `zap-baseline`, `nuclei-api`,
`openapi-checks`, `mobsf-static`, `nmap-discovery`) and holds a
`config` validated against that module's closed schema
(`app/schemas/scan_profile.py`). Schemas use `extra="forbid"`, so only the
listed keys exist: enumerations, bounded integers, booleans and short
lowercase identifier lists. There is no field that can hold a command, an
executable path, a script or a credential, and any key containing
`secret`, `password`, `token`, `credential`, `private` or `api_key` is
rejected outright.

| Key | Module | Adapter | Asset types | Defaults |
| --- | --- | --- | --- | --- |
| `web-passive` | web | zap-baseline | web_application | passive, depth 3 |
| `api-passive` | api | nuclei-api | api | passive, 5 req/s |
| `mobile-static` | mobile | mobsf-static | mobile_application | static only |
| `network-discovery` | network | nmap-discovery | domain, host, ip_address, network_range | top-100, polite, no service probes |

The two cloud profiles were retired by migration `a1d4c7e2b9f3` (deleted, or
disabled where historical jobs reference them). The original profiles were seeded by migration `7de083dd1c5c` with fixed ids, enabled, and
`max_duration_minutes: 60`. Profiles are read-only over HTTP; a profile that
is referenced by any job cannot be deleted (database RESTRICT).

### Creating a scan job

`POST /api/v1/projects/{project_id}/scan-jobs` with `asset_id`,
`profile_id` and optional `config_overrides`. Admins and analysts may
create; viewers may not. The service, in order and under a lock on the
project row:

1. project exists;
2. asset exists and belongs to that project (else 422);
3. profile exists (404) and is enabled (409);
4. profile supports the asset type (422);
5. overrides merge onto the profile config and the result re-validates
   against the module schema (422; secret-like keys named in the error);
6. `scope_service.validate_asset_for_scan(db, asset_id, profile.module)` runs
   the full Day 7 check (409 `Scan not authorized (<reason>): ...`).

Only then is the row inserted, with `status: queued`, the requester, the
effective `config` snapshot, and the `authorization_id` /
`scope_approval_id` that permitted it. Status, queue data, worker, timestamps,
requester and authorization identity are never accepted from the client
(`extra="forbid"`).

### Transaction and concurrency

Every authorization and scope mutation (create, update, revoke, add or remove
entry, approve) now takes `SELECT ... FOR UPDATE` on the project row first,
and so does scan-job creation. A revocation or scope change therefore either
completes before the check (and the job is refused) or waits until the job
row is committed. A successful earlier call to the authorization-status
endpoint is never relied on; the check is repeated inside the locked
transaction.

Remaining limitation: the lock is released when the job row commits. A job
that is already queued is not re-validated when the authorization is later
revoked; the future worker must call `validate_asset_for_scan` again
immediately before execution, and a revocation should cancel queued jobs for
the affected assets (worker milestone).

### Lifecycle

```
queued ──> running ──> completed
  │           │
  │           ├──────> failed
  │           └──────> cancelled
  ├────────> cancelled   (POST /scan-jobs/{id}/cancel; admin or requester)
  └────────> failed      (queue submission failure)
```

`scan_job_service.transition` is the only way a status changes and it
rejects every move not in that diagram (409). Terminal states have no exits.
Timestamps: `queued_at` on creation, `started_at` (+ `worker_id`) on running,
`finished_at` on any terminal state, `cancelled_at` / `cancelled_by_id` on
cancel. `error_message` is sanitised to one bounded line and anything that
looks like a stack trace is replaced with a generic message. There is no HTTP
route that sets a status; analysts cannot mark jobs completed.

### Queue architecture

`QUEUE_BACKEND=database` (default and only available value). The
`scan_jobs` row *is* the queue entry: a job exists in the database before any
backend sees it, submission stores an opaque `queue_reference` exactly once,
and workers claim work with `scan_job_service.claim_next_job`, which uses
`FOR UPDATE SKIP LOCKED` so several workers never take the same job. If the
backend refuses a submission the job is moved to `failed` with
`error_message: "Queue submission failed"` and the API returns 503, so no
phantom `queued` row remains. `QUEUE_BACKEND=redis_rq` is reserved: no Redis
service exists in docker-compose and the dependency is not installed, so
selecting it fails at startup rather than silently doing nothing. Adding
Redis/RQ later is a new `QueueBackend` implementation in
`app/services/queue.py` and a compose service; business logic does not
change.

### Endpoints

| Method | Path | Role | Response |
| --- | --- | --- | --- |
| GET | `/api/v1/scan-profiles?module=web&include_disabled=false` | admin, analyst | 200 list |
| GET | `/api/v1/scan-profiles/{profile_id}` | admin, analyst | 200 profile |
| POST | `/api/v1/projects/{project_id}/scan-jobs` | admin, analyst | 201 job (queued) |
| GET | `/api/v1/projects/{project_id}/scan-jobs?status=queued&limit=50&offset=0` | admin, analyst | 200 list |
| GET | `/api/v1/scan-jobs/{job_id}` | admin, analyst | 200 job |
| POST | `/api/v1/scan-jobs/{job_id}/cancel` | admin, or the requesting analyst | 200 job (cancelled) |

401 without a token; 403 for viewers and for cancelling another user's job;
404 for unknown project, asset, profile or job; 409 for disabled profile,
authorization failure, invalid transition or cancelling a non-queued job;
422 for cross-project assets, unsupported asset types, bad overrides and any
server-owned field in the body; 503 when the queue refuses the job.

### Limitations

* No worker and no adapter: queued jobs stay queued. `claim_next_job` is
  provided for the worker milestone but nothing calls it.
* Running jobs cannot be cancelled over HTTP until a worker can be signalled.
* Queued jobs are not revalidated or auto-cancelled when authorization
  changes afterwards (see above).
* Profiles cannot be created or edited over HTTP; add new ones by migration
  or `scan_profile_service.create_profile`.
* Redis/RQ is not wired in.

## Scanner adapter architecture (Day 9)

**No scanner integration is implemented.** Day 9 defines the contract every
future integration must satisfy, the registry that names them, the
normalized finding structure, and a synthetic mock adapter for testing the
contract. Nothing in `app/scanners/` imports `subprocess`, `socket` or an
HTTP client. The database schema is unchanged.

### Common adapter contract (`app/scanners/base.py`)

`ScannerAdapter` is an abstract base class with one class-level
`AdapterCapabilities` (scanner id, display name, module, asset types,
execution mode, `implemented`, `synthetic`, version constraint) and five
steps:

| Step | Method | Raises | Notes |
| --- | --- | --- | --- |
| 1 | `validate_config(config) -> dict` | `InvalidConfiguration` | default enforces the module's closed schema |
| 2 | `check_target(target)` | `UnsupportedTarget` | asset type must be in capabilities |
| 3 | `prepare(job_id, target, config) -> ExecutionRequest` | 1 + 2 | builds argv via `build_arguments`, sets the timeout |
| 4 | `execute(request) -> RawOutput` (abstract) | `ExecutionTimeout`, `ScannerExecutionFailure`, `AdapterUnavailable`, `UnsupportedScannerVersion` | the only step that would touch a tool |
| 5 | `parse(raw, request) -> list[NormalizedFinding]` (abstract) | `OutputParsingFailure`, `InvalidScannerOutput` | decode and normalise |

`run()` is the template method: prepare, execute, parse, and convert any
`AdapterError` into an `AdapterResult` with the matching `ExecutionStatus`
and an `ErrorInfo`. Programming errors are not swallowed. The split lets the
worker re-run Day 7 authorization between `prepare` and `execute` and store
the raw artefact between `execute` and `parse`.

Inputs are `ScanTarget` (built by the worker from an *approved* asset) and
`ExecutionRequest` (argv token list, never a shell string; every token is
rejected if it contains shell metacharacters; config keys that look like
credentials are rejected; timeout 30 s to 8 h; aware timestamps).
`RawOutput` is bounded to 10 MiB and flagged when truncated.

### Standardized result (`AdapterResult`)

`job_id`, `scanner_id`, `scanner_version`, `status`, `started_at`,
`finished_at`, `findings`, `summary` (total and per-severity counts, always
recomputed), flat non-secret `metadata`, `error`, run-level `evidence`
references and `synthetic`. Invariants enforced by the schema: a succeeded
result has no error, a failed result has an error and no findings,
synthetic findings only appear in synthetic results, and timestamps are
ordered and timezone-aware. `ExecutionStatus` distinguishes
`succeeded` (including zero findings, see `is_clean`),
`invalid_configuration`, `unsupported_target`, `adapter_unavailable`,
`timed_out`, `execution_failed`, `parsing_failed`, `invalid_output` and
`unsupported_version`.

### Normalized finding (`NormalizedFinding`)

Mirrors the persisted `Finding` model column for column and adds what it
does not store yet:

| Field | Persisted today | Notes |
| --- | --- | --- |
| `title`, `description`, `severity`, `location`, `remediation`, `scanner_finding_id` (= `scanner_reference`), `cwe_id`, `cvss.base_score` (= `cvss_score`), `asset_id` | yes | same limits as the model |
| `severity_source` (`scanner` / `cvss` / `default`), `confidence`, `cve_ids`, `cvss.version` / `cvss.vector`, `references`, `evidence[]`, `first_seen`, `last_seen`, `fingerprint`, `raw_reference`, `synthetic` | not yet | persisting them is a later milestone |

Every field other than title, severity, asset and scanner is optional, and
absent data stays absent: no CVSS score, CWE or CVE is ever invented.
`fingerprint` is a SHA-256 of scanner, scanner finding id (or lower-cased
title when the tool has none), asset id and location, computed when not
supplied, so the same issue at the same place has the same identity across
runs. `EvidenceReference` is metadata only (kind, storage key, content
type, size, SHA-256, short redacted excerpt); it never carries content and
rejects filesystem paths.

### Severity mapping (`app/scanners/severity.py`)

Each scanner has an explicit label table (`map_severity(scanner_id,
label)`); ZAP risk codes 0-3, Nuclei `unknown`, MobSF `warning`/`secure`,
Nmap `open`, Greenbone `Log`/`Alarm`, and the common
critical/high/medium/low/info words are covered. An unknown label raises
`InvalidScannerOutput`; a missing label yields `informational` with
`severity_source="default"` so reports can tell "informational" from "the
tool said nothing". `severity_from_cvss(score)` applies the CVSS v3
qualitative bands (0.0 informational, 0.1-3.9 low, 4.0-6.9 medium, 7.0-8.9
high, 9.0-10.0 critical) with `severity_source="cvss"`.

### Error handling (`app/scanners/errors.py`)

`AdapterError` subclasses carry an `ErrorCategory` and an API-safe
`detail`: one line, whitespace-collapsed, at most 300 characters.
Categories: `invalid_configuration`, `unsupported_target`,
`adapter_unavailable`, `execution_timeout`, `scanner_execution_failure`,
`output_parsing_failure`, `invalid_scanner_output`,
`unsupported_scanner_version`. Adapters must redact before raising: no
command lines, paths, tracebacks, credentials or raw output in `detail`.

### Adapter registry (`app/scanners/registry.py`)

`AdapterRegistry` registers adapters by unique id, rejects duplicates
(`DuplicateAdapter`), rejects unknown ids (`UnknownAdapter`), and lists
capabilities by module or implementation state. `ScanProfile.scanner_adapter`
must be a key of the default `registry`; `scan_profile_service` refuses a
profile whose adapter is unknown, belongs to another module, or is
synthetic. Registered is not implemented:

| Adapter id | Module | Mode | Status |
| --- | --- | --- | --- |
| `zap-baseline` | web | http_api | **implemented** (Day 12, passive baseline) |
| `nuclei-api` | api | subprocess | **implemented** |
| `openapi-checks` | api | import | **implemented** |
| `mobsf-static` | mobile | http_api | **implemented** |
| `nmap-discovery` | network | subprocess | **implemented** (Day 11) |
| `greenbone-import` | network | import | **implemented** (report import) |
| `mock` | web (any asset type) | import | implemented, **synthetic** |

The worker image contains `nmap` 7.95 (NPSL); see the Day 11 section.

Planned adapters are `PlannedAdapter` instances whose `execute` and `parse`
raise `AdapterUnavailable`. Five of the six seeded profiles point at planned
adapters and report `adapter_implemented: false`; `network-discovery` is
implemented.

### Mock adapter (`app/scanners/mock.py`)

For contract tests only. Config: `scenario` (`success`, `no_findings`,
`scanner_failure`, `timeout`, `parse_failure`, `invalid_output`) and
`finding_count` (0-10). Results are deterministic for a given target, every
title, description and remediation starts with `[SYNTHETIC]`, and the result
and findings carry `synthetic: true`. It never spawns a process, opens a
socket, resolves a name or writes to the database, and it cannot back a
profile (`create_profile` refuses synthetic adapters), so mock findings can
never reach production data.

### Execution security requirements for future adapters

Every implementation and the worker that drives it must:

1. act only on a `ScanTarget` built from an approved asset, and re-run
   `scope_service.validate_asset_for_scan` immediately before `execute`;
2. enforce the server-side adapter allow-list (the registry) and the module
   config schemas; never accept a user-supplied command, argument string or
   executable path;
3. execute by argv list from a fixed vocabulary plus the validated target,
   never through a shell;
4. apply the request `timeout_seconds` and process resource limits;
5. run in an isolated worker/container with a restricted filesystem and
   network policy;
6. store raw output and evidence only through controlled storage keys, with
   output size limits and truncation flags;
7. redact secrets before anything reaches `RawOutput`, `ErrorInfo` or
   metadata;
8. write an audit record of what ran, against which approval, and when;
9. clean up temporary files and tool state after every run.

The adapter layer is never a way around Day 7: it receives targets, it does
not choose them.

### Limitations

* Only the Nmap adapter executes anything (Day 11); other tools still need
  `execute`/`parse`.
* Confidence, CVE ids, CVSS vector, references, evidence references,
  first/last seen and fingerprint are not persisted; the `Finding` model is
  unchanged until the ingestion milestone.
* Severity tables cover the common labels of each tool and will grow with
  the real integrations.

## Worker, safe execution and audit (Day 10)

The worker is the process that turns a queued job into a finished one. It
lives in `app/workers/`, is never started by the API, and today can only
run the synthetic mock adapter: every real profile's job fails fast with
`adapter_unavailable` before anything could execute.

### Running the worker

```powershell
cd backend
.\venv\Scripts\Activate.ps1
python -m app.workers.scan_worker --once            # process at most one job, then exit
python -m app.workers.scan_worker --worker-id w1    # poll forever (Ctrl+C / SIGTERM stops it)
```

Settings (all in `backend/.env`, defaults in brackets): `WORKER_LEASE_SECONDS`
[900], `WORKER_POLL_INTERVAL_SECONDS` [5], `WORKER_HEARTBEAT_SECONDS` [30],
`WORKER_MAX_CONCURRENCY` [1], `EXECUTION_MAX_DURATION_SECONDS` [3600],
`EXECUTION_STDOUT_LIMIT_BYTES` [5 MiB], `EXECUTION_STDERR_LIMIT_BYTES`
[1 MiB], `EXECUTION_GRACE_SECONDS` [10], `SCANNER_EXECUTABLES` [empty].

### Worker architecture (`app/workers/scan_worker.py`)

One job goes through these steps, each of which writes an audit event:

1. **Claim** (`scan_job_service.claim_next_job`): oldest `queued` job,
   `FOR UPDATE SKIP LOCKED`, moved to `running` with `worker_id`,
   `heartbeat_at` and `lease_expires_at`. A job can only ever be claimed
   once; `process_job` refuses a job it does not own.
2. **Revalidate** under the project row lock: the asset still exists in the
   job's project; `scope_service.validate_asset_for_scan(asset, module)` is
   run again *now* (authorization present, active, in window, not revoked,
   approved, approval current, asset included, no exclusion, module
   supports the type); and the decision must name the **same**
   `authorization_id` and `scope_approval_id` the job was queued with,
   otherwise the job fails with `authorization.mismatch`. The cached
   `asset.is_in_scope` flag is never read.
3. **Resolve the adapter**: the profile must still exist, be enabled and
   name the job's scanner; the adapter must be registered and
   `implemented`.
4. **Execute** `adapter.run(job_id, target, config)` and refresh the lease.
5. **Record**: `succeeded` -> `completed`; any adapter error ->
   `failed` with `category: detail` as the sanitised error message. Findings
   are **not** persisted by the worker (ingestion is a later milestone), and
   synthetic results are never stored anywhere but the audit summary.
6. Any unexpected exception marks the job `failed` (`worker.crashed`)
   instead of leaving it running.

### Recovery

`recover_stale_jobs` runs before each poll: a `running` job whose
`lease_expires_at` has passed belonged to a worker that died and is moved to
`failed` with `worker.recovery` in the audit log. Nothing is retried
automatically; an operator re-queues after finding out why the worker
stopped. Live leases are untouched.

### Safe execution contract (`app/workers/execution.py`)

`ProcessRunner` is the only way a future adapter may start a process.

| Control | Enforced in Python | Notes |
| --- | --- | --- |
| Executable allowlist | yes | `SCANNER_EXECUTABLES=name=/abs/path;...`; callers pass the *name*, never a path; empty by default so nothing can start (the compose worker sets `nmap=/usr/bin/nmap`) |
| argv execution, `shell=False` | yes | tokens validated: 1-1024 chars, no `; & \| ` $ < >` newline or NUL, at most 128 |
| Wall-clock timeout | yes | terminate, wait `grace_seconds`, kill |
| stdout / stderr size limits | yes | bounded readers; excess drained and discarded, result flagged truncated |
| Secret redaction | yes | `app/workers/redaction.py` on all captured text, error details and audit metadata |
| Minimal environment, private temp cwd, stdin closed | yes | parent environment is not inherited |
| Memory / CPU / PID limits | **no** | docker-compose `mem_limit`, `cpus`, `pids_limit` |
| Filesystem / network isolation | **no** | docker-compose `read_only`, `tmpfs`, `cap_drop`, internal network |

### Audit logging (`audit_events`)

Append-only. `audit_service.record` is the single write path; it redacts
metadata, bounds `detail` to 500 characters and flushes in the caller's
transaction so the event commits with the change it describes. There is no
update or delete code and the only HTTP route is
`GET /api/v1/audit-events` (admin), filterable by `project_id`,
`scan_job_id` and `event_type`. Events written today:

| Event | Actor | When |
| --- | --- | --- |
| `scan_job.queued` | user | job created and submitted |
| `scan_job.cancelled` | user | queued job cancelled |
| `scan_job.claimed` | worker | claim |
| `authorization.revalidated` / `authorization.revalidation` (denied) | worker | revalidation passed / failed |
| `authorization.mismatch` | worker | authorization or approval differs from the queued one |
| `execution.started` / `execution.completed` / `execution.failed` / `execution.timed_out` | worker | adapter run |
| `scan_job.failed` | worker | profile or adapter unusable |
| `worker.crashed` / `worker.recovery` | worker | unexpected error / expired lease |

### Worker isolation (docker-compose, opt-in)

`docker compose --profile worker up -d --build` starts `vapt360-worker`
from `backend/Dockerfile.worker`. Implemented in the compose file: non-root
user, `read_only` root filesystem with a size-limited `tmpfs` on `/tmp`,
`cap_drop: ALL`, `no-new-privileges`, `pids_limit`, `mem_limit` and `cpus`
(`WORKER_MEMORY_LIMIT`, `WORKER_CPU_LIMIT`), an internal network shared
only with PostgreSQL, settings from `env_file` (nothing baked into the
image), and no scanner binaries in the image. Deployment recommendations
not yet implemented: per-adapter egress rules when real tools arrive, an
evidence volume with retention, image scanning in CI, and a dedicated
database role for the worker with no DDL rights.

### Limitations

* Only the mock adapter runs; the worker proves the pipeline, not a scan.
* The project lock covers revalidation only; a revocation during a long
  execution is honoured at the next job, not mid-run (a cancellation signal
  to running jobs is future work). Lease renewal during execution is
  implemented (Day 11).
* `WORKER_MAX_CONCURRENCY` is recorded but the worker processes one job at
  a time; run several worker processes for parallelism.
* Memory, CPU, filesystem and network limits exist only in the container
  configuration, not when the worker is run directly on a host.

## Nmap network discovery (Day 11)

The first real scanner. `nmap-discovery` is now an **implemented** adapter
(`app/scanners/network/nmap.py`) behind the seeded `network-discovery`
profile. Everything else in the registry remains planned.

### Installation, version and licence

Nmap is **not** installed on developer machines and the test suite never
starts it. It lives only in the worker image: `backend/Dockerfile.worker`
installs the Debian package that ships with the current `python:3.12-slim`
base (`nmap` 7.95, package `7.95+dfsg-3`) with `--no-install-recommends` and cleans the apt lists in the same layer. The
compose worker service sets `SCANNER_EXECUTABLES=nmap=/usr/bin/nmap`; the
host and test allowlists stay empty, so outside the container the adapter
answers `adapter_unavailable` and nothing runs.

Nmap 7.90 and later (7.95 in the image) are distributed under the Nmap Public Source License
(NPSL, see <https://nmap.org/npsl/>); the Debian package records its
copyright at `/usr/share/doc/nmap/copyright`. VAPT360 does not link against
Nmap or modify it: it starts the unmodified binary as a separate process and
reads its XML output. Whether a given deployment or redistribution of the
image needs anything beyond that is a question for whoever ships it; this
project records the version and licence and makes no further claim.

### Worker heartbeat (H1 fix)

A running job's lease is now renewed **while** the adapter executes.
`app/workers/heartbeat.py` runs a `LeaseKeeper` thread that every
`WORKER_HEARTBEAT_SECONDS` calls `scan_job_service.renew_lease`, a single
`UPDATE scan_jobs ... WHERE id = :job AND status = 'running' AND
worker_id = :me`. Zero rows updated means ownership was lost (another
worker recovered the job after an expired lease, or it was cancelled): the
keeper stops, and after the adapter returns the worker discards the result,
writes a `worker.lease_lost` audit event and leaves the owner's state
untouched. Each tick uses its own session, so the heartbeat never shares a
connection with, or holds a lock for, the main run. Database errors are
counted and retried, never fatal. The worker refuses a heartbeat interval
longer than half the lease.

### What the adapter does

1. **Configuration** (`NmapScanConfig`, closed schema):

   | Field | Values | Default |
   | --- | --- | --- |
   | `port_set` | `top-100`, `top-1000`, `custom` | `top-100` |
   | `ports` | `22,80,443,8000-8010`, at most 1024 ports, only with `custom` | – |
   | `timing` | `polite` (`-T2`, 50 pkt/s) or `normal` (`-T3`, 200 pkt/s) | `polite` |
   | `host_discovery` | `false` adds `-Pn` | `true` |
   | `service_detection` | `true` adds `-sV --version-intensity 2` | `false` |
   | `max_duration_minutes` | 5–480, becomes `--host-timeout` and the process timeout | 60 |

   There is no field for the target, for extra flags or for scripts. The
   generic network schema's `port_set: all` is deliberately absent.

2. **Target** comes only from the approved asset (`ScanTarget`), re-checked
   with the inventory validators: one IP, one bare hostname, or a range no
   larger than IPv4 `/24` or IPv6 `/120`.

3. **Command**: always `-sT -n -T{2|3} --max-rate N [-Pn] (--top-ports N | -p
   LIST) [-sV --version-intensity 2] --host-timeout Ns --max-retries 2 -oX -
   TARGET`, passed as an argv list to `ProcessRunner`. Never emitted: SYN /
   UDP / stealth scans, `-p-`, `--script`, `-A`, `-O`, decoys, spoofing,
   fragmentation, `-T4/-T5`. TCP connect needs no raw sockets, so the worker
   keeps `cap_drop: ALL`.

4. **Execution** goes through the Day 10 runner: allowlisted executable by
   name, timeout (the smaller of the profile and `EXECUTION_MAX_DURATION_SECONDS`),
   bounded and redacted output, terminate-then-kill. Not allowlisted or not
   installed -> `adapter_unavailable`; timeout -> `timed_out`; non-zero exit
   -> `execution_failed` with the first stderr line.

5. **Parsing** (`app/scanners/network/nmap_xml.py`) reads the XML from
   stdout: size-capped, `<!ENTITY` and DOCTYPE internal subsets rejected
   before parsing, malformed XML -> `parsing_failed`, unexpected
   root/states/protocols -> `invalid_output`, truncated output ->
   `parsing_failed`. Every string is bounded to 200 characters and is data
   only.

### Inventory versus findings

Hosts, ports and services are **observations**, returned in
`AdapterResult.inventory` (`NetworkInventory` -> `HostObservation` ->
`PortObservation`: address, state, hostnames, protocol, port, state, reason,
service name, product, version, extra info, confidence). An open port is
not a vulnerability and is never turned into one wholesale. A small explicit
rule table (`RISK_RULES`: FTP 21, Telnet 23, rexec/rlogin/rsh 512–514)
produces **tentative** findings with `severity_source="default"`,
`confidence=tentative`, CWE-319 and no invented CVSS, so a reviewer sees them
as leads, not verdicts.

Nothing is persisted yet: the `Finding` model cannot represent inventory,
and a `network_observations` table is the ingestion milestone's job. Today
the worker records the inventory summary (`hosts_total`, `hosts_up`,
`open_ports`, `services_identified`) in the `execution.completed` audit
event, and the job completes.

### Authorization before a packet is sent

Unchanged from Day 7–10, now exercised by a real adapter: job creation calls
`validate_asset_for_scan` under the project lock; the worker revalidates
under the lock immediately before execution and requires the same
authorization and approval revision the job was queued with; profile and
adapter must still exist and be enabled; only then is `ScanTarget` built
from the asset row. Tests prove that revoked, expired, scope-changed and
re-approved (mismatched) jobs fail before the runner is called, and that the
API cannot smuggle a target, `port_set: all`, extra arguments or scripts.

### Verified worker image (4 Nov 2026)

| Item | Verified value |
| --- | --- |
| Image | `secureroot-vapt360-worker:latest`, 357 MB, built in 2 min 19 s (apt step 22 s) |
| Base / Python | `python:3.12-slim`, Python 3.12.16 |
| Nmap | 7.95 (`7.95+dfsg-3`), `/usr/bin/nmap`, root-owned 0755, NPSL copyright file present |
| Runtime user | `vapt` (uid 999), no home, no shell |
| Isolation tested | `--network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp`: `nmap --version` runs, the root filesystem refuses writes, every Python dependency and the adapter registry import, the allowlist resolves `nmap` to `/usr/bin/nmap` |
| Real run | `docker compose --profile worker run --rm worker python -m app.workers.scan_worker --once` on the internal network: connects to PostgreSQL, reports `queue empty`, writes nothing |

No scan was executed during verification; the queue was empty by design.

**Network note.** The worker only joins `vapt360_internal`. A `vapt360-postgres`
container created before that network existed is not on it; either run
`docker compose up -d postgres` to recreate it on both networks, or, to keep
the running container untouched, attach it:
`docker network connect --alias postgres vapt360_internal vapt360-postgres`
(reverse with `docker network disconnect`).

### Day 11 support matrix

| Capability | Implemented | Tested | Notes |
| --- | --- | --- | --- |
| Lease renewal during execution (`LeaseKeeper`) | yes | yes | ownership-checked UPDATE, lost-lease result discarded |
| Nmap adapter via the registry | yes | yes | `nmap-discovery`, TCP connect only |
| Closed Nmap configuration (`NmapScanConfig`) | yes | yes | top-100 / top-1000 / explicit list ≤ 1024 ports |
| Target limits (/24, /120, single host) | yes | yes | validators shared with the inventory |
| argv-only execution through `ProcessRunner` | yes | yes | no shell, allowlisted executable, bounded output |
| XML parsing with entity, size, host and port ceilings | yes | yes | `MAX_XML_BYTES`, `MAX_HOSTS`, `MAX_PORTS_PER_HOST` |
| Inventory separate from findings | yes | yes | `AdapterResult.inventory`; rule-derived tentative findings only |
| Worker revalidation and approval-revision match | yes | yes | unchanged Day 10 path, exercised with Nmap jobs |
| Audit events with inventory summary | yes | yes | `execution.completed` carries host/port counts |
| Worker image with Nmap, hardened container | yes | yes (runtime) | see table above |
| Persisting inventory / findings | no | – | ingestion milestone; `Finding` model unchanged |
| UDP / SYN scans, NSE scripts, evasion | no (by policy) | rejected by tests | never offered |
| Cancelling a running scan | no | – | queued-only cancel; worker signalling is future work |
| Real scan against a lab target | not run | – | requires explicit approval and an isolated target |

### Safe local test (manual, outside the test suite)

Only against something you own and have approved in the platform:

```powershell
docker compose --profile worker up -d --build
docker compose --profile worker run --rm worker nmap --version
# Register the lab host as an asset, add it to an authorization's scope,
# approve the scope, then queue a job with the network-discovery profile.
# The worker container reaches only the internal compose network; to scan
# a lab target, attach an explicit additional network for that deployment.
```

### Limitations

* TCP connect only; no UDP, no SYN scans (would need `NET_RAW`).
* No egress from the worker container by default; scanning a lab target
  requires a deliberate network attachment.
* Inventory is not persisted; findings from the rule table are not ingested
  into the `findings` table yet.
* Hostname targets are resolved by Nmap itself at scan time; the platform
  still performs no DNS.
* `scanner_version` is read from the XML; the adapter does not pre-check the
  installed version against `version_constraint`.

## OWASP ZAP baseline scan (Day 12)

**Restricted passive baseline, not a penetration-testing scanner.** The
`zap-baseline` adapter crawls an approved web application within tight
limits and reports what ZAP's *passive* rules observe in the responses.
Nothing is attacked: no active scan, no scripts, no brute force, no
authentication handling. It is the same engine the official
`zap-baseline.py` script drives, reached through the ZAP REST API.

### Architecture

| Component | Where | Role |
| --- | --- | --- |
| `vapt360-zap` (`ghcr.io/zaproxy/zaproxy:stable`) | compose profile `zap` | the ZAP daemon; the **only** service on `scanner_egress`, the one network with a route to targets |
| worker (`vapt360-worker`) | compose profile `worker` | unchanged hardening; talks JSON over HTTP to `http://zap:8080` on `internal`; has no egress itself |
| `app/scanners/web/zap_client.py` | worker code | standard-library HTTP client; `X-ZAP-API-Key` header; 10 MiB response cap; refuses `ascan`, `script`, `break`, `users`, `authentication` components outright |
| `app/scanners/web/zap_baseline.py` | worker code | the adapter (`ZapBaselineAdapter`, `ZapBaselineConfig`) |
| `app/scanners/web/zap_results.py` | worker code | alert JSON → `NormalizedFinding` |

Why not package ZAP into the worker: ZAP is a Java application of about a
gigabyte that needs a writable home directory, which conflicts with the
worker's read-only root. Why not a container per job: that needs the Docker
socket in the worker, which is prohibited. A dedicated internal daemon keeps
every existing worker control intact.

**ZAP container controls (implemented in `docker-compose.yml`):** no
published port; `read_only` root with tmpfs for `/tmp`, `/home/zap/.ZAP`
and `/zap/wrk`; `cap_drop: ALL`; `no-new-privileges`; `pids_limit 512`;
1.5 GiB memory, 1.5 CPU; `api.disablekey=false` with the key from
`ZAP_API_KEY`; spider hard caps (`spider.maxDuration=10`,
`spider.maxDepth=5`, AJAX spider disabled). With `ZAP_API_KEY` unset the
daemon starts with a random key nobody holds, so it is unusable rather than
open.

### The API key is a local secret

`ZAP_API_KEY` is generated by the operator
(`python -c "import secrets; print(secrets.token_hex(32))"`), placed in the
root `.env`, and handed to the `zap` and `worker` containers only. It is not
an account, not paid, not issued by anyone. The worker refuses keys shorter
than 32 characters or containing placeholder words, registers the key with
the redaction layer at client creation, and never logs it.

### Eligible targets

Only `web_application` assets, which are now registrable
(`https://host[:port][/path]`, validated by the inventory). `domain`
assets are not eligible for ZAP; they stay with the network adapter.
Before execution the adapter re-validates the URL and refuses loopback,
RFC 1918, link-local, reserved and multicast IPs, `localhost`, `*.local`,
`*.internal`, `*.lan`, `*.home`, `*.arpa`, `*.corp` and single-label names,
unless the **operator** sets `ZAP_ALLOW_PRIVATE_TARGETS=true` for an
isolated lab. That switch is an environment setting; it cannot be set
through the API or a scan profile.

### Configuration (`ZapBaselineConfig`, closed)

| Field | Range | Default |
| --- | --- | --- |
| `max_duration_minutes` | 5–60 | 20 (seeded profile: 60) |
| `mode` | `passive` only | `passive` |
| `max_depth` | 1–5 | 3 |
| `follow_redirects` | bool (informational; ZAP follows only inside the context) | true |
| `spider_max_minutes` | 1–10 | 2 |
| `spider_max_children` | 1–50 | 10 |
| `max_alerts` | 1–2000 | 500 |

No field can name a target, a scan policy, an AJAX spider, extra arguments
or a script; unknown and secret-like keys are rejected.

### Execution lifecycle

1. `core/view/version` — reachability and version (`>= 2.14`, else
   `unsupported_version`).
2. `context/newContext` + `includeInContext` with the regex
   `^<origin>(/.*)?$` built from the approved URL's scheme, host and port.
3. `pscan/setEnabled true`; spider `setOptionMaxDepth`, `setOptionMaxChildren`,
   `setOptionMaxDuration` from the config.
4. `spider/scan` with `contextName` and `subtreeOnly=true`; poll
   `spider/status` until 100 or the job deadline (`spider/stop`, then
   `timed_out`).
5. Poll `pscan/recordsToScan` until 0 or the deadline.
6. `alert/alerts?baseurl=<origin>` (at most `max_alerts + 1`).
7. Always: `alert/deleteAlerts?baseurl=<origin>` and `context/removeContext`;
   cleanup failures never mask the outcome.

Error classes: daemon unconfigured or unreachable → `adapter_unavailable`;
rejected key, ZAP error envelope, HTTP error or a forbidden component →
`execution_failed`; deadline → `timed_out`; invalid JSON or oversized
body → `parsing_failed`; missing plugin id/name, unknown risk or
confidence label, bad shape → `invalid_output`.

### Result parsing and normalisation

The adapter assembles `{"zap_version", "target_origin", "alerts"}` and
`parse_zap_results` turns it into findings:

* **Scope:** an alert is kept only if its URL has exactly the target origin
  (scheme, host, port). Redirect targets, other ports and other hosts are
  dropped and counted (`dropped_out_of_scope`).
* **Severity:** ZAP risk `High/Medium/Low/Informational` or codes `3..0`
  via the shared table; an absent risk becomes `informational` with
  `severity_source="default"`.
* **Confidence:** `False Positive` → dropped; `Low`/`Medium` → `tentative`;
  `High` → `firm`; `User Confirmed` → `confirmed`.
* **Preserved:** `pluginId` as `scanner_finding_id`, alert name as title,
  description, solution as remediation, `CWE-<cweid>`, http(s) references
  (≤ 20), the in-scope URL as location, and an **excerpt** built from
  `param`, `evidence` and `otherinfo` after redaction, capped at 1,500
  characters. Request and response bodies are never fetched.
* **Bounds:** `max_alerts` (hard cap 2,000, `alerts_truncated` flag),
  duplicates by (plugin, URL, param) dropped, fields truncated to the
  `NormalizedFinding` limits.

The `Finding` model is unchanged; confidence, references and excerpts are
carried by `NormalizedFinding` until the ingestion milestone, as on Day 11.
The `execution.completed` audit event records `zap_version`, `urls_found`,
`alerts_total`, `alerts_kept` and the three drop counters.

### Running it

```powershell
# root .env: ZAP_API_KEY=<generated>
docker compose --profile zap --profile worker up -d
docker compose --profile zap ps          # zap becomes healthy after ~90 s
docker compose --profile worker run --rm --no-deps worker python -c "from app.core.config import get_settings as g; from app.scanners.web.zap_client import ZapClient as Z; s=g(); print(Z(s.zap_api_url, s.zap_api_key).call('core','view','version'))"
```

The last line proves worker-to-ZAP authentication from inside the worker
image; it prints only the version. Required variables, by name:
`ZAP_API_KEY` (root `.env`, shared with the zap container),
`ZAP_API_URL` (set by compose to `http://zap:8080`), `ZAP_API_TIMEOUT_SECONDS`,
`ZAP_ALLOW_PRIVATE_TARGETS` (keep `false`).

Register a `web_application` asset, include it in an authorization's scope,
approve, and queue a job with the `web-passive` profile. The worker runs
it only after the Day 7 revalidation passes. **No scan has been run against
any real site during development; do not point this at anything that is not
yours and explicitly authorized.**

### Troubleshooting

| Symptom | Cause |
| --- | --- |
| `adapter_unavailable: ZAP API is not configured` | `ZAP_API_URL` / `ZAP_API_KEY` missing where the worker runs (expected on the host and in tests) |
| `adapter_unavailable: ZAP API unreachable` | zap service not up or not on `vapt360_internal` |
| `execution_failed: ZAP rejected the API key` | key differs between the two containers, or was shorter than ZAP's own minimum |
| `unsupported_target: private, loopback or reserved` | lab target needs `ZAP_ALLOW_PRIVATE_TARGETS=true` for that deployment |
| `timed_out: ZAP spider did not finish` | raise `max_duration_minutes` or lower `spider_max_children`; large sites need more time |
| `invalid_output: unknown confidence` | a ZAP version with a new vocabulary; extend `CONFIDENCE_MAP` |
| zap container unhealthy | check `docker compose logs zap`; memory limit 1.5 GiB may be too low for big sites |

### Verified runtime (4 Nov 2026)

| Item | Verified value |
| --- | --- |
| Image / daemon | `ghcr.io/zaproxy/zaproxy:stable` (3.75 GB), ZAP **2.17.0**, Java 17, health `healthy` |
| Identity | `uid=1000(zap) gid=1000(zap)`; `CapEff` all zero; `NoNewPrivs 1`; not privileged; no Docker socket; no bind mounts |
| Filesystem | root read-only (`/`, `/zap`, `/usr`, `/etc`, `/home/zap` refuse writes); only three tmpfs are writable: `/tmp` 1777, `/home/zap/.ZAP` and `/zap/wrk` 1000:1000 0700; all tmpfs are `nosuid,nodev,noexec` and vanish with the container |
| Limits | 1.5 GiB memory, 1.5 CPU, 512 PIDs; no published port |
| Networks | `vapt360_zap_control` (internal) + `vapt360_scanner_egress` |
| Worker → ZAP | authenticated `core/view/version` → `2.17.0` from the real worker image; `pscan/view/recordsToScan` answers |
| Worker → PostgreSQL | `--once` run connects and reports `queue empty` |
| ZAP → PostgreSQL | blocked by name (unresolvable) and by `vapt360_db` IP (unroutable) |
| PostgreSQL → ZAP | cannot resolve `zap` |
| Internal networks → internet | blocked from `db` and `zap_control` |
| Wrong or missing API key | ZAP closes the connection without a response (no version, no `ascan`); the client reports it as `execution_failed: API key rejected or caller address not permitted` |
| Key hygiene | key absent from redacted text and from the settings repr; never in audit metadata |

### Network segmentation

```
host:5433 ── default ── postgres ── db (internal) ── worker ── zap_control (internal) ── zap
                                                        │                                  │
                                                        └──── egress_control (internal) ───┘
                                                                        │
                                                                  egress-proxy ── scanner_egress ── targets
```

`db`, `zap_control` and `egress_control` are Docker `internal` networks: no
gateway, no NAT. Neither the worker nor ZAP has a route to the internet;
ZAP has no route to the database. The only container on `scanner_egress`
is the egress proxy (see "Scanner egress proxy (Day 13)"). A running
`vapt360-postgres` created before `vapt360_db` existed must be attached once:
`docker network connect --alias postgres vapt360_db vapt360-postgres` (or
recreated with `docker compose up -d postgres`).

### Egress (resolved on Day 13)

Day 12 measured that ZAP, sitting directly on a plain bridge, could open
TCP connections to `host.docker.internal` and so to every port published on
this machine. ZAP is no longer on that bridge. It starts with
`-config network.connection.httpProxy.enabled=true` (host `egress-proxy`,
port 3128) and `-silent` (no update or add-on checks). Verified on the
running container (5 Nov 2026): the API reports the proxy setting, direct
connections to `1.1.1.1:443` and `192.168.65.254:5433` fail, and
`core/action/accessUrl` for `http://host.docker.internal:5433/` comes back
as the proxy's `403 Forbidden`.

### Limitations

* DNS rebinding and redirects cannot be detected by the worker (it performs
  no DNS); the egress proxy enforces destinations for every request.
* No authenticated crawling, no AJAX spider, no API-definition import.
* Findings are not persisted yet (ingestion milestone).

## Nuclei baseline templates (Day 13)

`nuclei-api` is the adapter behind the seeded `api-passive` profile. It runs
a fixed, reviewed set of low-impact [Nuclei](https://github.com/projectdiscovery/nuclei)
templates against an approved `api` asset, through the egress proxy.

| | |
| --- | --- |
| Nuclei | **v3.11.1**, MIT licence, `linux_amd64` release archive, SHA-256 `ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6` (matches the release's `nuclei_3.11.1_checksums.txt`); the image build fails on a mismatch |
| Templates | nuclei-templates **v10.5.1**, MIT licence, seven files vendored byte-exact in `scanner-templates/nuclei` with `MANIFEST.sha256`; no template is downloaded at build or run time |
| Location in the image | `/usr/local/bin/nuclei` (root-owned, 0755), `/opt/nuclei-templates` (root-owned, read-only) |
| Allowlist entry | `SCANNER_EXECUTABLES=nmap=/usr/bin/nmap;nuclei=/usr/local/bin/nuclei` (worker container only) |

### Who chooses what runs

Nobody at the API. `NucleiScanConfig` is a closed schema (`extra="forbid"`):

| Field | Default | Bounds | Reaches the command line as |
| --- | --- | --- | --- |
| `mode` | `passive` | only `passive` | nothing |
| `template_set` | `baseline-headers` | only `baseline-headers` | fixed `-t <file>` list |
| `max_requests_per_second` | 2 | 1–5 | `-rate-limit` |
| `request_timeout_seconds` | 5 | 1–10 | `-timeout` |
| `max_findings` | 100 | 1–500 | parser limit |
| `max_duration_minutes` | 10 | 5–60, run capped at 15 minutes | process timeout |
| `spec_source` | `asset_attribute` | `asset_attribute`, `none` | nothing |

There is no field for a template path, id, tag, severity filter, header,
credential, body, proxy, executable, flag or target. `max_duration_minutes`
keeps the 60-minute ceiling so the seeded profile stays valid without a
migration; the adapter caps the process at `NUCLEI_MAX_RUNTIME_SECONDS`
(900 s).

`baseline-headers` is three templates, three requests in total:
`http-missing-security-headers` (1 GET), `tech-detect` (1 GET),
`options-method` (1 OPTIONS). The four `ssl/*` templates are vendored and
verified but **not selectable** (`DISABLED_TEMPLATE_SETS`): measured with
the pinned binary, Nuclei's `ssl` protocol ignores `-proxy` and dials the
target directly, which the worker cannot do. They would always return
nothing, and an empty result that looks clean is worse than no check.

### The command

```
nuclei -silent -jsonl -omit-raw -duc -nc -no-stdin -no-interactsh
       -disable-unsigned-templates -retries 0 -c 1 -bulk-size 1
       -rate-limit <1..5> -timeout <1..10> -proxy http://egress-proxy:3128
       -t /opt/nuclei-templates/<file> ... -u <approved asset URL>
```

Every flag was checked against `nuclei -h` of the pinned binary and the
complete argv was dry-run in a container without a network.
`-disable-unsigned-templates` was tested with a modified copy of a vendored
template: Nuclei refused to load it. `-restrict-local-network-access` is
deliberately absent: with it Nuclei sent nothing through a proxy that lives
on a private Docker address and still exited 0 with empty output.

The proxy URL comes from `SCANNER_EGRESS_PROXY_URL` (server setting, fixed
in `docker-compose.yml`). If it is unset the adapter returns
`adapter_unavailable` and no process is started. If the proxy is down,
Nuclei itself exits 1 (`all proxies are dead`), reported as
`execution_failed`.

### Output handling

`parse_nuclei_jsonl` (`app/scanners/api/nuclei_results.py`):

* limits: 10 MiB total, 256 KiB per line, 5,000 lines examined, at most
  `max_findings` (hard cap 500), 10 references, 10 CVE ids, 2 KiB excerpt;
* a malformed, oversized or invalid line is counted and skipped; output with
  no usable record at all is `parsing_failed`;
* a match is kept only when `matched-at` has the approved target's exact
  origin (scheme, host, port); anything else is counted in
  `dropped_out_of_scope`;
* `request`, `response`, `curl-command` and `extracted-results` are never
  read into a finding. Evidence is the template id, matcher name and
  protocol type, redacted;
* fingerprint = SHA-256 of scanner id, template id, matcher name and the
  normalised location (origin + path, no query). Field order, timestamps and
  IP addresses do not change it;
* confidence is always `tentative`; a CVSS score without a versioned vector
  is dropped and counted, never invented.

Run metadata (audit event `execution.completed`) carries the Nuclei and
template versions, template set, parse counters and
`target_response_observed`. Nuclei exits 0 with no output both when nothing
matched and when the target never answered, so zero records means "nothing
observed", not "clean".

### Verified worker image (5 Nov 2026)

Run with the compose hardening flags (`--read-only --cap-drop ALL
--security-opt no-new-privileges --user vapt`):

| Check | Result |
| --- | --- |
| Identity | `uid=999(vapt)`, `CapEff=0`, `NoNewPrivs=1` |
| `nuclei -version` | `v3.11.1` |
| Templates | 7 files, `sha256sum -c MANIFEST.sha256` OK, directory not writable |
| Root filesystem | not writable; no `.env`, no tests, no Docker socket, no JWT secret |
| Nmap | `7.95`, still works (`-sT` against the container's own loopback) |
| Registry inside the image | `nuclei-api` implemented; argv as above; 600 s default timeout |
| Adapter on `host.docker.internal`, `169.254.169.254`, `10.0.0.5` | `unsupported_target`, nothing started |
| Nuclei aimed directly at `http://host.docker.internal:5433` | proxy log `TCP_DENIED/403` for both requests, no output |

### Status

Integration complete and tested with a fake process. **No live scan has
been run**: there is no authorized real target in this environment, and a
real scan needs explicit approval. Results are persisted by the Day 14
ingestion service (see "Finding management").

## Finding management (Day 14)

Completed scans now produce stored findings. One row in `findings` is one
unique issue on one asset; every scan that reports it adds a
`finding_occurrences` row; every status change adds a
`finding_status_changes` row. Nothing is ever deleted by the application.

### Identity (`app/scanners/identity.py`)

Adapters report *what they saw*; identity is computed centrally.

* **Fingerprint v2** = SHA-256 of `v2 | asset id | scanner | rule id (or
  marked title) | normalised location | identity_extra`. The normalised
  location drops credentials, query string, fragment, default port and
  trailing slash, lowercases scheme and host, keeps path case, and anchors
  `host:port/proto` locations of domain/host/IP assets to the asset itself so
  a DNS change does not create a new finding. `identity_extra` is the ZAP
  parameter or the Nuclei matcher, so two parameters are two findings while
  `?q=1` and `?q=2` are one. Unique per asset: `(asset_id, fingerprint)`.
* **Correlation key** groups findings from different scanners that describe
  the same weakness on the same origin (`WEAKNESS_MAP`, or exactly one CVE).
  Grouping only: rows are never merged, and CWE is never consulted.
* `identify(finding, asset_type=, asset_target=)` is the authoritative call;
  persistence uses it with the asset row from the database.

### Ingestion (`app/services/finding_service.py`)

`ingest_result(db, job, result)` runs inside the worker's job transaction,
after the lease has been re-confirmed and before the job is marked
completed. It checks that result and job belong together, skips synthetic
results entirely, and for every finding:

1. computes identity with the real asset context;
2. upserts the canonical row with `INSERT … ON CONFLICT (asset_id,
   fingerprint) DO UPDATE` (descriptive columns refreshed; identity,
   history and analyst-owned status columns untouched);
3. inserts one occurrence with `ON CONFLICT (finding_id, scan_job_id) DO
   NOTHING`, so re-ingesting a job changes nothing;
4. only when an occurrence was created: `occurrence_count + 1`,
   `last_seen_at = greatest(old, new)`, `last_scan_job_id = job`;
5. reopens a `resolved` finding that is reported again (system actor, history
   row). `confirmed`, `in_progress`, `accepted_risk` and `false_positive` are
   preserved; a finding **absent** from a later scan is never touched.

Evidence: only `excerpt` evidence is read; each part and the join are passed
through `redact_text` again, cut at 2,000 characters, and hashed exactly as
stored (`evidence_sha256`). Requests, responses, curl commands and extracted
values never had a column. Occurrence metadata is a flat object of short,
non-secret scalars. The legacy `findings.evidence` column is left unused.

Location: the stored `findings.location` goes through
`identity.safe_location()` at ingestion, whatever the parser produced. For a
URL that keeps `scheme://host[:port]/path` and drops userinfo credentials,
the query string and the fragment — where session tokens and API keys travel
— so `https://example.com/account?token=…#session` is stored, shown and
searched as `https://example.com/account`. Identity already ignored those
parts, so fingerprints are unchanged. `host:port/proto` and file-style
locations are kept as they are.

Severity provenance: `scanner_severity` keeps the tool's own label
("Medium", "2", "info"), `severity` the mapped value, `severity_source`
whether it came from the scanner, a CVSS vector or a default. Unknown labels
are rejected by the parsers before ingestion.

Audit: `findings.ingested` (counts only: created, updated, occurrences,
duplicates, reopened, skipped, failed) precedes `execution.completed`. If
ingestion raises, the transaction is rolled back and the job fails with
`findings.ingestion_failed`; it is never completed with partial data. The
worker's lease keeper stays alive through ingestion and completion (not only
while the adapter runs); if ownership is lost at any point before the commit
the whole transaction is rolled back and only `worker.lease_lost` is
recorded.

### Lifecycle (`app/services/finding_lifecycle.py`)

```
open ──► confirmed | in_progress | resolved | accepted_risk | false_positive
confirmed ──► in_progress | resolved | accepted_risk | false_positive
in_progress ──► confirmed | resolved | accepted_risk | false_positive
resolved | accepted_risk | false_positive ──► open
```

`open` is shown as "New" in the UI. Closing verdicts (`resolved`,
`accepted_risk`, `false_positive`) require a reason of at least 3
characters. Each real transition writes a history row with actor, reason and
time and updates `status_changed_*`, `resolved_at` (set exactly while
resolved), `risk_accepted_until` (only while accepted) and `reopened_count`.
Asking for the current status is a no-op. `expire_risk_acceptances()` is a
deliberate operation (no timer) that reopens acceptances whose expiry has
passed; expiry never resolves anything.

Concurrency: `PATCH /findings/{id}/status` loads the row with `SELECT … FOR
UPDATE` (`get_finding(..., for_update=True)`), so two analysts acting at once
are serialised: the second request validates against the status the first
one committed (a repeat is a no-op, an illegal follow-on is refused) and the
history never gets a duplicated transition. In the UI the acceptance expiry
is a local calendar day, stored as the end of that day in the analyst's
timezone (`utils/riskAcceptance.ts`), so "today" is always in the future.

### API

| Method and path | Role | Notes |
| --- | --- | --- |
| `GET /api/v1/findings` | any authenticated | filters `project_id`, `asset_id`, `severity[]`, `status[]`, `scanner`, `search` (literal substring on title, location, rule id); `sort`, `order`, `limit` ≤ 200, `offset` |
| `GET /api/v1/findings/summary` | any authenticated | counts by status, severity (all and active), scanner, assets affected |
| `GET /api/v1/findings/{id}` | any authenticated | detail incl. latest redacted excerpt, hash, `evidence_seen_at`, `evidence_scan_job_id`, `correlated_count`, `project_name`, `comment_count` |
| `GET /api/v1/findings/{id}/occurrences` | any authenticated | newest first, paginated; per-occurrence excerpt, hash, metadata |
| `GET /api/v1/findings/{id}/history` | any authenticated | chronological, with the actor's e-mail |
| `PATCH /api/v1/findings/{id}/status` | analyst, admin | body `status`, `reason`, `risk_accepted_until`, optional `expected_status` (409 if the status changed since it was loaded); writes `finding.status_changed` audit |
| `GET /api/v1/findings/{id}/comments` | any authenticated | oldest first, paginated (`limit` ≤ 200); author e-mail and name |
| `POST /api/v1/findings/{id}/comments` | analyst, admin | body `{"body": "..."}`; 201; append-only (no PATCH/DELETE route); writes `finding.comment_added` audit without the text |

### Finding review (Day 24)

* **Comments** (`finding_comments`, migration `f4a1c9e7b2d6`): plain-text
  analyst notes, 1–4000 characters (DB CHECK and service), CRLF normalised,
  trailing spaces trimmed, runs of blank lines collapsed, control characters
  (incl. NUL) rejected. Secrets matching the evidence redaction patterns are
  replaced with `[REDACTED]` before storage and the create response says so
  (`redacted: true`). Never parsed as HTML or Markdown; the UI renders the
  text as a text node. Append-only: a correction is a new comment.
  `author_id` is set NULL if the user is removed; comments cascade with the
  finding.
* **Stale updates**: the UI sends `expected_status`; if another analyst
  changed the status first the server answers 409, nothing is written, and
  the UI reloads the finding. The row lock (`FOR UPDATE`) still serialises
  concurrent requests; `expected_status` adds the "you were looking at an
  old state" check on top. Omitting it keeps the Day 14 behaviour.
* **Evidence read path**: excerpts in detail and occurrence responses are
  re-redacted and re-bounded (2,000) on the way out and occurrence metadata
  is re-filtered with `safe_metadata`, so a row written by any path other
  than ingestion still cannot leak a credential. No raw artefact, file path
  or download exists; analyst-uploaded evidence is not supported (it would
  need a storage design, see `docs/day24-finding-review-report.md`).
* Status values and the transition table are unchanged; "reopened" is the
  transition back to `open` (counted in `reopened_count`).

Authorization limitation (unchanged design): roles are global, there is no
project membership table. "Project scoping" means every list and summary
can be filtered to a project that must exist; any signed-in user can read
any project's findings, as with assets and scan jobs today.

### Frontend

`frontend/src` gained a login form, an auth context (`components/auth/AuthProvider.tsx`,
`hooks/useAuth.ts`), token handling in `services/api.ts` (memory +
`sessionStorage` mirror, 15-minute tokens, no refresh flow; sessionStorage is
not an XSS defence and is documented as such), a typed client
`services/findings.ts`, the Vulnerabilities page (`pages/Findings.tsx`:
filters, search, pagination, detail panel with evidence, occurrences,
history and status changes; Day 24 added per-detection evidence and metadata
(`components/findings/EvidencePanel.tsx`), analyst comments
(`components/findings/FindingComments.tsx`), confirmation for closing and
reopening, stale-update handling and explicit "not provided" / "none
recorded" values via `utils/findingReview.ts`) and a dashboard that reads severity counts and
recent findings from the API. Statistics, scan activity and module cards are
still demonstration data and are labelled as such.

## Scan history, reruns and comparison (Day 26)

`app/services/scan_history_service.py`; routes in `app/api/routes/scan_jobs.py`.

| Method and path | Role | Notes |
| --- | --- | --- |
| `GET /api/v1/projects/{id}/scan-jobs` | analyst, admin | Day 20 list, extended: `status` (repeatable), `asset_id`, `module`, `scanner`, `requested_by_id`, `queued_from`/`queued_to` (dates), `order` (`desc`/`asc` by queue time), `limit` ≤ 200, `offset`; total in `X-Total-Count`. Rows add `finding_count` (occurrences; null unless completed), `requested_by_name`, `profile_key`, `profile_name`; `error_message` is redacted on read |
| `POST /api/v1/scan-jobs/{id}/rerun` | analyst, admin | 201 with a NEW queued job; `scan_job.rerun` audit. 409 when the original assessment cannot be reproduced (see below) or is not authorized now |
| `GET /api/v1/projects/{id}/scan-jobs/{job_id}/comparison?baseline_job_id=` | analyst, admin | Read-only comparison; `category`, `limit` ≤ 500, `offset`. 404 for a job outside the project (same as unknown), 409 incompatible, 422 same job / baseline not earlier |

**Rerun.** Only finished jobs (completed, failed, cancelled). The new job is
created through the normal `create_scan_job` path, so the current
authorization, current scope approval, profile enabled state and asset/profile
compatibility are evaluated now; the original job's authorization is never
reused and the original row and audit trail are not touched. Refused (409)
if: the asset or profile is gone; the profile now uses another adapter or
module; the adapter is not implemented (a planned adapter); the original
effective configuration no longer re-validates identically; the asset target
differs from the original job's or the current approval's snapshot; for
`openapi-checks`, the current specification's SHA-256 differs from the one the
original job recorded (or none was recorded).

**Comparison.** Both jobs completed, same project, asset, module and scanner;
the baseline finished first. Identity is the finding row (asset +
normalised fingerprint), matched through `finding_occurrences`. Categories:
`new`, `reopened` (system reopen recorded between the two scans),
`severity_increased` / `severity_decreased` / `unchanged` (together
`persisting`; per-run occurrence severities), `no_longer_observed` (a
resolution *candidate*; `analyst_verdict` is set only when an analyst closed
the finding). Warnings: different profiles or configuration, scanner version,
OpenAPI document, fingerprint versions. Nothing is written.

**Scope fix (Day 26).** `scope_service.evaluate_asset` now also requires the
asset's current target to equal the target in the approved snapshot (reason
`target_changed_since_approval`); job creation and worker re-validation both
use it. `approve_scope` accepts a re-approval when (and only when) an approved
target changed, invalidating the old approval with that reason.

## PDF reports (Day 25)

`app/reports/` builds a vulnerability assessment PDF from the project's own
records: `context.py` (read-only, project-scoped, sanitised context),
`renderer.py` (Jinja2 with autoescape + `StrictUndefined`; WeasyPrint with a
URL fetcher that refuses every URL), `templates/report.html.j2` and
`templates/report.css`.

| Method and path | Role | Notes |
| --- | --- | --- |
| `POST /api/v1/projects/{id}/reports/preview` | analyst, admin | counts the report would contain (severity, status, assets selected / authorized / assessed, scan period, `too_large`) |
| `POST /api/v1/projects/{id}/reports/pdf` | analyst, admin | `application/pdf`, `Content-Disposition: attachment; filename="VAPT360-Report-<client>-<project>-<YYYYMMDD>.pdf"` (ASCII slug), `Cache-Control: no-store`, `X-Report-Id`; writes `report.generated` audit (ids and counts only) |

Body (all optional, `extra="forbid"`): `severities[]`, `statuses[]`,
`asset_ids[]` (≤ 200, each must belong to the project, else 422 without
detail), `detected_from` / `detected_to` (findings present in the window),
`include_evidence`, `include_comments`, `include_status_history`,
`classification` (`Confidential` | `Restricted` | `Internal`).

* Sections: cover, contents, assessment overview (authorized scope versus
  assets actually assessed), executive summary, severity distribution,
  detailed findings (evidence, comments, review history), remediation summary,
  scope notes. Missing data is labelled ("Not provided by the scanner"); no
  risk score, CVE detail or remediation is invented; "no findings" is never
  presented as "secure".
* Every scanner- or analyst-supplied string is redacted again with the
  evidence patterns, stripped of control characters and bounded while the
  context is built. Reviewer identity is the user's full name, never e-mail.
* Bounds: ≤ 300 findings and ≤ 800,000 characters of included text per
  report (422 with guidance otherwise); about 0.1 s per page, worst case
  ~30 s. Comments ≤ 20 and history ≤ 30 newest per finding.
* The PDF is produced in memory and returned once; nothing is written to
  disk or stored. Rendering errors return a generic 500 with the report id;
  a host without WeasyPrint's native libraries returns 503.
* Dependencies (`requirements.txt`): Jinja2, WeasyPrint (+ pure-Python
  deps); pypdf for tests. WeasyPrint needs Pango/HarfBuzz/fontconfig:
  Debian `apt-get install libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b
  fonts-dejavu-core`; Windows MSYS2 `pacman -S mingw-w64-x86_64-pango`, then
  set `PDF_NATIVE_LIBRARY_DIR=C:\msys64\mingw64\bin` (or
  `WEASYPRINT_DLL_DIRECTORIES`) for the API and the test run. Fonts come from
  the host; nothing is downloaded.

## Scanner egress proxy (Day 13)

`infra/egress-proxy` builds a Squid 6.13 image (Debian package, GPL-2.0+,
on the same `python:3.12-slim` base as the worker). It is the only
container on `scanner_egress`; ZAP and the worker reach it over the
internal `egress_control` network and have no other route out.

Policy (`squid.conf`, first match wins, default deny):

1. deny the cache manager;
2. deny every port except 80 and 443; `CONNECT` only to 443;
3. deny internal-looking names (`.localhost .local .internal .lan .home .arpa`);
4. deny, **after the proxy resolves the name itself**, `0.0.0.0/8`,
   `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16` (cloud
   metadata), `172.16.0.0/12`, `192.168.0.0/16` (includes the Docker Desktop
   host gateway), documentation, benchmarking, multicast and reserved
   ranges, and IPv6 loopback, link-local, unique-local, NAT64 and multicast;
5. allow clients on private Docker subnets; deny everything else.

No cache, no `Via` or `X-Forwarded-For`, one log line per request (allowed
and denied) on the container's stdout. The container runs as `proxy`
(uid 13) from the first process, read-only root, `cap_drop: ALL`,
`no-new-privileges`, 256 MiB, no published port.

```powershell
docker compose --profile egress up -d egress-proxy
docker logs vapt360-egress-proxy
```

### Verified matrix (5 Nov 2026, throwaway container on `egress_control`)

| Path | Result |
| --- | --- |
| Direct `example.com:443`, `1.1.1.1:443`, `8.8.8.8:53`, `192.168.65.254:5433` | all blocked (no route, no DNS) |
| Proxy `GET http://example.com/`, `CONNECT example.com:443` | 200 |
| Proxy to `127.0.0.1`, `localhost`, `10.0.0.1`, `172.16.0.1`, `172.17.0.1`, `192.168.1.1`, `192.168.65.254`, `host.docker.internal`, `gateway.docker.internal`, `169.254.169.254`, `100.64.0.1`, `0.0.0.0`, `[::1]`, `[fe80::1]`, `[fd00::1]`, `[::ffff:10.0.0.1]`, `[::ffff:127.0.0.1]` | 403 |
| Proxy to other containers (`zap`, `vapt360-zap`, `egress-proxy`) | 403 |
| Proxy to public names that resolve privately (`localtest.me`, `10.0.0.1.nip.io`, `169.254.169.254.nip.io`) | 403 |
| Proxy to ports 22, 5433, 8080, 8443; `CONNECT` to port 80 | 403 |

45 checks, all passed. The two allowed checks were one plain request each to
`example.com`; no scanner was pointed at a public host.

### Residual risks

* **DNS rebinding race.** Squid applies `dst` to the address it resolved and
  caches the answer, but a hostile DNS server with very short TTLs could in
  principle answer differently between the check and the connect. The
  adapter-level target check and the per-request policy make this narrow,
  not impossible. A proxy that pins the checked address for the connection
  would close it.
* **Other public hosts.** The proxy limits *where not* to go, not *only the
  approved target*. A redirect to another public site is followed by the
  proxy; the parser then drops any match that is not on the approved origin,
  and the vendored templates only follow same-host redirects.
* **Raw TLS and non-HTTP protocols** cannot leave at all. That is why the
  `ssl/*` templates are disabled.

## Testing

```powershell
python -m pytest
```

pytest needs `TEST_DATABASE_URL` pointing at a **separate** database whose
name contains a test marker (for example `vapt360_test`). Without one it refuses
to start, and it never falls back to `DATABASE_URL` (`tests/db_guard.py`). It
migrates that database to head once per session, and every test runs in a
transaction that is rolled back, so nothing is left behind. To create the test
database once:

```powershell
docker exec vapt360-postgres psql -U vapt360 -d postgres -c "CREATE DATABASE vapt360_test"
```

Covered: registration, duplicate and case-variant e-mails, login success and
failure modes, inactive accounts, valid, forged, unsigned, wrong-type and
expired tokens, missing headers, role enforcement on every client and project
route, validation of bodies, UUIDs and dates, duplicate names, safe deletion,
and that `password_hash` and user e-mails never appear in responses. Day 7
adds authorization lifecycle, scope rules, approval versioning and history,
cross-project integrity at the database level, timezone handling, the
scanner validation contract, `is_in_scope` synchronisation, and proof that
no scan jobs are created by any authorization API. Day 8 adds profile
listing and config validation, scan-job creation with every refusal path,
the authorization integration, lifecycle transitions, cancellation rules,
queue failure handling, duplicate-submission protection and worker claims.
Day 9 adds the adapter contract, registry, severity mapping, finding
normalization and fingerprints, evidence metadata, and the mock adapter
including proof that it performs no subprocess, network or database writes.
Day 10 adds worker claiming, leases and recovery, every revalidation
refusal, the mock end-to-end run, the process runner (allowlist, argv
validation, timeout, output limits, redaction, environment isolation), and
the audit trail and its read-only API. Day 11 adds lease renewal during
execution, the Nmap adapter (command construction, forbidden flags, target
limits, timeout, exit codes, XML parsing, inventory, rule-derived findings)
and worker integration with a fake runner; no test starts nmap. Day 12
adds the ZAP adapter, client and parser with a scripted fake daemon; no test
opens a network connection. Day 13 adds the Nuclei configuration, template
allowlist and manifest, argv construction, JSONL parser (limits, origin
filtering, secret-bearing fields, fingerprints), adapter failure mapping,
fail-closed proxy behaviour and worker integration with a fake runner; no
test starts nuclei. Day 14 adds central identity (65), the finding tables
and the migration round trip (41), ingestion incl. a two-connection race
and worker integration (24), lifecycle (22) and the findings API (22).

## Database

Start PostgreSQL from the repository root: `docker compose up -d`.

Schema changes are applied **only** through Alembic. The application never
calls `create_all()`.

```powershell
alembic upgrade head                       # apply all migrations
alembic current                            # show the revision the DB is at
alembic history                            # list revisions
alembic check                              # fail if models and DB schema differ
alembic revision --autogenerate -m "msg"   # generate a migration after model changes
alembic downgrade -1                       # roll back one revision
```

Always read an autogenerated script before applying it.

### Schema (revision `a3c368f65aad`)

```
users ──< clients ──< projects ──< assets ──< scan_jobs ──< findings
  │                      │            │                        │
  │ created_by (SET NULL)│            └──────── asset_id ──────┘
  └─ requested_by (SET NULL) on scan_jobs
```

| Table       | Key columns                                                        | Delete rule                           |
| ----------- | ------------------------------------------------------------------ | ------------------------------------- |
| `users`     | email (unique), full_name, password_hash, role, is_active          |                                       |
| `clients`   | name (unique), industry, contact_*, notes, created_by_id           | user removed → created_by SET NULL    |
| `projects`  | client_id, name, status, start/end_date, created_by_id             | client removed → CASCADE              |
| `assets`    | project_id, name, asset_type, target, is_in_scope                  | project removed → CASCADE             |
| `scan_jobs` | project_id, asset_id, profile_id, module, scanner, status, config, authorization_id, scope_approval_id, queue_reference, lifecycle timestamps | project or asset removed → CASCADE; profile RESTRICT |
| `findings`  | scan_job_id, asset_id, title, severity, status, cvss_score, cwe_id | scan job or asset removed → CASCADE   |
| `authorizations` | project_id, reference, authorized_party, valid_from/until, status, revoked_* | project removed → CASCADE |
| `scope_entries` | authorization_id, asset_id, project_id, decision, reason | authorization or asset removed → CASCADE |
| `scope_approvals` | authorization_id, version, approved_by_*, snapshots, invalidated_at | authorization removed → CASCADE |
| `scan_profiles` | key (unique), name, module, scanner_adapter, config, is_enabled | referenced by jobs → RESTRICT |
| `audit_events` | occurred_at, event_type, actor_type, actor_id, worker_id, project_id, scan_job_id, asset_id, outcome, detail, metadata | subjects removed → SET NULL (event kept) |

Conventions:

* UUID v4 primary keys (client-generated, `gen_random_uuid()` server default).
* `created_at` / `updated_at` are `timestamptz`, maintained by the database.
* Status and severity columns are `VARCHAR(32)` with a named CHECK constraint
  instead of native PostgreSQL enums, so adding a value is a one-line
  constraint change rather than an `ALTER TYPE`.
* Constraint names follow `pk_`, `fk_`, `uq_`, `ck_`, `ix_` prefixes
  (see `NAMING_CONVENTION` in `app/db/base.py`), so migrations can drop them
  by name.
* Unique: `(projects.client_id, name)`, `(assets.project_id, target)`.
* Cross-project integrity is enforced by composite foreign keys, not just by
  application code:
  * `scan_jobs (asset_id, project_id) → assets (id, project_id)` guarantees a
    scan job only targets an asset inside its own project.
  * `findings (scan_job_id, asset_id) → scan_jobs (id, asset_id)` guarantees a
    finding is attached to the asset its scan job actually ran against.
  * The supporting unique constraints are `uq_assets_id_project_id` and
    `uq_scan_jobs_id_asset_id`. The single-column `asset_id` and `scan_job_id`
    FKs they imply are intentionally not declared separately.
* `role` and every `status` column have a database-side default matching the
  ORM default (`analyst`, `planning`, `queued`, `open`), so raw SQL inserts
  behave the same as ORM inserts.
* Only `password_hash` is stored for users; hashing is introduced with the
  authentication work.
