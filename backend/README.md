# SecureRoot VAPT360 — Backend

FastAPI + SQLAlchemy 2 + Alembic on PostgreSQL 16. All commands are for
Windows PowerShell, run from the `backend/` directory with the venv active.

## Layout

```
app/
├── main.py            FastAPI app, CORS, /, /health, /health/db, mounts /api/v1
├── cli.py             Operational commands (create-admin)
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
python -m app.cli create-admin --email admin@yourdomain.com --full-name "Site Admin"
```

The password is prompted twice and never passed on the command line. For
automation, pipe it in: `echo <password> | python -m app.cli create-admin ... --password-stdin`.
The same validation rules as the API apply. Self-registration is **off by
default**; set `ALLOW_PUBLIC_REGISTRATION=true` only while analysts are being
onboarded, then remove it again.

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
| CLOUD | `cloud_account` | AWS: 12-digit account id. Azure: subscription GUID. GCP: project id. | `provider`: `aws`, `azure` or `gcp`. Optional `region`. Credentials are never accepted. |

`web_application`, `host`, `kubernetes_cluster` and `other` remain in the
enum for later modules but cannot be registered through this API yet (422).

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
   domain, ip_address, network_range, host; `public_cloud`: cloud_account;
   `private_cloud`: kubernetes_cluster).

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
`mobsf-static`, `nmap-discovery`, `prowler`, `kubescape`) and holds a
`config` validated against that module's closed schema
(`app/schemas/scan_profile.py`). Schemas use `extra="forbid"`, so only the
listed keys exist: enumerations, bounded integers, booleans and short
lowercase identifier lists. There is no field that can hold a command, an
executable path, a script or a credential, and any key containing
`secret`, `password`, `token`, `credential`, `private` or `api_key` is
rejected outright.

| Key | Module | Adapter | Asset types | Defaults |
| --- | --- | --- | --- | --- |
| `web-passive` | web | zap-baseline | domain, web_application | passive, depth 3 |
| `api-passive` | api | nuclei-api | api | passive, 5 req/s |
| `mobile-static` | mobile | mobsf-static | mobile_application | static only |
| `network-discovery` | network | nmap-discovery | domain, host, ip_address, network_range | top-100, polite, no service probes |
| `public-cloud-cis-l1` | public_cloud | prowler | cloud_account | CIS level 1 |
| `private-cloud-cis` | private_cloud | kubescape | kubernetes_cluster | CIS |

All six are seeded by migration `7de083dd1c5c` with fixed ids, enabled, and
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
| `zap-baseline` | web | http_api | planned |
| `nuclei-api` | api | subprocess | planned |
| `openapi-checks` | api | import | planned |
| `mobsf-static` | mobile | http_api | planned |
| `nmap-discovery` | network | subprocess | planned |
| `greenbone-import` | network | import | planned |
| `prowler` | public_cloud | subprocess | planned |
| `kubescape` | private_cloud | subprocess | planned |
| `private-cloud-import` | private_cloud | import | planned |
| `mock` | web (any asset type) | import | implemented, **synthetic** |

Planned adapters are `PlannedAdapter` instances whose `execute` and `parse`
raise `AdapterUnavailable`. The six seeded profiles all point at planned
adapters and keep reporting `adapter_implemented: false`.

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

* No adapter executes anything; the worker milestone must implement
  `execute`/`parse` per tool and the revalidation step above.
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
| Executable allowlist | yes | `SCANNER_EXECUTABLES=name=/abs/path;...`; callers pass the *name*, never a path; empty by default so nothing can start |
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
  to running jobs is worker-milestone work).
* `WORKER_MAX_CONCURRENCY` is recorded but the worker processes one job at
  a time; run several worker processes for parallelism.
* Memory, CPU, filesystem and network limits exist only in the container
  configuration, not when the worker is run directly on a host.

### Testing

```powershell
python -m pytest
```

If `TEST_DATABASE_URL` is set, pytest migrates that database to head once and
uses it; otherwise it uses `DATABASE_URL`. In both cases every test runs in a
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
the audit trail and its read-only API.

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
