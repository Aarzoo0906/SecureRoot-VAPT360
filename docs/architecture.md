# SecureRoot VAPT360: architecture

Handover reference for the system as it stands at the end of Phase 1
(2026-11-23). For running it locally, see
[development-setup.md](development-setup.md).

Related documents:

| Topic | Document |
| --- | --- |
| Organisations, roles, row-level security, identity lifecycle | [multi-tenancy.md](multi-tenancy.md) |
| Security controls | [security.md](security.md) |
| User administration | [user-administration.md](user-administration.md) |
| Scanner adapters and the worker | [scanners-and-worker.md](scanners-and-worker.md) |
| Findings lifecycle and triage | [vulnerability-management.md](vulnerability-management.md) |
| Frontend request, data-loading and navigation rules | [frontend-conventions.md](frontend-conventions.md) |
| Testing | [testing.md](testing.md) |
| Backend reference (per-feature detail) | [../backend/README.md](../backend/README.md) |

## 1. Purpose and capabilities

SecureRoot VAPT360 is a multi-tenant platform for managing authorised
vulnerability assessments. Analysts record clients, projects and assets,
record written authorisation and an approved scope, queue scans that run in
an isolated worker, review normalised findings and produce PDF reports.

There are four assessment categories:

| Category | How results are produced | Adapter module |
| --- | --- | --- |
| Web | OWASP ZAP baseline (passive) through the internal ZAP daemon; restricted Nuclei templates | `app/scanners/web/` (`zap_baseline.py`), `app/scanners/api/nuclei.py` |
| API | OpenAPI specification import and endpoint inventory; offline checks over the imported specification; allowlisted Nuclei templates | `app/scanners/api/` (`openapi_checks.py`, `nuclei.py`) |
| Mobile | APK upload and static analysis through the internal MobSF service | `app/scanners/mobile/` |
| Network | Nmap discovery; Greenbone results **import only** (an uploaded XML report is parsed; Greenbone is never run by the platform) | `app/scanners/network/`, `app/scanners/imports/greenbone.py` |

Public and private cloud scanning (Prowler, Kubescape, VMware) was removed in
Phase 1 (migration `a1d4c7e2b9f3_retire_cloud_scan_profiles`; see the comment in
`app/scanners/registry.py`). Historical cloud rows still load read-only.

Other platform capabilities: organisations with four roles (Super Admin,
Organisation Admin, Security Analyst, Viewer), invitations and password
reset, project membership, scan history and comparison, finding review with
comments and status history, an append-only audit log, persisted PDF reports
with retention, and a worker liveness registry.

## 2. Major modules

| Module | Location | Responsibility |
| --- | --- | --- |
| Web SPA | `frontend/src` | All user screens; talks only to `/api/v1` and `/health` |
| HTTP API | `backend/app/main.py`, `backend/app/api` | FastAPI app, CORS, `/health`, `/health/db`, routers under `/api/v1` |
| Domain services | `backend/app/services` | Business rules, authorisation checks, queue submission, finding ingestion |
| Persistence | `backend/app/models`, `backend/app/db`, `backend/alembic` | SQLAlchemy models, session and RLS context, migrations |
| Scanner adapters | `backend/app/scanners` | One adapter per tool behind a common contract and registry |
| Scan worker | `backend/app/workers` | Claims queued jobs, revalidates scope, runs adapters, records results |
| Reports | `backend/app/reports` | Report context, Jinja2 template, WeasyPrint rendering |
| Operator CLI | `backend/app/cli.py` | Account bootstrap and retention |
| Infrastructure | `docker-compose.yml`, `infra/` | PostgreSQL, worker, ZAP, MobSF, egress proxy, lab targets |
| Optional feature modules | `backend/app/modules` | Modules mounted only when their feature flag is on, advertised by `GET /api/v1/modules`. Currently three, each off by default: SBOM Management (`FEATURE_SBOM_ENABLED`), see [sbom-management.md](sbom-management.md); SBOM vulnerability intelligence and analysis (`FEATURE_SBOM_VULNERABILITIES_ENABLED`, needs SBOM), see [vulnerability-intelligence.md](vulnerability-intelligence.md); VEX and analyst review (`FEATURE_SBOM_VEX_ENABLED`, needs both), see [vex.md](vex.md) |

## 3. Technology stack

Versions below are copied from `frontend/package.json`,
`backend/requirements.txt`, `backend/requirements-dev.txt`,
`docker-compose.yml` and `backend/Dockerfile.worker`. Caret ranges are as
declared; the exact installed versions are in `frontend/package-lock.json`.

### Frontend dependencies (`frontend/package.json`)

| Package | Declared version |
| --- | --- |
| react | ^19.3.1 |
| react-dom | ^19.3.1 |
| tailwindcss | ^4.3.3 |
| @tailwindcss/vite | ^4.3.3 |
| lucide-react | ^1.65.0 |
| recharts | 2.15.4 |

Frontend dev dependencies: vite ^8.3.5, @vitejs/plugin-react ^6.1.2,
typescript ~5.9.3, eslint ^10.13.0, @eslint/js ^10.0.1, typescript-eslint
^8.72.0, eslint-plugin-react-hooks ^7.1.1, eslint-plugin-react-refresh
^0.5.7, globals ^17.13.0, @playwright/test 1.65.0, @types/node ^24.19.2,
@types/react ^19.3.0, @types/react-dom ^19.3.0.

### Backend dependencies (`backend/requirements.txt`)

| Area | Package and pinned version |
| --- | --- |
| Web framework | fastapi 0.162.0, starlette 1.10.0, uvicorn 0.54.0 |
| Validation and settings | pydantic 2.14.2, pydantic_core 2.50.2, pydantic-settings 2.16.2, email-validator 2.3.0, python-dotenv 1.2.4 |
| Database | SQLAlchemy 2.1.6, alembic 1.20.1, psycopg[binary] 3.3.6 |
| Reports | Jinja2 3.1.6, weasyprint 70.0 (plus pure-Python dependencies such as pydyf 0.13.0, fonttools 4.68.0, pillow 13.0.0) |
| Other | PyYAML 6.0.3 (OpenAPI parsing), httpx 0.28.1 |

### Security libraries

| Package | Version | Use |
| --- | --- | --- |
| argon2-cffi | 25.1.0 (argon2-cffi-bindings 26.1.0) | Argon2id password hashing (`app/core/security.py`) |
| PyJWT | 2.15.1 | HS256/HS384/HS512 access tokens (`app/core/security.py`) |

### Database

PostgreSQL 16 (`postgres:16-alpine`, pinned by digest in `docker-compose.yml`),
accessed through the psycopg 3 driver. Schema changes are made only through
Alembic; the application never calls `create_all()`.

### Infrastructure

| Component | Version / image | Source |
| --- | --- | --- |
| Docker Compose | Compose v2 (Docker Desktop on the dev machine) | `README.md` |
| Worker image base | `python:3.12-slim` | `backend/Dockerfile.worker` |
| Egress proxy | Squid from the Debian package on `python:3.12-slim`; version (unverified) | `infra/egress-proxy/Dockerfile` |
| Lab targets | `python:3.12-slim`, pinned by digest, standard library only | `docker-compose.yml`, `infra/lab/` |

### Scanner integrations

| Tool | Version | How it runs |
| --- | --- | --- |
| OWASP ZAP | 2.17.0 (`ghcr.io/zaproxy/zaproxy:stable`, pinned by digest) | Separate container, REST API on `zap_control` |
| MobSF | v4.6.4 (pinned by digest) | Separate container, REST API on `mobsf_control` |
| Nuclei | 3.11.1 (`NUCLEI_VERSION` build arg, SHA-256 checked) | Subprocess inside the worker image; vetted templates in `/opt/nuclei-templates` |
| Nmap | Debian package in the worker image; version (unverified) | Subprocess inside the worker image |
| Greenbone | n/a | Import of an uploaded XML report only |

### Dev and test tools

`backend/requirements.txt` also carries pytest 9.2.0, pypdf 7.0.1 (PDF text
extraction in tests) and httpx. `backend/requirements-dev.txt` adds
pytest-cov 7.0.0 and coverage 7.17.4; it is not installed in any image. The
frontend uses `node --test` for unit tests, ESLint, `tsc -b` and Playwright
(`frontend/e2e`, `frontend/e2e-live`).

## 4. High-level architecture

* The browser loads a single-page application (React, custom hash routing).
  The SPA calls the FastAPI backend at `/api/v1` with a Bearer access token.
* The API reads and writes PostgreSQL. It never starts scanners. Queuing a
  scan inserts a `scan_jobs` row (`QUEUE_BACKEND=database`, the only
  available value; `redis_rq` is reserved and not implemented).
* A separate **worker** container polls that table. It claims the oldest
  queued job with `SELECT ... FOR UPDATE SKIP LOCKED`, takes a lease
  (`lease_expires_at`, default `WORKER_LEASE_SECONDS=900`), renews it while
  running and writes heartbeats (`WORKER_HEARTBEAT_SECONDS=30`) to
  `worker_instances`. Jobs whose lease expired are failed by
  `recover_stale_jobs`; nothing is retried automatically.
* The worker reaches ZAP and MobSF over their REST APIs on internal Docker
  networks. Nmap and Nuclei run as subprocesses inside the worker image,
  started only through the allowlisted `ProcessRunner`
  (`app/workers/execution.py`, `SCANNER_EXECUTABLES`).
* Outbound scanner traffic from ZAP and Nuclei goes through the
  **egress proxy** (Squid, default-deny policy in
  `infra/egress-proxy/squid.conf`: ports 80/443 to public addresses only). It
  is the only container on a network with a route out.
* **Lab containers** (`lab-web`, `lab-net`) are deliberately weak targets on
  the internal `scanner_lab` network (10.250.250.0/24), used for live
  validation only.

In development the **API and the frontend run on the host**, not in Compose:
uvicorn on `127.0.0.1:8000` and the Vite dev server on `127.0.0.1:5173`. The
API reaches PostgreSQL through the loopback-only published port. Containerising
the API and frontend for production is Phase 2 work.

### Component and network diagram (`docker-compose.yml`)

```mermaid
flowchart LR
    subgraph HOST["Host (development)"]
        BROWSER["Browser SPA<br/>http://127.0.0.1:5173"]
        VITE["Vite dev server<br/>127.0.0.1:5173"]
        API["FastAPI API (uvicorn)<br/>127.0.0.1:8000 /api/v1"]
    end

    subgraph COMPOSE["Docker Compose project"]
        PG[("postgres<br/>PostgreSQL 16<br/>(no profile)")]
        WORKER["worker<br/>profile: worker<br/>Nmap + Nuclei subprocesses"]
        ZAP["zap<br/>profile: zap<br/>ZAP 2.17.0 daemon"]
        PROXY["egress-proxy<br/>profiles: egress, zap, worker<br/>Squid :3128"]
        MOBSF["mobsf<br/>profile: mobsf<br/>MobSF v4.6.4"]
        LABWEB["lab-web<br/>profile: lab<br/>10.250.250.10"]
        LABNET["lab-net<br/>profile: lab<br/>10.250.250.20"]
    end

    INTERNET(("Internet<br/>public 80/443 only"))

    BROWSER -->|loads SPA| VITE
    BROWSER -->|"HTTP /api/v1, Bearer token + refresh cookie"| API
    API -->|"127.0.0.1:POSTGRES_PORT (network: default)"| PG
    WORKER -->|"network: db (internal)"| PG
    WORKER -->|"network: zap_control (internal)"| ZAP
    WORKER -->|"network: egress_control (internal), egress-proxy-control:3128"| PROXY
    ZAP -->|"network: egress_control (internal)"| PROXY
    WORKER -->|"network: mobsf_control (internal)"| MOBSF
    WORKER -->|"network: scanner_lab (internal), Nmap direct"| LABWEB
    WORKER -->|"network: scanner_lab (internal), Nmap direct"| LABNET
    PROXY -->|"network: scanner_lab (internal), proxy at 10.250.250.3"| LABWEB
    PROXY -->|"network: scanner_egress (only network with a route out)"| INTERNET
```

Network notes (all from `docker-compose.yml`):

| Network | Compose name | Internal | Members |
| --- | --- | --- | --- |
| `default` | `secureroot-vapt360_default` | no | postgres (only so its port can be published to the host) |
| `db` | `vapt360_db` | yes | postgres, worker |
| `zap_control` | `vapt360_zap_control` | yes | worker, zap |
| `egress_control` | `vapt360_egress_control` | yes | worker, zap, egress-proxy (alias `egress-proxy-control`) |
| `scanner_egress` | `vapt360_scanner_egress` | no | egress-proxy only |
| `mobsf_control` | `vapt360_mobsf_control` | yes | worker, mobsf |
| `scanner_lab` | `vapt360_scanner_lab` (10.250.250.0/24) | yes | worker, egress-proxy (10.250.250.3), lab-web, lab-net |

* ZAP is not on `db`, so it cannot reach PostgreSQL. MobSF is only on
  `mobsf_control` and has no route anywhere.
* The PostgreSQL port is published on `127.0.0.1` only
  (`127.0.0.1:${POSTGRES_PORT:-5432}:5432`).
* No scanner container publishes a port to the host.
* ZAP and MobSF API keys are delivered as Compose secrets (files outside the
  repository, default `../VAPT360-secrets/`), never through environment
  variables or command lines.
* Containers run read-only, non-root, with `cap_drop: ALL`,
  `no-new-privileges`, PID, memory and CPU limits.

## 5. Frontend architecture

`frontend/src`:

| Folder | Contents |
| --- | --- |
| `pages/` | One component per screen (Dashboard, Clients, Projects, Assets, Authorizations, ScanProfiles, ScanJobs, Network/Mobile/Scanner assessment, Findings, Reports, Organisation profile and users, Audit activity, Platform overview and organisations, System health, sign-in and account flows) |
| `components/` | Feature folders (`assessment`, `findings`, `projects`, `scans`, `admin`, `layout`, `navigation`, ...) and shared `ui/` building blocks (Button, Card, Drawer, Table, Pagination, FormField, Toast, States, ...) |
| `services/` | `api.ts` is the single request layer; one file per backend router (`assets.ts`, `findings.ts`, `scanJobs.ts`, ...) built on it |
| `hooks/` | `useResource` (keyed, abortable data loading), `useAuth`, `useNavigation` (hash routes), `useBackendHealth`, `useWorkerStatus`, `useToast`, ... |
| `utils/` | Pure helpers with `*.test.ts` unit tests (routes, roles, severity, filters, pagination, ...) |
| `types/`, `data/` | Shared types; `data/demoData.ts` holds synthetic demo content only |

Key points:

* **Routing:** custom hash routes (`#/<page>[/<id>[/<section>]]`) in
  `hooks/useNavigation.ts` and `utils/routes.ts`; no router dependency.
* **Code splitting:** pages are loaded with `React.lazy` in `App.tsx`.
* **Requests:** `request<T>()` in `services/api.ts` sets the base URL
  (`VITE_API_BASE_URL`, default `http://127.0.0.1:8000`), Bearer header, JSON,
  timeout, query building and typed `ApiError`s. Pages never call `fetch`.
* **Session:** the 15-minute access token is held in memory only. The session
  is an httpOnly `vapt360_refresh` cookie (SameSite=Strict, path
  `/api/v1/auth`) set at login. The client renews through
  `POST /api/v1/auth/refresh` with the `X-VAPT360-Request` header, single-flight
  because the server rotates the cookie and treats reuse as theft. Nothing is
  written to localStorage or sessionStorage.
* Vite (`vite.config.ts`) binds `127.0.0.1:5173` with `strictPort`, matching
  the backend's default `CORS_ORIGINS`.

Full rules: [frontend-conventions.md](frontend-conventions.md).

## 6. Backend architecture

`backend/app`:

| Path | Responsibility |
| --- | --- |
| `main.py` | Creates the FastAPI app; refuses to start without `JWT_SECRET_KEY`; CORS; `GET /`, `/health`, `/health/db`; mounts `api_router` |
| `api/__init__.py` | `api_router` with prefix `/api/v1`, including every router in `api/routes/` |
| `api/routes/` | `auth`, `users`, `organization`, `platform`, `clients`, `projects`, `members`, `assets`, `authorizations`, `scope`, `scan_profiles`, `scan_jobs`, `findings`, `specifications`, `mobile`, `imports`, `reports`, `audit`, `workers`, `dashboard`, `search` |
| `api/deps.py` | `get_current_user`, `require_roles(...)`, `require_admin`, `require_super_admin`, `require_analyst_or_admin` |
| `api/access.py` | Project access guards: 404 when a resource is missing or outside the caller's organisation/membership, 403 for an insufficient project role |
| `core/` | `config.py` (Pydantic Settings), `security.py` (Argon2id, JWT), `rate_limit.py` (in-process limits), `netpolicy.py` (target address policy) |
| `services/` | Business logic per domain (`auth_service`, `access_service`, `scan_job_service`, `queue.py`, `finding_service`, `finding_lifecycle`, `report_import_service`, `mobile_artifact_service`, `openapi_service`, `worker_registry_service`, `audit_service`, ...) |
| `models/` | One SQLAlchemy model per table, `enums.py` |
| `schemas/` | Pydantic request/response models |
| `db/session.py` | Engine, `SessionLocal`, `get_db()`; installs the tenancy and RLS hooks |
| `db/rls.py` | Per-transaction `SET LOCAL ROLE <DB_SESSION_ROLE>` and `app.org_id` / `app.scope` settings; scopes `auth`, `tenant`, `platform`, `worker`, `none` |
| `db/tenancy.py` | `before_flush` hook: a project always takes its client's organisation |
| `scanners/` | `base.py` adapter contract, `registry.py`, `schemas.py` (`AdapterResult`, `NormalizedFinding`), `severity.py`, `identity.py` (finding fingerprints), adapters under `web/`, `api/`, `mobile/`, `network/`, `imports/`, plus `mock.py` |
| `workers/` | `scan_worker.py` (claim, revalidate, execute, record), `execution.py` (`ProcessRunner`), `heartbeat.py`, `cancellation.py`, `redaction.py`, `healthcheck.py` |
| `reports/` | `context.py`, `renderer.py` (Jinja2 autoescape, WeasyPrint with a URL fetcher that refuses every URL), `templates/report.html.j2`, `templates/report.css` |
| `cli.py` | `create-admin --organization <slug>` (required; no default organisation), `create-super-admin`, `purge-retention`; every account creation is audited (`user.created`) |

## 7. Database overview

Tables (from `__tablename__` in `backend/app/models`):

| Area | Tables |
| --- | --- |
| Tenancy and identity | `organizations`, `users`, `invitations`, `password_reset_tokens`, `refresh_tokens`, `revoked_access_tokens` |
| Engagements | `clients`, `projects`, `project_members`, `assets`, `api_specifications`, `mobile_artifacts` |
| Authorisation and scope | `authorizations`, `scope_entries`, `scope_approvals` |
| Scanning | `scan_profiles`, `scan_jobs`, `worker_instances` |
| Findings | `findings`, `finding_occurrences`, `finding_comments`, `finding_status_changes` |
| Reporting and audit | `reports`, `audit_events` |

Ownership summary: `organization_id` is a direct column on `users`, `clients`,
`projects`, `audit_events` and `reports`; the other tenant tables inherit the
organisation through their project. A project's organisation always equals
its client's (composite foreign key). Cross-project integrity is enforced by
composite foreign keys (a scan job only targets an asset in its own project;
a finding is attached to the asset its scan job ran against). PostgreSQL
row-level security policies back the API's organisation checks when
`DB_SESSION_ROLE` is set (`vapt360_app` for the API, `vapt360_worker` for the
worker). Migrations live in `backend/alembic/versions`; the current head is
`f1b3d5e7a9c2` (development database at the same revision since 2026-11-26).

Detail (default organisation, policies, roles, audit triggers):
[multi-tenancy.md](multi-tenancy.md).

## 8. Authentication and authorisation (summary)

* Passwords: Argon2id. Access tokens: JWT signed with `JWT_SECRET_KEY`,
  default 15 minutes (`ACCESS_TOKEN_EXPIRE_MINUTES`). The user and role are
  loaded from the database on every request.
* Refresh: httpOnly cookie with rotation and reuse detection
  (`REFRESH_TOKEN_TTL_DAYS`, default 7); logout revokes the access token.
* Self-registration is off by default (`ALLOW_PUBLIC_REGISTRATION=false`); the
  first accounts come from the operator CLI, later ones from invitations.
* Roles: `super_admin` (platform, no tenant data), `admin` (Organisation
  Admin), `analyst`, `viewer`. Resources in another organisation return 404.
* Route guards in `app/api/deps.py` and `app/api/access.py`; organisation and
  membership rules in `app/services/access_service.py`.

See [multi-tenancy.md](multi-tenancy.md), [security.md](security.md) and
[user-administration.md](user-administration.md).

## 9. Background jobs and result ingestion

1. An analyst or admin queues a job: `POST /api/v1/projects/{project_id}/scan-jobs`.
   The service checks the asset against the current authorisation and
   approved scope and stores the `authorization_id` and `scope_approval_id`
   on the job (`status = queued`).
2. The worker claims it (`scan_job_service.claim_next_job`, `FOR UPDATE SKIP
   LOCKED`) in the `worker` RLS scope, then switches to the job's organisation
   (`tenant` scope) for processing.
3. The worker revalidates scope now and requires the same authorisation and
   scope approval the job was queued with; otherwise the job fails.
4. It resolves the adapter from the registry and runs it under the lease
   keeper and cancellation token. Subprocess scanners go through
   `ProcessRunner` (allowlist, argument validation, timeouts, output limits,
   redaction).
5. The adapter returns an `AdapterResult` with `NormalizedFinding`s (and, for
   Nmap, an inventory). Inside the job's transaction,
   `finding_service.ingest_result` upserts one canonical `findings` row per
   `(asset_id, fingerprint)` and one `finding_occurrences` row per finding
   per job (re-ingesting the same job changes nothing); evidence is redacted
   again and bounded.
6. The job ends `completed` or `failed` with a sanitised reason; each step
   writes an `audit_events` row.

Greenbone imports (`POST /api/v1/projects/{project_id}/assets/{asset_id}/imports/{kind}`)
use the same `finding_service.ingest_result` path without running anything.
Mobile scans use APKs uploaded through
`POST /api/v1/assets/{asset_id}/mobile-artifacts`.

Detail: [scanners-and-worker.md](scanners-and-worker.md) and
[vulnerability-management.md](vulnerability-management.md).
