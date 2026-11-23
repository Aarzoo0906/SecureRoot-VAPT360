# SecureRoot VAPT360

### Integrated Vulnerability Assessment and Penetration Testing Management Platform

SecureRoot VAPT360 is a centralized security assessment platform designed to integrate multiple open-source security scanning tools into a unified environment.

The platform enables security analysts to manage clients, projects, assets, scan activities, vulnerability findings, evidence and security assessment reports from a single dashboard.

## Project Objectives

* Centralize multiple security assessment tools.
* Automate authorized security scanning workflows.
* Maintain unified vulnerability findings.
* Provide centralized evidence and scan history.
* Generate structured security assessment reports.
* Improve visibility into organizational security posture.

## Technology Stack

| Component                 | Technology              |
| ------------------------- | ----------------------- |
| Frontend                  | React, Vite, TypeScript |
| Styling                   | Tailwind CSS            |
| Backend                   | Python, FastAPI         |
| Validation                | Pydantic                |
| ORM                       | SQLAlchemy              |
| Database                  | PostgreSQL              |
| Migrations                | Alembic                 |
| Background Jobs           | PostgreSQL-backed queue (`scan_jobs` table, `FOR UPDATE SKIP LOCKED`); Redis/RQ reserved for later |
| Containerization          | Docker Compose          |
| Reporting                 | Jinja2, WeasyPrint      |
| AI Integration (Optional) | Anthropic Claude API    |

## Quick Start (Local Development)

> **Current state (Phase 1, 2026-11-23).** See
> [docs/phase1-completion-report.md](docs/phase1-completion-report.md) for the
> evidence behind every item and its status label.
>
> * **Four assessment categories only:** Web, API, Mobile and Network
>   (Greenbone results import is part of Network). Public and private cloud
>   modules were removed; historical cloud rows still load read-only.
> * **Multi-tenant organisations** with four roles: Super Admin (platform
>   operator, no tenant data access), Organisation Admin, Security Analyst and
>   Viewer. Every route is organisation-scoped (out-of-organisation resources
>   return 404) and PostgreSQL row-level security policies back this up once
>   `DB_SESSION_ROLE` is configured. See [docs/multi-tenancy.md](docs/multi-tenancy.md).
> * **Identity lifecycle:** invitations (SMTP or a development link), password
>   reset, refresh tokens in an httpOnly cookie with rotation and reuse
>   detection, logout with access-token revocation, user activation and
>   deactivation.
> * **Persisted reports** with history, download by id, retention and
>   organisation branding; organisation-aware dashboard APIs; bulk finding
>   triage; an append-only audit log enforced by database triggers.
> * Self-registration is off by default; create the first accounts with the
>   CLI (see [backend/README.md](backend/README.md)).

All commands below are for **Windows PowerShell**.

### 1. Prerequisites

* Git
* Python 3.12+
* Node.js 22+ (with npm)
* Docker Desktop (Docker Engine + Docker Compose v2)

### 2. Repository setup

```powershell
git clone https://github.com/Aarzoo0906/SecureRoot-VAPT360.git
cd SecureRoot-VAPT360
```

### 3. Create the local environment files

```powershell
Copy-Item .env.example .env
Copy-Item backend\.env.example backend\.env
Copy-Item frontend\.env.example frontend\.env
```

Edit `.env` and set a password of your own for `POSTGRES_PASSWORD`, then put the
same user, password and port into `DATABASE_URL` in `backend\.env`. All `.env`
files are git-ignored; never commit real credentials.

### 4. Start PostgreSQL

```powershell
docker compose up -d
docker compose ps          # wait until postgres shows "healthy"
```

Data persists in the named volume `vapt360_postgres_data`. The host port is
`POSTGRES_PORT` from `.env` (default 5432). If startup fails with
"port is already allocated", another service owns 5432 on your machine: set
`POSTGRES_PORT=5433` (or any free port) in `.env` and run `docker compose up -d`
again. Use the same port in `backend\.env` `DATABASE_URL`.

### 5. Install the backend and run database migrations

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head       # create / update the schema in PostgreSQL
alembic current            # should print the latest revision with "(head)"
```

Then start the API:

```powershell
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

`GET /health/db` confirms the API can reach PostgreSQL. Schema changes are
applied only through Alembic; see [backend/README.md](backend/README.md) for
the database architecture, model reference and migration workflow.

### 6. Start the React frontend

Open a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

### 7. Access the dashboard

Open <http://localhost:5173>. The topbar indicator shows the live result of
`GET /health`; it reads "API unreachable" if the backend is not running.

### 8. API documentation

* Swagger UI: <http://127.0.0.1:8000/docs>
* ReDoc: <http://127.0.0.1:8000/redoc>
* Health check: <http://127.0.0.1:8000/health>

### 9. Stop services

```powershell
# stop the dev servers with Ctrl+C in their terminals, then:
docker compose down          # stop PostgreSQL, keep data
docker compose down -v       # stop PostgreSQL and delete the data volume
```

## Security Assessment Modules

### 1. Web Application Security

* OWASP ZAP baseline scanning.
* Restricted Nuclei template scanning.

### 2. API Security

* OpenAPI specification import.
* API endpoint inventory.
* Approved endpoint baseline checks (Nuclei, allowlisted templates only).

### 3. Mobile Application Security

* MobSF integration.
* Static APK security analysis.

### 4. Network Security

* Nmap network inventory.
* Greenbone results integration (report import).

> Public and private cloud assessment were removed from scope in Phase 1.

## Core Platform Features

* Authentication and authorization (organisations, four roles, invitations, password reset, refresh tokens).
* Client and project management.
* Asset inventory.
* Scan authorization and scope management.
* Background scan execution.
* Unified vulnerability management.
* Evidence management.
* Analyst review and comments.
* Scan history.
* PDF security reports.

## Project Architecture

The initial release follows a modular monolithic architecture.

The frontend communicates with the FastAPI backend. Background workers execute scanner integrations independently. Scanner outputs are normalized into a common vulnerability data structure and stored in PostgreSQL.

## Development Roadmap

| Phase    | Focus                                        |
| -------- | -------------------------------------------- |
| Phase 1  | Foundation and architecture                  |
| Phase 2  | Authentication, clients, projects and assets |
| Phase 3  | Scan orchestration and worker architecture   |
| Phase 4  | Web and network scanner integrations         |
| Phase 5  | API security integration                     |
| Phase 6  | Mobile security integration                  |
| Phase 7  | Multi-tenancy and identity lifecycle         |
| Phase 8  | Dashboard, reporting history, audit integrity|
| Phase 9  | Findings, evidence and reporting             |
| Phase 10 | Testing, deployment and handover             |

## MVP Scope

Version 0.1.0 focuses on integrating existing open-source tools rather than developing new scanning engines.

Advanced authenticated scanning, complex business-logic testing, dynamic mobile testing, cloud security assessment and high-availability deployment are outside the initial MVP scope.

All active scanning must be performed against explicitly authorized targets and within approved assessment scopes.

## Version

**Current Release:** 0.1.0 (Development)

**Project:** SecureRoot VAPT360

**Organization:** SecureRoot Risk Advisory LLP
