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

> **Current state (Days 1–10 checkpoint).**
>
> **Implemented (backend, `/api/v1`):** JWT authentication with Argon2id and
> admin/analyst/viewer roles; clients, projects and a validated asset
> inventory; written-authorization records, scope entries and immutable,
> versioned scope approvals; scan profiles and a scan-job lifecycle on a
> PostgreSQL-backed queue; a scanner adapter contract and registry; an
> independently run worker with lease-based claiming, authorization
> revalidation, a safe process runner and an append-only audit log. 300+
> tests run against an isolated test database.
>
> **Scanner integrations:** three real adapters run inside an isolated
> worker container and only against approved assets: Nmap TCP inventory
> (`network-discovery`), OWASP ZAP passive baseline (`web-passive`) and a
> fixed set of reviewed Nuclei templates (`api-passive`). ZAP and Nuclei can
> only reach targets through a default-deny egress proxy (ports 80/443,
> public addresses only). 578 backend tests; none starts a scanner.
>
> **Findings (Day 14):** completed scans are ingested into a deduplicated
> findings store (one row per unique issue per asset, occurrence history,
> analyst-controlled lifecycle with status history), exposed through
> `/api/v1/findings` and the Vulnerabilities page. The frontend now requires
> sign-in. Dashboard severity counts and recent findings are live; the
> statistics, scan-activity and module cards remain labelled demonstration
> data.
>
> **Not implemented:** MobSF, Prowler, Kubescape, Greenbone import and
> OpenAPI checks are registered as *planned* and refuse to run. No reports
> are generated. No live scan of a real target has been run.
> Self-registration is off by default; create the first admin with the CLI
> (see [backend/README.md](backend/README.md)).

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
* Greenbone results integration where available.

### 5. Public Cloud Security

* Prowler AWS security assessment.
* Read-only cloud access.

### 6. Private Cloud Security

* Kubernetes security posture assessment.
* VMware integration or imported assessment results.

## Core Platform Features

* Authentication and authorization.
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
| Phase 7  | Public cloud integration                     |
| Phase 8  | Private cloud integration                    |
| Phase 9  | Findings, evidence and reporting             |
| Phase 10 | Testing, deployment and handover             |

## MVP Scope

Version 0.1.0 focuses on integrating existing open-source tools rather than developing new scanning engines.

Advanced authenticated scanning, complex business-logic testing, dynamic mobile testing, enterprise multi-tenancy and high-availability deployment are outside the initial MVP scope.

All active scanning must be performed against explicitly authorized targets and within approved assessment scopes.

## Version

**Current Release:** 0.1.0 (Development)

**Project:** SecureRoot VAPT360

**Organization:** SecureRoot Risk Advisory LLP
