# SecureRoot VAPT360

### Multi-tenant vulnerability assessment and penetration testing management platform

SecureRoot VAPT360 manages authorised security assessments for several
customer organisations from one platform. It covers:

* clients, projects and assets;
* written authorisations and approved scopes;
* scan jobs run by an isolated background worker;
* de-duplicated findings with an analyst workflow;
* PDF reports;
* an append-only audit log.

Every record belongs to one organisation, and PostgreSQL row-level security
enforces that boundary underneath the API.

**Status:** Phase 1 (build and acceptance). Repository Alembic head `f1b3d5e7a9c2`; the development
database is at the same revision (applied 2026-11-26 after a verified backup; see
[docs/known-limitations.md](docs/known-limitations.md), D4).
Phase 2, production deployment and release, has not started. Open items are in
[docs/known-limitations.md](docs/known-limitations.md).

## Assessment categories

| Category | Scanners | Notes |
| --- | --- | --- |
| Web | OWASP ZAP passive baseline | Passive only |
| API | Nuclei (vetted templates), OpenAPI static checks | The OpenAPI checks are static analysis of an imported specification, not live API penetration testing |
| Mobile | MobSF static analysis | Android APKs |
| Network | Nmap TCP inventory; Greenbone results **import only** | VAPT360 never runs Greenbone scans |

Public and private cloud assessment were removed in Phase 1. Historical rows
that use the retired values still load.

Scans only run against assets inside an active, approved authorisation scope.
The worker reaches targets only through an egress proxy. Details are in
[docs/scanners-and-worker.md](docs/scanners-and-worker.md).

## Accounts and roles

| Account role | Scope |
| --- | --- |
| Super Admin | The platform operator. Manages organisations. Has **no** access to tenant data. |
| Organisation Admin | Everything inside one organisation |
| Security Analyst | Assessment and finding work in the projects they are a member of |
| Viewer | Read-only access to everything in the projects they are a member of; no write actions |

Administrators invite users from the website. The only command-line step is
creating the first Super Admin. See
[docs/user-administration.md](docs/user-administration.md) and
[docs/multi-tenancy.md](docs/multi-tenancy.md).

## Technology stack

| Layer | Technology (versions in [docs/architecture.md](docs/architecture.md)) |
| --- | --- |
| Frontend | React 19, Vite 8, TypeScript, Tailwind CSS v4, lucide-react, Recharts (charts loaded only when the dashboard opens), custom hash routing |
| Backend | Python 3.12, FastAPI, Pydantic, SQLAlchemy 2, Alembic |
| Database | PostgreSQL 16 with row-level security and restricted database roles |
| Auth | Argon2id password hashing; HS256 JWT access tokens; httpOnly refresh-cookie sessions |
| Jobs | PostgreSQL-backed queue (`scan_jobs`, `FOR UPDATE SKIP LOCKED`) with leases and heartbeats |
| Reports | Jinja2 + WeasyPrint PDFs, stored with history and retention |
| Infrastructure | Docker Compose: PostgreSQL, worker, ZAP, MobSF, egress proxy, isolated lab |

## Quick start (local development, Windows PowerShell)

Full instructions and troubleshooting are in
[docs/development-setup.md](docs/development-setup.md).

```powershell
git clone https://github.com/Aarzoo0906/SecureRoot-VAPT360.git
cd SecureRoot-VAPT360
Copy-Item .env.example .env
Copy-Item backend\.env.example backend\.env
Copy-Item frontend\.env.example frontend\.env
# Edit .env and backend\.env: set your own database password and JWT secret.
# All .env files are git-ignored; never commit real values.

docker compose up -d postgres          # PostgreSQL only, bound to 127.0.0.1

cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head
python -m app.cli create-super-admin --email <you@example.com> --full-name "<Your Name>"
uvicorn app.main:app --host 127.0.0.1 --port 8000

# second terminal
cd frontend
npm install
npm run dev -- --host 127.0.0.1
```

* Open the app at <http://127.0.0.1:5173>. Use `127.0.0.1`, not `localhost`: the
  refresh cookie is `SameSite=Strict`, so with `localhost` a page reload signs you out.
* API reference: <http://127.0.0.1:8000/docs> (Swagger) and `/redoc`.
* Health checks: `/health` and `/health/db`.
* Stop the dev servers with Ctrl+C. Stop PostgreSQL with
  `docker compose stop postgres`, which keeps the data.
* Do **not** run `docker compose down -v`: it deletes the database volume.
* The scanner stack (worker, ZAP, MobSF, egress proxy, lab) uses Compose profiles.
  Start it only as described in [docs/scanners-and-worker.md](docs/scanners-and-worker.md).

## Documentation

The full index is [docs/README.md](docs/README.md).

| Topic | Document |
| --- | --- |
| Architecture and stack | [docs/architecture.md](docs/architecture.md) |
| Development setup | [docs/development-setup.md](docs/development-setup.md) |
| Multi-tenancy and RLS | [docs/multi-tenancy.md](docs/multi-tenancy.md) |
| Administrator guide | [docs/user-administration.md](docs/user-administration.md) |
| Security | [docs/security.md](docs/security.md) |
| Vulnerability management | [docs/vulnerability-management.md](docs/vulnerability-management.md) |
| Scanners and worker | [docs/scanners-and-worker.md](docs/scanners-and-worker.md) |
| API overview | [docs/api-overview.md](docs/api-overview.md) |
| Testing | [docs/testing.md](docs/testing.md) |
| Known limitations | [docs/known-limitations.md](docs/known-limitations.md) |
| SBOM Management (optional module) | [docs/sbom-management.md](docs/sbom-management.md) |
| SBOM vulnerability intelligence (optional module) | [docs/vulnerability-intelligence.md](docs/vulnerability-intelligence.md) |
| VEX and analyst review (optional module) | [docs/vex.md](docs/vex.md) |
| Prioritisation, contextual risk, Finding Management integration | [docs/phase2-completion.md](docs/phase2-completion.md) |
| Container image scanning (optional module, Phase 3) | [docs/phase3-container-scanning.md](docs/phase3-container-scanning.md) |
| Phase 1 report | [docs/phase1-completion-report.md](docs/phase1-completion-report.md) |
| Backend reference | [backend/README.md](backend/README.md) |

## Optional modules (off by default)

Four feature modules extend the platform. Each is disabled unless its flag is set to `true`, and a disabled module
adds no route, no navigation entry and nothing to the OpenAPI document.

| Module | Flag | Needs |
| --- | --- | --- |
| SBOM Management (SPDX / CycloneDX ingestion, component inventory) | `FEATURE_SBOM_ENABLED` | migration `a7c9e2f4b6d8` |
| SBOM vulnerability intelligence (OSV/NVD/KEV/EPSS, analysis, contextual risk, promotion to findings) | `FEATURE_SBOM_VULNERABILITIES_ENABLED` | SBOM; migrations up to `b6d8f0a2c4e6` |
| VEX and analyst review (CycloneDX VEX, OpenVEX) | `FEATURE_SBOM_VEX_ENABLED` | both above |
| Container image scanning (registries, digest-verified pulls, Syft image SBOMs, Debian/Ubuntu/Alpine/Rocky/Alma package matching) | `FEATURE_CONTAINER_SCANNING_ENABLED` | SBOM and SBOM vulnerabilities; migration `e5a7c9b1d3f4`; operator worker configuration |

None of their migrations is applied to an existing database without a separate decision; see each module's document.

## Project phases

| Phase | Scope | State |
| --- | --- | --- |
| Phase 1 | Build and acceptance: four categories, multi-tenancy, RLS, identity lifecycle, reports, dashboard, scanner integration, tests, documentation | Implemented and accepted with documented exceptions ([known-limitations.md](docs/known-limitations.md)) |
| Phase 2 | Production deployment and release: VPS, TLS, reverse proxy, containerised API and frontend, SMTP, backups, monitoring, release | Not started |

All active scanning must target explicitly authorised assets inside approved
scopes.

**Version:** 0.1.0 (development) · **Organisation:** SecureRoot Risk Advisory LLP
