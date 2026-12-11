# SecureRoot VAPT360: development setup

How to run the platform on a developer machine. Commands are for **Windows
PowerShell** and run from the repository root (`D:\SecureRoot-VAPT360` on the
current dev machine) unless a step says otherwise. Architecture background:
[architecture.md](architecture.md).

## 1. Prerequisites

| Tool | Required | Verified on the dev machine |
| --- | --- | --- |
| Git | any recent version | (unverified) |
| Python | 3.12 | 3.12.5 |
| Node.js (with npm) | 22 | v22.19.0 |
| Docker Desktop | Docker Engine with Compose v2 | (version unverified) |

Only PostgreSQL runs in Docker for day-to-day development. The API and the
frontend run on the host. The scanner containers (worker, ZAP, MobSF, egress
proxy, lab) are needed only for live scanning.

## 2. Repository layout

```
docker-compose.yml   PostgreSQL, worker, zap, egress-proxy, mobsf, lab-web, lab-net
.env.example         Root template, read by Docker Compose
backend/             FastAPI API, worker, Alembic, tests
  app/               Application package (see architecture.md section 6)
  alembic/versions/  Migration scripts
  tests/             pytest suite
  scanner-templates/ Vetted Nuclei templates baked into the worker image
  Dockerfile.worker  Worker image (Nmap, Nuclei)
  requirements.txt, requirements-dev.txt
  .env.example       Backend template
frontend/            React SPA (Vite)
  src/               pages, components, services, hooks, utils, types
  e2e/, e2e-live/    Playwright suites
  .env.example       Frontend template
infra/               egress-proxy (Squid), lab targets, zap logging config, offline image refresh
docs/                Handover and phase documentation
```

## 3. Environment files

Create the three local files from the templates. All `.env` files are
git-ignored; the templates contain placeholders only.

```powershell
Copy-Item .env.example .env
Copy-Item backend\.env.example backend\.env
Copy-Item frontend\.env.example frontend\.env
```

Never commit a `.env` file and never paste its contents into tickets or
chat.

### Root `.env` (Docker Compose)

| Setting | Purpose |
| --- | --- |
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | Database name and credentials for the `postgres` container. Set your own password (`<your-password>`). |
| `POSTGRES_PORT` | Host port mapped to the container's 5432 (Compose default 5432). |
| `WORKER_*`, `EXECUTION_*`, `SCANNER_EXECUTABLES` | Optional worker limits; defaults apply when unset. |
| `ZAP_ALLOW_PRIVATE_TARGETS`, `ZAP_MEMORY_LIMIT`, `ZAP_CPU_LIMIT` | Optional ZAP settings. |
| `EGRESS_PROXY_MEMORY_LIMIT`, `EGRESS_PROXY_CPU_LIMIT` | Optional proxy limits. |
| `MOBSF_API_KEY_HOST_FILE`, `ZAP_API_KEY_HOST_FILE` | Host paths of the secret files mounted into the containers (defaults `../VAPT360-secrets/mobsf_api_key` and `../VAPT360-secrets/zap_api_key`, outside the repository). |
| `SCANNER_LAB_NETWORKS` | Set to `10.250.250.0/24` only when scanning the local lab. |

### `backend\.env` (API, CLI, Alembic, tests)

Read by `backend/app/core/config.py` (Pydantic Settings) and by Alembic.

| Setting | Purpose |
| --- | --- |
| `APP_ENV` | `development`, `staging` or `production`. |
| `DATABASE_URL` | `postgresql+psycopg://<user>:<your-password>@127.0.0.1:<port>/<db>`. User, password, database and port must match the root `.env`. |
| `TEST_DATABASE_URL` | Optional separate database for pytest; migrated automatically. |
| `CORS_ORIGINS` | Allowed browser origins; default `http://localhost:5173,http://127.0.0.1:5173`. |
| `JWT_SECRET_KEY` | **Required.** At least 32 characters, random; the API refuses to start without it or with a placeholder. Generate with `python -c "import secrets; print(secrets.token_hex(32))"`. |
| `JWT_ALGORITHM`, `ACCESS_TOKEN_EXPIRE_MINUTES` | Token algorithm (default HS256) and lifetime (default 15). |
| `ALLOW_PUBLIC_REGISTRATION` | Default `false`; registration returns 403 unless `true`. |
| `DB_SESSION_ROLE` | Role assumed per transaction for row-level security (`vapt360_app` for the API). Empty: connect as the table owner, RLS bypassed (API checks still apply). See [multi-tenancy.md](multi-tenancy.md). |
| `PUBLIC_APP_URL` | Base URL in invitation and password-reset links (default `http://localhost:5173`; see section 9 on why `http://127.0.0.1:5173` is the origin that keeps sessions working). |
| `INVITATION_TTL_HOURS`, `PASSWORD_RESET_TTL_MINUTES`, `REFRESH_TOKEN_TTL_DAYS` | Identity lifecycle lifetimes. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD_FILE`, `SMTP_FROM`, `SMTP_STARTTLS` | Email delivery. Unset in development: the API returns the invitation/reset link to the acting administrator instead. The password is read from a file. |
| `REPORT_RETENTION_DAYS`, `MOBILE_ARTIFACT_RETENTION_DAYS` | Retention, applied by `purge-retention --apply` (defaults 365 and 90). |
| `PDF_NATIVE_LIBRARY_DIR` | Windows only: folder with WeasyPrint's native libraries (see section 9). |
| `QUEUE_BACKEND` | `database` (the only available value). |
| `IMPORT_MAX_BYTES`, `MOBILE_UPLOAD_MAX_BYTES` | Upload size caps for Greenbone XML and APKs. |
| `ZAP_*`, `MOBSF_*`, `NUCLEI_TEMPLATES_DIR`, `SCANNER_EGRESS_PROXY_URL`, `SCANNER_ALLOW_PRIVATE_TARGETS` | Scanner settings; meaningful only where the worker runs next to those services (Compose sets them for the worker container). |

Other settings with defaults (rate limiting, worker registry, MobSF zip
guards) are listed in `backend/app/core/config.py`.

### `frontend\.env`

| Setting | Purpose |
| --- | --- |
| `VITE_API_BASE_URL` | API base URL, default `http://127.0.0.1:8000`. Anything prefixed `VITE_` is shipped to the browser; never put secrets here. |

## 4. PostgreSQL (Docker Compose)

Start only the database, by name:

```powershell
docker compose up -d postgres
docker compose ps postgres      # wait until it shows "healthy"
```

* Image: PostgreSQL 16 (`postgres:16-alpine`, pinned by digest). Data lives in
  the named volume `vapt360_postgres_data`.
* The port is published on **127.0.0.1 only**:
  `127.0.0.1:${POSTGRES_PORT:-5432}:5432`.
* The Compose default host port is 5432. **The current dev machine uses
  `POSTGRES_PORT=5433`** because another project owns 5432; `DATABASE_URL` in
  `backend\.env` uses the same port.

## 5. Compose profiles and the scanner stack

Every service except `postgres` is behind a profile and is not started by
default.

| Profile | Services | Needed for |
| --- | --- | --- |
| `worker` | `worker` (plus `egress-proxy`, which also carries this profile) | Running any queued scan |
| `zap` | `zap` (plus `egress-proxy`) | Web baseline scans |
| `egress` | `egress-proxy` | Any scanner traffic leaving the worker or ZAP |
| `mobsf` | `mobsf` | Mobile static analysis |
| `lab` | `lab-web`, `lab-net` | Live scanning against the isolated lab only |

**Always name the service and pass `--no-deps`.** Start or recreate the
worker only with:

```powershell
docker compose --profile worker up -d --no-deps worker
```

Never run an unrestricted `docker compose up` or `docker compose down`
(and never `restart` or `prune`): the worker `depends_on` postgres, and an
unrestricted command can recreate or stop the PostgreSQL container. The same
Docker Desktop engine is shared with other projects.

Commands documented for the other services
(`docs/day2-security-assessment-modules.md`):

```powershell
docker compose --profile lab up -d --no-deps lab-web lab-net
docker compose --profile mobsf up -d --no-deps mobsf
docker compose --profile egress up -d --no-deps egress-proxy
docker compose --profile worker --profile zap --profile egress --profile mobsf --profile lab ps
```

For ZAP the same pattern would be
`docker compose --profile zap up -d --no-deps zap` (unverified: not found in
the existing runbooks).

Before the worker, ZAP or MobSF can start, the secret files named by
`ZAP_API_KEY_HOST_FILE` and `MOBSF_API_KEY_HOST_FILE` must exist (each holds a
locally generated key, for example from
`python -c "import secrets; print(secrets.token_hex(32))"`, written without a
newline). The egress proxy and the lab are only needed for live scanning
against the isolated lab; normal UI and API development needs neither.

## 6. Backend

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -r requirements-dev.txt     # only for coverage (pytest-cov)
```

### Migrations

```powershell
alembic upgrade head
alembic current          # expected: f1b3d5e7a9c2 (head)
```

The current head is `f1b3d5e7a9c2`
(`backend/alembic/versions/2026_11_26_1100-f1b3d5e7a9c2_database_least_privilege.py`, Task 8),
after `e6a8c0b2d4f7` (employee onboarding: invitation name and project access, last sign-in).
The development database was migrated to it on 2026-11-26 after a verified backup.

### Start the API

From `backend\` with the venv active:

```powershell
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Add `--reload` for auto-reload while editing. Checks:

* `http://127.0.0.1:8000/health`: process liveness (no database).
* `http://127.0.0.1:8000/health/db`: runs `SELECT 1`; 503 with
  `{"status": "unavailable", "database": "disconnected"}` when PostgreSQL is
  unreachable.
* Swagger UI: `http://127.0.0.1:8000/docs`.

### Bootstrap the first accounts (operator CLI)

Self-registration is off by default. From `backend\` with the venv active:

```powershell
# Platform operator (no organisation, cannot see tenant data)
python -m app.cli create-super-admin --email <operator-email> --full-name "<Full Name>"

# Organisation Admin in the default organisation, or in another one by slug
python -m app.cli create-admin --email <admin-email> --full-name "<Full Name>" --organization <org-slug>

# Retention: dry run, then apply
python -m app.cli purge-retention
python -m app.cli purge-retention --apply
```

The password is prompted twice and never taken from the command line;
`--password-stdin` (on `create-admin` and `create-super-admin`) reads it from
the first line of stdin for automation. The CLI always connects as the
configured database login, never as the `DB_SESSION_ROLE` role. After the
first Organisation Admin exists, add users through invitations. See
[user-administration.md](user-administration.md).

## 7. Frontend

In a second terminal:

```powershell
cd frontend
npm install
npm run dev -- --host 127.0.0.1
```

`vite.config.ts` already binds `127.0.0.1:5173` with `strictPort: true`, so
Vite stops with an error rather than moving to another port that
`CORS_ORIGINS` would not allow.

Open the app at **http://127.0.0.1:5173**, not `http://localhost:5173`. The
session is an httpOnly refresh cookie with `SameSite=Strict`, set by the API
on `127.0.0.1:8000`. `localhost` and `127.0.0.1` are different sites, so from
`localhost` the cookie is not sent and every reload signs you out. See
[frontend-conventions.md](frontend-conventions.md).

## 8. Tests (brief)

```powershell
# backend, from backend\ with the venv active
python -m pytest
pytest --cov=app --cov-report=term-missing   # needs requirements-dev.txt

# frontend, from frontend\
npm test          # node --test unit tests
npm run lint
npm run build     # tsc -b && vite build
npm run e2e       # Playwright
```

pytest requires `TEST_DATABASE_URL` and migrates that database to head
automatically; `tests/db_guard.py` refuses to start without it (there is no
fallback to `DATABASE_URL`). Point it only at a dedicated, disposable test
database. Every test rolls back its own transaction. Full details:
[testing.md](testing.md).

Database-free unit tests can run without any database with
`python -m pytest --noconftest <test files>`; the conftest (and its automatic
migration) is then not loaded.

On a host with little free memory, set `VAPT360_TEST_ARGON2_LOW_MEMORY=1` for
the test process only. The test session then hashes passwords with a cheap
Argon2id (`t=1`, 8 MiB, `p=1`) instead of the production policy (`t=3`, 64 MiB,
`p=4`), which otherwise can fail with `Memory allocation error` when many login
fixtures run. It is off by default, only the exact value `1` enables it, it
never affects the application, and `tests/test_password_hasher_policy.py`
asserts the production policy is unchanged.

## 9. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `docker compose up -d postgres` fails with "port is already allocated" | Another service owns host port 5432 | Set `POSTGRES_PORT=5433` (or another free port) in `.env`, use the same port in `DATABASE_URL`, then run `docker compose up -d postgres` again |
| `/health/db` returns 503 `"database": "disconnected"` (status `unavailable`) | PostgreSQL not running or not healthy, or `DATABASE_URL` user/password/port does not match the root `.env` | `docker compose ps postgres`; compare `DATABASE_URL` with `POSTGRES_*` and `POSTGRES_PORT` |
| API exits at start with "JWT_SECRET_KEY must be set" or a placeholder/length error | `JWT_SECRET_KEY` missing or weak in `backend\.env` | Generate a value with `python -c "import secrets; print(secrets.token_hex(32))"` |
| Every page reload signs you out | App opened at `http://localhost:5173` while the API is on `127.0.0.1:8000`; the SameSite=Strict refresh cookie is not sent cross-site | Open `http://127.0.0.1:5173`; set `PUBLIC_APP_URL=http://127.0.0.1:5173` so invitation and reset links use the same origin |
| Browser console shows CORS errors | The page origin is not in `CORS_ORIGINS`, or Vite is on another port | Keep Vite on 5173 (`strictPort`); add the exact origin to `CORS_ORIGINS` and restart the API |
| Errors about missing tables or columns, or `alembic current` is not `f1b3d5e7a9c2 (head)` | Migrations out of date | `alembic upgrade head` from `backend\` |
| PDF report generation returns 503 on Windows | WeasyPrint's native libraries (Pango, HarfBuzz, fontconfig) are not found | Install MSYS2, run `pacman -S mingw-w64-x86_64-pango`, then set `PDF_NATIVE_LIBRARY_DIR=C:\msys64\mingw64\bin` (or `WEASYPRINT_DLL_DIRECTORIES`) for the API and the test run (`backend/requirements.txt`, `backend/README.md` "PDF reports") |
| Docker commands hang (container create/start, `docker stats`) | Docker Desktop VM stuck (see [infrastructure-recovery-20261119.md](infrastructure-recovery-20261119.md)) | Recovery means restarting the Docker Desktop VM: quit Docker Desktop, `wsl --shutdown`, and possibly a Windows restart. This also restarts **other projects' containers** that share Docker Desktop, so it needs the infrastructure owner's explicit approval. Do not run it on your own |

## 10. Stopping

Stop the API and Vite with Ctrl+C. Leave PostgreSQL running between
sessions (`restart: unless-stopped`). Do not use `docker compose down`; for
container operations beyond section 5, follow the runbooks in
[infrastructure-recovery-20261119.md](infrastructure-recovery-20261119.md) and
`docs/worker-deployment-preflight.md`.
