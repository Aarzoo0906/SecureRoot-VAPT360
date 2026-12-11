# Environment variables

Reference for every setting read by the backend (`backend/app/core/config.py`, class `Settings`) plus the
variables used only by the production deployment files. Generated on 2026-12-11 from `Settings.model_fields`
(names and defaults are taken from the code; descriptions summarise the comments in `config.py`). Re-generate
when `config.py` changes: other work on that file was in progress while this page was written.

How values are read: environment variables (case-insensitive) override `backend/.env`; unknown variables are
ignored. Validation errors never echo values (`hide_input_in_errors`). The API process refuses to start without
`JWT_SECRET_KEY`; the worker does not need it.

"Required in production" means the production deployment does not work, or is not safe, without an explicit value.
In `deploy/docker-compose.production.yml` most of these are already set by the compose file itself (marked
"set by compose" in `deploy/.env.production.example`).

## 1. Application settings (`config.py`)

| Variable | Default | Required in production | Meaning |
|---|---|---|---|
| `APP_NAME` | `'SecureRoot VAPT360 API'` | no | API title (OpenAPI). |
| `APP_VERSION` | `'0.1.0'` | no | Version string reported by `/`. |
| `APP_ENV` | `'development'` | **yes** (`production`) | `development`, `staging` or `production`. Outside development: the refresh cookie is `Secure`, e-mail links are never returned to the admin, `DB_RUNTIME_SECURITY=warn` is refused and the runtime check requires `DB_SESSION_ROLE` and `DB_EXPECTED_DATABASE`. |
| `DATABASE_URL` | (none: required) | **yes** | SQLAlchemy URL (psycopg 3). Production: the least-privilege login (`vapt360_api_login` / `vapt360_worker_login`); in the production compose the password is inserted from a secret file by `backend/docker/secret_env.py` (`DATABASE_PASSWORD_FILE`). |
| `TEST_DATABASE_URL` | unset | no (must be unset) | Test suite only: the approved disposable test database (see docs/test-database-safety.md). Never set in production. |
| `CORS_ORIGINS` | `'http://localhost:5173,http://127.0.0.1:5173'` | **yes** (API) | Comma-separated browser origins allowed by CORS. Production: the public origin, e.g. `https://vapt.example.com:8443`. |
| `JWT_SECRET_KEY` | unset | **yes** (API) | Access-token signing key; >= 32 chars, not placeholder-like, >= 10 distinct characters. The API refuses to start without it; the worker never gets it. Compose: `JWT_SECRET_KEY_FILE` (secret file). |
| `JWT_ALGORITHM` | `'HS256'` | no | `HS256`, `HS384` or `HS512`. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `15` | no | Access-token lifetime (1-1440). |
| `QUEUE_BACKEND` | `'database'` | no | `database` (FOR UPDATE SKIP LOCKED). `redis_rq` is reserved, not implemented. |
| `WORKER_MAX_CONCURRENCY` | `1` | no | Jobs per worker process (1-16). |
| `WORKER_POLL_INTERVAL_SECONDS` | `5.0` | no | Queue poll interval. |
| `WORKER_LEASE_SECONDS` | `900` | no | Job lease length. |
| `WORKER_HEARTBEAT_SECONDS` | `30` | no | Worker heartbeat interval. |
| `WORKER_STALE_SECONDS` | `90` | no | Heartbeat age after which a worker counts as stale (> 2 heartbeats). |
| `WORKER_ID` | unset | no | Optional fixed worker identity; random when unset. |
| `WORKER_HEALTH_FILE` | unset | worker (set by compose) | File the worker rewrites after each successful DB heartbeat; read by `python -m app.workers.healthcheck`. Compose: `/tmp/vapt360-worker.health`. |
| `WORKER_REGISTRY_RETENTION_DAYS` | `7` | no | Stopped/stale worker rows older than this are pruned at start-up. |
| `EXECUTION_MAX_DURATION_SECONDS` | `3600` | no | Hard limit per scanner process. |
| `EXECUTION_STDOUT_LIMIT_BYTES` | `5242880` | no | Captured stdout cap per scanner process. |
| `EXECUTION_STDERR_LIMIT_BYTES` | `1048576` | no | Captured stderr cap per scanner process. |
| `EXECUTION_GRACE_SECONDS` | `10` | no | SIGTERM-to-SIGKILL grace for scanner process trees. |
| `SCANNER_EXECUTABLES` | `''` (empty) | worker | Allowlist `name=/abs/path;...`. Empty: no scanner can start. |
| `ZAP_API_URL` | unset | no | Internal ZAP daemon URL. Unset: `zap-baseline` reports adapter_unavailable. |
| `ZAP_API_KEY` | unset | no | ZAP API key (prefer `ZAP_API_KEY_FILE`). |
| `ZAP_API_KEY_FILE` | unset | no | File holding the ZAP key (Docker secret). |
| `ZAP_API_TIMEOUT_SECONDS` | `30` | no | ZAP API request timeout. |
| `ZAP_ALLOW_PRIVATE_TARGETS` | `False` | no | Lab-only switch for private targets. Keep `false`. |
| `PDF_NATIVE_LIBRARY_DIR` | unset | no | Windows only: WeasyPrint native library folder. Leave unset in containers. |
| `RATE_LIMIT_ENABLED` | `True` | no | In-process rate limits (login, job creation, reports, uploads). Per process. |
| `FEATURE_SBOM_ENABLED` | `False` | no | SBOM module (needs its migrations). |
| `FEATURE_SBOM_VULNERABILITIES_ENABLED` | `False` | no | SBOM vulnerability analysis (with SBOM; needs catalogue). |
| `FEATURE_SBOM_VEX_ENABLED` | `False` | no | VEX documents (with SBOM + vulnerabilities). |
| `FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED` | `False` | no | Planner-statistics refresh after large imports (needs migration d3f5b7c9e1a2). |
| `FEATURE_CONTAINER_SCANNING_ENABLED` | `False` | no | Container image scanning (with SBOM + vulnerabilities). |
| `CONTAINER_REGISTRY_ALLOWLIST` | `''` (empty) | no | Registries the worker may pull from. Empty = none (fail closed). |
| `CONTAINER_REGISTRY_AUXILIARY_HOSTS` | `''` (empty) | no | Token/CDN hosts registries may redirect to. |
| `CONTAINER_REGISTRY_SECRETS_DIR` | unset | no | Directory of operator-mounted registry credential files (worker). |
| `CONTAINER_SCAN_WORK_DIR` | `'/scratch'` | no | Scratch directory for one pull + scan (worker volume). |
| `CONTAINER_SCAN_MAX_LAYERS` | `128` | no | Max image layers. |
| `CONTAINER_SCAN_MAX_COMPRESSED_BYTES` | `536870912` | no | Max compressed image size. |
| `CONTAINER_SCAN_MAX_UNCOMPRESSED_BYTES` | `2147483648` | no | Max uncompressed image size. |
| `CONTAINER_SCAN_PULL_TIMEOUT_SECONDS` | `900` | no | Pull time ceiling. |
| `CONTAINER_SCAN_SCANNER_TIMEOUT_SECONDS` | `900` | no | Syft run time ceiling. |
| `CONTAINER_SCAN_MAX_SBOM_BYTES` | `20971520` | no | Max SBOM produced by a container scan. |
| `SBOM_UPLOAD_MAX_BYTES` | `20971520` | no | SBOM upload cap (<= 50 MiB). Keep `VAPT360_PROXY_MAX_API_BODY` above it. |
| `SBOM_MAX_LINES` | `2000000` | no | Parser limit: lines of a line-oriented SBOM. |
| `SBOM_MAX_LINE_CHARS` | `1048576` | no | Parser limit: characters per line. |
| `SBOM_MAX_COMPONENTS` | `50000` | no | Parser limit: components per document. |
| `SBOM_MAX_RELATIONSHIPS` | `200000` | no | Parser limit: relationships per document. |
| `SBOM_MAX_IDENTIFIER_BYTES` | `1000` | no | Parser limit: identifier length. |
| `SBOM_MAX_NESTING_DEPTH` | `100` | no | Parser limit: JSON/XML nesting depth. |
| `SBOM_PARSE_TIMEOUT_SECONDS` | `60.0` | no | Parser wall-clock budget per document. |
| `REPORT_RETENTION_DAYS` | `365` | no | Stored PDF content older than this is cleared by `purge-retention --apply`. |
| `REPORT_RENDER_CONCURRENCY` | `2` | no | Concurrent PDF renders per API process; extra requests queue. |
| `REPORT_RENDER_QUEUE_SECONDS` | `10.0` | no | Max wait for a render slot, then 503 + Retry-After. Keep the proxy response timeout above queue + render time. |
| `DB_STATEMENT_TIMEOUT_MS` | `120000` | no | Server-side `statement_timeout` per connection (0 = none). |
| `DB_LOCK_TIMEOUT_MS` | `30000` | no | Server-side `lock_timeout` (0 = none). |
| `DB_IDLE_IN_TRANSACTION_TIMEOUT_MS` | `300000` | no | Server-side `idle_in_transaction_session_timeout` (0 = none). |
| `DB_POOL_TIMEOUT_SECONDS` | `10.0` | no | Wait for a pooled connection before failing. |
| `MOBILE_ARTIFACT_RETENTION_DAYS` | `90` | no | Uploaded APKs older than this are deleted by `purge-retention --apply`. |
| `PUBLIC_APP_URL` | `'http://localhost:5173'` | **yes** (API) | Public URL used in invitation/reset links. Production: the public origin. |
| `INVITATION_TTL_HOURS` | `72` | no | Invitation validity. |
| `PASSWORD_RESET_TTL_MINUTES` | `30` | no | Password-reset link validity. |
| `REFRESH_TOKEN_TTL_DAYS` | `7` | no | Refresh-token (cookie session) lifetime. |
| `REFRESH_COOKIE_NAME` | `'vapt360_refresh'` | no | Refresh cookie name (path /api/v1/auth, httpOnly, SameSite=Strict). |
| `SMTP_HOST` | unset | **yes** (for invitations / resets) | SMTP relay. Unset in production: invitations and resets fail. |
| `SMTP_PORT` | `587` | no | SMTP port. |
| `SMTP_USERNAME` | unset | no | SMTP user. |
| `SMTP_PASSWORD_FILE` | unset | no | File holding the SMTP password (Docker secret); never an env value. |
| `SMTP_FROM` | `'VAPT360 <no-reply@localhost>'` | no | Sender address. |
| `SMTP_STARTTLS` | `True` | no | Use STARTTLS. |
| `DB_SESSION_ROLE` | unset | **yes** | Role each transaction switches to (`SET LOCAL ROLE`) so RLS applies: `vapt360_app` (API), `vapt360_worker` (worker). Required outside development by the runtime check. |
| `DB_RUNTIME_SECURITY` | unset | recommended explicit `enforce` | Runtime DB security check mode: `enforce` (refuse to start) or `warn` (development only). Unset: `enforce` except in development. |
| `DB_EXPECTED_DATABASE` | unset | **yes** | Database name the process must be connected to (`current_database()`). Required outside development. |
| `NUCLEI_TEMPLATES_DIR` | `'/opt/nuclei-templates'` | no | Read-only vetted templates directory in the worker image. |
| `SCANNER_EGRESS_PROXY_URL` | unset | no | Forward proxy for outbound scanner traffic. Unset: nuclei-api is unavailable (fail closed). |
| `SCANNER_ALLOW_PRIVATE_TARGETS` | `False` | no | Lab-only switch. Keep `false`. |
| `SCANNER_LAB_NETWORKS` | `''` (empty) | no | Lab CIDRs Nmap may reach. Empty outside the lab. |
| `IMPORT_MAX_BYTES` | `10485760` | no | Greenbone XML import cap (<= 10 MiB). |
| `MOBSF_API_URL` | unset | no | Internal MobSF URL. Unset: mobsf-static unavailable. |
| `MOBSF_API_KEY` | unset | no | MobSF key (prefer `MOBSF_API_KEY_FILE`). |
| `MOBSF_API_KEY_FILE` | unset | no | File holding the MobSF key (Docker secret). |
| `MOBSF_REQUEST_TIMEOUT_SECONDS` | `900` | no | MobSF per-request ceiling. |
| `MOBILE_UPLOAD_MAX_BYTES` | `104857600` | no | APK upload cap (<= 250 MiB). Keep `VAPT360_PROXY_MAX_MOBILE_BODY` and `API_TMPFS_SIZE` above it. |
| `MOBILE_ZIP_MAX_ENTRIES` | `30000` | no | Zip-bomb guard: entries. |
| `MOBILE_ZIP_MAX_UNCOMPRESSED_BYTES` | `1073741824` | no | Zip-bomb guard: uncompressed size. |
| `MOBILE_ZIP_MAX_RATIO` | `200` | no | Zip-bomb guard: compression ratio. |
| `WORKER_MEMORY_LIMIT` | `'1g'` | no | Documentation only; enforced by compose `mem_limit`. |
| `WORKER_CPU_LIMIT` | `1.0` | no | Documentation only; enforced by compose `cpus`. |

### Variables read by the container helper (`backend/docker/secret_env.py`)

Not `Settings` fields. The helper runs before the API/worker/migration command and only sets the two settings below
in the environment of the process it starts.

| Variable | Meaning |
|---|---|
| `JWT_SECRET_KEY_FILE` | File whose content becomes `JWT_SECRET_KEY`. Refused if `JWT_SECRET_KEY` is also set. |
| `DATABASE_PASSWORD_FILE` | File whose content is inserted (URL-encoded) as the password of `DATABASE_URL`; `DATABASE_URL` must then carry a user and no password. |

### Variables read by uvicorn (API image)

| Variable | Image default | Meaning |
|---|---|---|
| `FORWARDED_ALLOW_IPS` | `127.0.0.1` | Addresses whose `X-Forwarded-For`/`-Proto` uvicorn trusts (`--proxy-headers`). Compose sets the proxy's fixed address. |
| `UVICORN_TIMEOUT_GRACEFUL_SHUTDOWN` | `60` | Seconds in-flight requests get after SIGTERM. |
| `UVICORN_TIMEOUT_KEEP_ALIVE` | `75` | Keep-alive timeout (above the proxy's idle reuse). |

## 2. Production deployment variables (`deploy/docker-compose.production.yml`)

Read by Docker Compose (interpolation) from `deploy/.env.production`; not by the application.

| Variable | Default | Required | Meaning |
|---|---|---|---|
| `POSTGRES_DB` | none | **yes** | Database name; also `DB_EXPECTED_DATABASE` for API and worker. |
| `POSTGRES_USER` | none | **yes** | Cluster superuser / table owner. Used only by `postgres` and the one-shot `migrate` service. |
| `VAPT360_DOMAIN` | none | **yes** | Public host name (Caddy site address). |
| `VAPT360_HTTP_PORT` | none | **yes** | Proxy HTTP port (redirects to HTTPS). 80 is taken on the current host. |
| `VAPT360_HTTPS_PORT` | none | **yes** | Proxy HTTPS port. 443 is taken on the current host. |
| `VAPT360_PUBLIC_URL` | none | **yes** | Public origin incl. non-default port; becomes `CORS_ORIGINS` and `PUBLIC_APP_URL`. |
| `VAPT360_TLS_MODE` | none | **yes** | `files`, `acme` or `internal` (see `infra/proxy/Caddyfile`). |
| `VAPT360_ACME_EMAIL` | empty | acme mode | ACME account contact. |
| `VAPT360_BIND_ADDRESS` | `0.0.0.0` | no | Host interface the proxy ports are published on. |
| `VAPT360_SECRET_POSTGRES_PASSWORD_FILE` | none | **yes** | Host path of the superuser password file. |
| `VAPT360_SECRET_API_DB_PASSWORD_FILE` | none | **yes** | Host path of the `vapt360_api_login` password file. |
| `VAPT360_SECRET_WORKER_DB_PASSWORD_FILE` | none | **yes** | Host path of the `vapt360_worker_login` password file. |
| `VAPT360_SECRET_JWT_FILE` | none | **yes** | Host path of the JWT signing key file. |
| `VAPT360_SECRET_SMTP_PASSWORD_FILE` | none | **yes** | Host path of the SMTP password file (may be empty). |
| `VAPT360_SECRET_TLS_CERT_FILE` / `VAPT360_SECRET_TLS_KEY_FILE` | none | **yes** | PEM certificate chain / key (TLS mode `files`; placeholders otherwise). |
| `VAPT360_PROXY_MAX_API_BODY` | `52MB` | no | Proxy body limit for `/api/*`. |
| `VAPT360_PROXY_MAX_MOBILE_BODY` | `105MB` | no | Proxy body limit for the APK upload route. |
| `VAPT360_PROXY_API_RESPONSE_TIMEOUT` | `180s` | no | Proxy wait for API response headers (PDF rendering). |
| `VAPT360_WEB_SUBNET` / `VAPT360_PROXY_WEB_IP` | `172.31.250.0/24` / `172.31.250.10` | no | Internal web network and the proxy's fixed address (trusted for `X-Forwarded-*`). |
| `VAPT360_API_IMAGE` / `VAPT360_WORKER_IMAGE` / `VAPT360_FRONTEND_IMAGE` | `vapt360-*:local` | release | Image references; pin by digest for a release. |
| `POSTGRES_MEMORY_LIMIT`, `POSTGRES_CPU_LIMIT`, `API_MEMORY_LIMIT`, `API_CPU_LIMIT`, `API_TMPFS_SIZE`, `WORKER_MEMORY_LIMIT`, `WORKER_CPU_LIMIT` | `2g`, `2.0`, `1536m`, `2.0`, `384m`, `1g`, `1.0` | no | Resource limits. `API_TMPFS_SIZE` must exceed `MOBILE_UPLOAD_MAX_BYTES`. |

## 3. Front end (build time)

| Variable | Default in code | Production | Meaning |
|---|---|---|---|
| `VITE_API_BASE_URL` | `http://127.0.0.1:8000` when unset (`src/services/api.ts`) | `""` (empty) | API origin baked into the bundle. Empty = same origin (`/api/v1/...` through the proxy). `frontend/Dockerfile` defaults the build argument to empty; leaving it unset in another build would bake in the development URL. |

## 4. Test suite only

`VAPT360_TEST_DB_AUTHORIZED`, `VAPT360_TEST_DB_HOST`, `_PORT`, `_NAME`, `_SYSTEM_IDENTIFIER`, `_OWNER`, `_MARKER`
and `VAPT360_TEST_ARGON2_LOW_MEMORY`: see [test-database-safety.md](test-database-safety.md). Never set in production.
