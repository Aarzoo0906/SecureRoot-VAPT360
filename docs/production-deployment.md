# Production deployment

Status (2026-12-11): **reviewable baseline, not deployed.** The files below were written and statically
validated (`docker compose config`, YAML parse, `bash -n`, PowerShell parser). **No image has been built, no
container started, the CI workflow has not run, and nothing has been tested end to end.** Treat every step as
unverified until a rehearsal on a non-production host has been recorded.

| File | Purpose |
|---|---|
| `backend/Dockerfile.api` | API image: multi-stage, `python:3.12.12-slim-bookworm` (tag; pin digest for release), WeasyPrint native libraries, uid 10001, read-only-root friendly, uvicorn without `--reload`, `HEALTHCHECK` on `/health` |
| `backend/docker/secret_env.py` | Entry-point helper: `JWT_SECRET_KEY_FILE` and `DATABASE_PASSWORD_FILE` -> environment of the exec'd process only |
| `backend/Dockerfile.worker` | Existing worker image, unchanged, reused |
| `frontend/Dockerfile`, `frontend/nginx.conf`, `frontend/.dockerignore` | Vite build served by `nginxinc/nginx-unprivileged` (tag; pin digest for release) with SPA fallback, security headers, gzip, cache policy |
| `infra/proxy/Caddyfile` | TLS termination, HTTP->HTTPS redirect, HSTS, body limits, timeouts, routing |
| `deploy/docker-compose.production.yml` | `postgres`, `migrate` (one-shot), `api`, `worker`, `frontend`, `proxy` |
| `deploy/.env.production.example` | Every variable with placeholders (no secrets) |
| `infra/backup/*` | Backups and restore rehearsal ([backup-restore.md](backup-restore.md)) |
| `.github/workflows/ci.yml` | CI (tests on a disposable PostgreSQL, lint, audits, secret scan, image build + Trivy) |

## 1. Architecture

```
 Internet ──► proxy (Caddy)  ── edge network (published ports: VAPT360_HTTP_PORT, VAPT360_HTTPS_PORT)
                 │  /api/*  ──► api:8000      ┐
                 │  /*      ──► frontend:8080 ┘  web network (internal, 172.31.250.0/24, proxy = .10)
 api ──► postgres:5432 ◄── worker, migrate        db network (internal)
 api ──► SMTP relay                               api_egress network (outbound only)
```

* Only `proxy` publishes ports. PostgreSQL and the worker are on internal networks only; the proxy is not on the
  `db` network and cannot reach them.
* Only `/api/*` is routed to the API. The API's `/docs`, `/openapi.json`, `/health`, `/health/db` and `/` are not
  reachable from outside.
* The SPA is built with `VITE_API_BASE_URL=""`, so it calls `/api/v1/...` on its own origin; `CORS_ORIGINS` and
  `PUBLIC_APP_URL` are both the public origin (`VAPT360_PUBLIC_URL`).
* uvicorn runs with `--proxy-headers` and trusts `X-Forwarded-For/-Proto` only from the proxy's fixed address
  (`FORWARDED_ALLOW_IPS`), so the per-IP login rate limit sees real client addresses. Caddy discards
  client-supplied forwarding headers. (The comment in `app/core/rate_limit.py` says X-Forwarded-For is not trusted;
  with this setup uvicorn rewrites the peer address before the application sees it, from the proxy only.)

## 2. Ports on this host

Ports **80 and 443 are already used by an unrelated DPDPA Caddy** on the current machine. The compose file
therefore has **no default ports**: `VAPT360_HTTP_PORT` and `VAPT360_HTTPS_PORT` must be set (e.g. 8080/8443) and
the same numbers are used inside the container, so Caddy's HTTP->HTTPS redirect points at the real public port.
Check before starting: `netstat -ano | findstr ":8443"` (Windows) / `ss -ltn` (Linux).

Consequences of non-standard ports:

* Automatic ACME certificates do not work (HTTP-01 needs public port 80, TLS-ALPN-01 needs 443). Use
  `VAPT360_TLS_MODE=files` with a certificate obtained elsewhere (e.g. DNS-01), or put VAPT360 behind the existing
  front proxy (not covered here; owner decision).
* Users must include the port in the URL; `VAPT360_PUBLIC_URL` must include it too.
* HSTS (`max-age=31536000; includeSubDomains`, no preload) applies to the host name on every port. Do not enable it
  on a host name shared with services that are not HTTPS-only.

## 3. TLS modes (`VAPT360_TLS_MODE`)

| Mode | Certificate source | Requirements |
|---|---|---|
| `files` | `/run/secrets/tls_cert`, `/run/secrets/tls_key` (Docker secrets) | PEM chain + key readable inside the container (see 4). Renewal is manual: replace the files, then `docker compose restart proxy`. |
| `acme` | Let's Encrypt/ZeroSSL, stored in the `proxy_data` volume | Public ports 80 and 443 reach this proxy; DNS points here; `VAPT360_ACME_EMAIL`. Not possible on the current host (ports taken). |
| `internal` | Caddy's local CA | Rehearsal/testing only. |

TLS 1.2 and 1.3 only. HTTP/3 is not advertised (only TCP ports are published).

## 4. Secret files

No secret is an environment variable or a default in the compose file. Each is a file referenced by a **required**
variable (`${VAR:?}`); a missing variable stops `docker compose` before anything starts.

| Secret | Variable | Read by | Content |
|---|---|---|---|
| `postgres_password` | `VAPT360_SECRET_POSTGRES_PASSWORD_FILE` | postgres (initdb only), `migrate` | superuser password |
| `api_db_password` | `VAPT360_SECRET_API_DB_PASSWORD_FILE` | api | `vapt360_api_login` password |
| `worker_db_password` | `VAPT360_SECRET_WORKER_DB_PASSWORD_FILE` | worker | `vapt360_worker_login` password |
| `jwt_secret_key` | `VAPT360_SECRET_JWT_FILE` | api | >= 32 random characters |
| `smtp_password` | `VAPT360_SECRET_SMTP_PASSWORD_FILE` | api (`SMTP_PASSWORD_FILE`) | SMTP password, may be empty |
| `tls_cert`, `tls_key` | `VAPT360_SECRET_TLS_CERT_FILE`, `VAPT360_SECRET_TLS_KEY_FILE` | proxy (mode `files`) | PEM chain / key; empty placeholder files in other modes |

Create them on Linux (example; never inside the repository):

```bash
install -d -m 700 /srv/vapt360-secrets && cd /srv/vapt360-secrets
for f in postgres_password api_db_password worker_db_password jwt_secret_key; do
  python3 -c "import secrets; print(secrets.token_hex(32))" > "$f"
done
: > smtp_password            # or the real SMTP password
chmod 444 ./*                # see below
```

Compose (non-Swarm) bind-mounts secret files with their **host** permissions and ignores `uid`/`gid`/`mode`.
The containers run as different users (api 10001, worker `vapt`, proxy root without `DAC_OVERRIDE`), so the files
must be readable inside the container: keep the files world-readable (0444) and protect them with the **directory**
(0700, owned by the operator/root), which containers never see. Use hex passwords: they are inserted into the
database URL (URL-encoded by `secret_env.py`, so other characters work too, but hex avoids surprises in psql
`-v` arguments).

How the API/worker get their DB password and JWT key: `DATABASE_URL` in the compose file has a user and no
password; `backend/docker/secret_env.py` (the API image's entry point; bind-mounted read-only into the unchanged
worker image) reads `DATABASE_PASSWORD_FILE` / `JWT_SECRET_KEY_FILE` and execs the real command with the completed
values in its environment. They never appear in `docker inspect` or on a command line. ZAP/MobSF/SMTP keys already
have native `*_FILE` support in `config.py`.

## 5. First installation

Run from `deploy/` with `deploy/.env.production` (copy of the example, `chmod 600`):

```bash
alias dc='docker compose --env-file .env.production -f docker-compose.production.yml'
dc config > /dev/null                                   # 1. validate interpolation (fails on missing variables)
dc build                                                # 2. build api, worker, frontend images (or pull pinned images)
dc up -d postgres                                       # 3. database only; wait for healthy
dc --profile migrate run --rm migrate                   # 4. alembic upgrade head, as the owner
```

5. Create the least-privilege logins (owner approval; see [database-security.md](database-security.md)). The
   verifiers are computed locally; the plaintext passwords never reach the server:

```bash
API_V="$(python3 -I ../infra/database/scram_verifier.py < /srv/vapt360-secrets/api_db_password)"
WRK_V="$(python3 -I ../infra/database/scram_verifier.py < /srv/vapt360-secrets/worker_db_password)"
REV="$(dc --profile migrate run --rm migrate alembic current 2>/dev/null | awk '{print $1}' | tail -n1)"
{ printf '\\set api_verifier %s\n\\set worker_verifier %s\n' "'$API_V'" "'$WRK_V'";
  cat ../infra/database/p0_runtime_logins.sql; } \
  | dc exec -T postgres sh -c 'PGPASSWORD="$(cat /run/secrets/postgres_password)" psql -v ON_ERROR_STOP=1 \
      -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v expected_db="$POSTGRES_DB" -v expected_revision='"$REV"
```

   (Review this command before use; it has not been executed. The SQL script refuses to run unless the database
   name and Alembic revision match, and rolls back on any failed post-check.)

6. Start the rest and check:

```bash
dc up -d                                     # api, worker, frontend, proxy
dc ps                                        # all healthy?
dc logs api | grep -i "runtime security"     # see note in monitoring.md on API log levels
curl -fsS https://<domain>:<https-port>/api/v1/auth/registration
```

7. Bootstrap the first platform super admin with the owner login (the operator CLI acts across organisations and
   needs the owner):

```bash
dc --profile migrate run --rm -T migrate python -m app.cli create-super-admin \
   --email admin@example.com --full-name "Platform Admin" --password-stdin < /path/to/one-line-password-file
```

8. Take a first backup and run a restore rehearsal ([backup-restore.md](backup-restore.md)).

## 6. Upgrades and rollback

1. Backup ([backup-restore.md](backup-restore.md)) and note the current Alembic revision and image digests.
2. Build/pull the new images (pinned by digest).
3. `dc stop worker api` (the worker finishes or fails its job gracefully within `stop_grace_period`).
4. `dc --profile migrate run --rm migrate` (only if the release contains migrations).
5. `dc up -d api worker frontend proxy`; verify health and the runtime-security log line.

Rollback: redeploy the previous image digests. If migrations ran, a schema downgrade is a separate, owner-approved
decision (some downgrades are deliberately refused, e.g. `f9b2d6e4a8c3`); restoring the pre-upgrade backup into a
new database is the safer path.

## 7. Hardening applied in the compose file

* `no-new-privileges`, `cap_drop: [ALL]` on every service; `postgres` adds back only CHOWN, DAC_OVERRIDE, FOWNER,
  SETGID, SETUID (entry point prepares the data directory as root, then drops to `postgres`); `proxy` adds only
  NET_BIND_SERVICE.
* `read_only: true` everywhere, with tmpfs for `/tmp` (api 384 MB by default: request bodies up to
  `MOBILE_UPLOAD_MAX_BYTES` are spooled there; fontconfig cache), `/var/run/postgresql`, Caddy `/config`. Persistent
  volumes only for PostgreSQL data, worker scratch and Caddy data.
* Limits: postgres 2 GB / 2 CPU, api 1.5 GB / 2 CPU, worker 1 GB / 1 CPU, frontend 128 MB / 0.5 CPU, proxy 256 MB /
  1 CPU, migrate 512 MB / 1 CPU; `pids_limit` on all. Adjust to the host; the current development machine has
  little free RAM.
* `restart: unless-stopped` (migrate: `no`), healthchecks on all long-running services, `init: true` and
  `stop_grace_period` (api 75 s > uvicorn's 60 s graceful shutdown; worker 45 s as in development).
* Log rotation: `json-file` 20 MB x 5.
* API runs a single uvicorn process: the rate limiter and `REPORT_RENDER_CONCURRENCY` are per process. More
  processes or replicas multiply those limits (and the DB pool: 5 + 10 overflow per process, within the login's
  CONNECTION LIMIT 40).

## 8. Limits and timeouts (end to end)

| Concern | Application | Proxy (Caddy) |
|---|---|---|
| APK upload | `MOBILE_UPLOAD_MAX_BYTES` 100 MiB (max 250) | 105 MB on `POST /api/v1/assets/{id}/mobile-artifacts` |
| SBOM upload | `SBOM_UPLOAD_MAX_BYTES` 20 MiB (max 50) | 52 MB on other `/api/*` |
| Greenbone import | `IMPORT_MAX_BYTES` 10 MiB | 52 MB |
| VEX document | 5 MiB (code) | 52 MB |
| SPA requests | - | 64 KB |
| PDF generation | queue wait `REPORT_RENDER_QUEUE_SECONDS` 10 s, then 503 + Retry-After; 115 pages measured at 42 s | 180 s response-header timeout |
| Slow clients | - | read body 10 min, write 10 min, header 15 s, idle 2 min |
| DB statements | 120 s statement / 30 s lock / 300 s idle-in-transaction | - |

The application enforces its own limits exactly (413); the proxy limits are an outer bound. When raising an
application limit, raise the proxy limit (and `API_TMPFS_SIZE` for uploads) with it.

## 9. Scanner side-cars (opt-in profiles)

The services from the development `docker-compose.yml` that were verified live on 2026-12-11 (ZAP 2.17.0, MobSF
v4.6.4, Squid egress proxy, lab targets) are included as **opt-in compose profiles**. Without a profile the stack is
unchanged and the adapters fail closed (`adapter_unavailable`).

| Profile | Services | Purpose |
|---|---|---|
| `scanners` | `egress-proxy`, `zap` | Web (ZAP) and API (Nuclei) scanning through the egress allowlist |
| `mobsf` | `mobsf` | Mobile static analysis; ~1.5 GB RAM, does not fit beside ZAP on a 4 GB host |
| `lab` | `lab-web` (10.250.250.10), `lab-net` (10.250.250.20) | Intentionally weak local targets for demos |

```bash
docker compose -f deploy/docker-compose.production.yml --env-file deploy/.env.production \
  --profile scanners --profile lab up -d
```

* The worker joins `db`, `zap_control`, `egress_control`, `mobsf_control` and `scanner_lab`; **all are internal**.
  Only `egress-proxy` sits on the non-internal `scanner_egress` network, so every scanner request passes the Squid
  policy in `infra/egress-proxy/squid.conf`.
* `zap_api_key` and `mobsf_api_key` are secret files (`VAPT360_SECRET_ZAP_API_KEY_FILE`,
  `VAPT360_SECRET_MOBSF_API_KEY_FILE`); both must exist (they may be empty when the profile is off).
* `SCANNER_LAB_NETWORKS` stays empty unless `--profile lab` is used. Scanning anything else still needs an approved
  authorization and scope in the application.
* Container-image scanning (Syft) stays off until `FEATURE_CONTAINER_SCANNING_ENABLED` and
  `CONTAINER_REGISTRY_ALLOWLIST` are set with owner approval.
* Validated with `docker compose config` for no profile, `scanners`, and `scanners+mobsf+lab` (2026-12-11).
  The images have **not** been built or started from this file yet.

## 10. Not implemented / open

* Release pinning by digest (images and CI actions): documented, not done.
* Automatic certificate renewal for `files` mode; certificate expiry alerting (see [monitoring.md](monitoring.md)).
* Native `*_FILE` settings in `config.py` (bridged by `secret_env.py`).
* `requirements.txt` mixes runtime and test packages; the API image filters `pytest`, `pypdf`, `iniconfig`,
  `pluggy` by name. A separate runtime requirements file is proposed.
* The CSP keeps `style-src 'unsafe-inline'` until a browser run in report-only mode shows it can be dropped.
