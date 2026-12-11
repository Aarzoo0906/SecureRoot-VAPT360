# Monitoring

Sections 1-5 describe what exists in the code and deployment files today. Section 6 lists **proposed** alerts:
none of them is implemented, and no metrics exporter, log shipper or alerting system is part of the repository.

## 1. Health endpoints (API)

| Endpoint | Behaviour | Exposure |
|---|---|---|
| `GET /health` | Static `{"status": "healthy", ...}`; no database access. Liveness only. | Internal. Used by the API image's `HEALTHCHECK` and by the proxy's active health check. Not routed by the public proxy (only `/api/*` is). |
| `GET /health/db` | `SELECT 1` on the application engine; `200 {"database": "connected"}` or `503 {"database": "disconnected"}`. Never echoes the URL or error text. | Internal. Readiness check for operators: `docker compose exec api python -c "import urllib.request as u; print(u.urlopen('http://127.0.0.1:8000/health/db').read())"`. |
| `GET /api/v1/workers/status` | Authenticated. Aggregate worker status (`operational`, `unavailable`, `stale`), healthy/starting/stale counts, last heartbeat; per-worker detail for super admins only. | Public through the proxy (login required). The front end shows it. |

Note: a process whose runtime database security check fails never becomes healthy at all, because the check runs
before the API serves its first request (see [database-security.md](database-security.md)).

## 2. Container healthchecks (`deploy/docker-compose.production.yml`)

| Service | Check |
|---|---|
| `postgres` | `pg_isready` |
| `api` | image `HEALTHCHECK`: `GET http://127.0.0.1:8000/health` |
| `worker` | `python -m app.workers.healthcheck`: the health file (`WORKER_HEALTH_FILE`) exists, says `starting`/`healthy`/`shutting_down`, and is younger than `WORKER_STALE_SECONDS`. The worker rewrites it only after a **successful** database heartbeat, so a fresh file also proves database reachability. The check opens no connection itself. |
| `frontend` | image `HEALTHCHECK`: `GET http://127.0.0.1:8080/healthz` (nginx) |
| `proxy` | `GET http://127.0.0.1:9180/healthz` (a loopback-only Caddy site, never published) |

`docker ps` / `docker compose ps` show the health state; with `restart: unless-stopped`, Docker restarts crashed
containers but does **not** restart an unhealthy one by itself.

## 3. Worker heartbeat registry

Workers register in `worker_instances` and heartbeat every `WORKER_HEARTBEAT_SECONDS` (30 s); a worker whose last
heartbeat is older than `WORKER_STALE_SECONDS` (90 s) is reported stale. Rows of stopped/stale workers older than
`WORKER_REGISTRY_RETENTION_DAYS` are pruned at worker start-up. Jobs hold a lease (`WORKER_LEASE_SECONDS`); expired
leases are recovered by stale detection.

## 4. Audit events

`audit_events` is append-only (`app/services/audit_service.py`: one write path, metadata redacted, detail bounded,
no update/delete function). Visible to authorised users at `GET /api/v1/audit-events`. Event types found in the code
include:

* identity: `user.created`, `user.updated`, `user.logout`, `user.password_changed`, `user.password_reset`,
  `user.password_reset_requested`, `invitation.created|resent|revoked|accepted`, `platform.invitation_*`,
  `platform.user_status_changed`, `organization.created|updated|profile_updated`;
* access: `project.member_added|member_removed|member_role_changed`, `authorization.created|updated|approved|revoked|...`;
* scanning: `scan_job.queued|claimed|cancel_requested|cancelled|failed|imported|rerun`, `findings.ingested`,
  `findings.ingestion_failed`;
* workers: `worker.registered|stopped|crashed|stale_detected|lease_lost|recovery`;
* reports: `report.generated|downloaded|expired`; findings: `finding.status_changed|comment_added`.

Each event records an outcome (`success`, `failure`, `denied`). **Not audited today:** successful and failed logins
(failed logins only feed the in-process rate limiter).

## 5. Logs

* API: uvicorn access and error logs on stdout/stderr. The application's own loggers (`vapt360.*`) are not given a
  handler by the API at start-up, so as far as the code shows only their WARNING-and-above messages reach stderr
  (Python's last-resort handler), e.g. the runtime security CRITICAL line and "UNSAFE database runtime" warnings.
* Worker: `app/workers/log_redaction.py` configures logging with a redacting formatter; output on stdout/stderr.
* Proxy (Caddy): JSON access log on stdout (`Authorization`/`Cookie` headers redacted by Caddy by default) and
  JSON runtime log.
* Frontend (nginx): standard access/error log on stdout/stderr.
* Production compose: Docker `json-file` driver, 20 MB x 5 files per container. No central log shipping.

## 6. Proposed alerts (NOT implemented)

| # | Condition | Source | Suggested threshold |
|---|---|---|---|
| A1 | API container unhealthy or restarting | `docker inspect` health / restart count | unhealthy > 2 min; > 3 restarts / 15 min |
| A2 | `/health/db` returns 503 | probe from inside the `web`/`db` network | 2 consecutive failures |
| A3 | Worker status `unavailable` or `stale` | `/api/v1/workers/status` or `worker_instances` | > 5 min |
| A4 | Queue age: oldest `queued` scan job | `scan_jobs` | > 30 min |
| A5 | Runtime security refusal (`refuses to start: unsafe database runtime`) | API/worker logs | any occurrence |
| A6 | Proxy 5xx rate / upstream timeouts (PDF) | Caddy JSON access log | 5xx > 2 % over 10 min; any 504 on report routes |
| A7 | 503 with `Retry-After` on report generation (render queue full) | API/proxy logs | > 10 / hour |
| A8 | Rate-limit 429 spikes on `/api/v1/auth/login` | proxy log | > 50 / 10 min per client |
| A9 | Backup job non-zero exit or no complete run in 26 h | backup scheduler / backup directory | any |
| A10 | Restore rehearsal not passed in the last 30 days | rehearsal records | any |
| A11 | TLS certificate expiry (mode `files`) | certificate file / external probe | < 21 days |
| A12 | Disk: PostgreSQL volume, worker scratch volume, backup target | host metrics | > 80 % |
| A13 | PostgreSQL connections near the login limits (40 API / 20 worker) | `pg_stat_activity` | > 80 % |
| A14 | Long-running or idle-in-transaction sessions | `pg_stat_activity` | > `DB_STATEMENT_TIMEOUT_MS` |
| A15 | `report.downloaded` / `user.password_reset_requested` / `authorization.revoked` anomalies | `audit_events` | baseline-dependent |

Proposed tooling (not chosen, not implemented): an external HTTPS probe for the public URL, container health
polling, and log-based alerts from a central log store.
