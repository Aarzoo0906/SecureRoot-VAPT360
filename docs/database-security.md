# Database security model

What is implemented today (2026-12-11), where it lives, and what is still pending. Sources: Alembic migrations
under `backend/alembic/versions/`, `backend/app/db/rls.py`, `backend/app/db/runtime_security.py`,
`infra/database/*.sql|*.py`, `backend/tests/db_guard.py`.

> **Status of the least-privilege logins:** `infra/database/p0_runtime_logins.sql` is **prepared, not applied**.
> On the current database (host port 5433, database `vapt360`) the API and worker still log in as the cluster
> superuser. Applying the script there, and switching the API/worker to the new logins
> (`docker-compose.leastpriv.yml` for the worker), is **pending owner approval**. Until then, the runtime check
> below would refuse to start any process running with `DB_RUNTIME_SECURITY=enforce` against that database.

## 1. Roles

| Role | LOGIN | Created by | Purpose and attributes |
|---|---|---|---|
| Cluster superuser (`POSTGRES_USER`) | yes | postgres image | Table owner; runs migrations, operator CLI, backups. Bypasses RLS (owner, superuser). Must not be used by the API or worker in production. |
| `vapt360_app` | **no** | migration `c3f9a7d2e5b8` | Privilege role of the API. NOSUPERUSER, NOBYPASSRLS, NOCREATEDB, NOCREATEROLE. RLS policies apply. |
| `vapt360_worker` | **no** | `c3f9a7d2e5b8`; BYPASSRLS removed by `f9b2d6e4a8c3`; grants reduced by `f1b3d5e7a9c2` | Privilege role of the worker. Under RLS (queue scope for claiming, the job's organisation for processing). Only the table privileges the worker code needs; future tables grant it nothing by default. |
| `vapt360_stats_maint` | **no** | migration `d3f5b7c9e1a2` | NOINHERIT, NOBYPASSRLS, member of nothing; owns one restricted SECURITY DEFINER function that refreshes planner statistics of the large SBOM/VEX tables (used only when `FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED=true`). |
| `vapt360_api_login` | yes | `infra/database/p0_runtime_logins.sql` (**not yet applied on 5433**) | API runtime login: member of `vapt360_app` only (INHERIT, SET), NOSUPERUSER, NOBYPASSRLS, NOCREATEDB, NOCREATEROLE, NOREPLICATION, CONNECTION LIMIT 40, owns nothing. |
| `vapt360_worker_login` | yes | same script | Worker runtime login: member of `vapt360_worker` only, same attributes, CONNECTION LIMIT 20. |

Migration `f1b3d5e7a9c2` also revokes CONNECT and TEMPORARY on the database from PUBLIC; the P0 script grants
CONNECT to the two logins explicitly.

## 2. Row-level security

* Every tenant table (a table with `organization_id` or `project_id`) has RLS enabled and a `tenant_isolation`
  policy (migration `c3f9a7d2e5b8` and the module migrations after it). The owner bypasses RLS because tables do
  not use `FORCE ROW LEVEL SECURITY`; that is why the runtime logins must not own, or be able to become the owner
  of, any table.
* `app/db/rls.py` runs, at the start of **every** transaction: `SET LOCAL ROLE <DB_SESSION_ROLE>` (when set) and
  transaction-local `set_config('app.org_id', ...)` / `set_config('app.scope', ...)`. Scopes: `auth` (until the
  user is known; users/organisations only), `tenant`, `platform` (super admin: organisations and users, never
  assessment data), `none`. Nothing uses session-level `SET`, so pooled connections never carry context.
* The operator CLI (`python -m app.cli ...`) clears `DB_SESSION_ROLE` and acts as the configured login, i.e. it
  must be run with the owner's credentials (in production: through the `migrate` service, see
  [production-deployment.md](production-deployment.md)).

## 3. Why separate LOGIN roles (P0-1)

With the superuser as login, `SET LOCAL ROLE vapt360_app` is the only thing that makes RLS apply, and any injected
`RESET ROLE` / `SET ROLE` returns to the superuser. The P0 logins can only become their own NOLOGIN privilege role,
so even a successful SQL injection stays inside RLS and that role's grants.

`p0_runtime_logins.sql` (run once by the owner with psql; one transaction; changes no table, row, policy, owner or
existing role):

* pre-checks: connected database = `-v expected_db`; `alembic_version` = `-v expected_revision`; `vapt360_app` and
  `vapt360_worker` exist and are NOLOGIN, non-superuser, non-BYPASSRLS, non-CREATEROLE; the two logins do not exist
  yet; the passwords are given as SCRAM-SHA-256 verifiers (never plaintext; generate them with
  `infra/database/scram_verifier.py`, which reads the password from stdin); no tenant table lacks RLS or a policy;
* creates the two logins, grants CONNECT and the single membership each, adds role comments;
* post-checks inside the same transaction: no privileged role is reachable from either login and neither can become
  the owner of any public object; otherwise everything rolls back.

`p0_runtime_logins_rollback.sql` removes the two logins (refuses while they still have sessions).
`p0_verify_runtime_logins.py` verifies a live database as the runtime login: the application's own startup check,
refused escalation attempts (SET ROLE to the owner, disabling RLS, reading `pg_authid`, `COPY ... TO PROGRAM`,
CREATE ROLE, `session_replication_role`, `pg_read_file`), per-organisation isolation counts, and optional write
probes (rehearsal only). The admin connection it uses is read-only.

## 4. Runtime security check (`app/db/runtime_security.py`)

Runs before the API serves its first request (`lifespan` in `app/main.py`) and before the worker claims a job
(`app/workers/scan_worker.py`). On a fresh connection it verifies:

1. the login (`session_user`) and every role reachable from it through `pg_auth_members` have none of SUPERUSER,
   BYPASSRLS, CREATEROLE, REPLICATION, CREATEDB, and none of the privileged built-in roles (`pg_read_server_files`,
   `pg_write_server_files`, `pg_execute_server_program`, `pg_read_all_data`, `pg_write_all_data`,
   `pg_signal_backend`, `pg_checkpoint`, `pg_create_subscription`, `pg_use_reserved_connections`,
   `pg_database_owner`) is reachable;
2. the login cannot become the owner of any table in `public`;
3. every `public` table with `organization_id` or `project_id` has RLS enabled and at least one policy;
4. `DB_SESSION_ROLE`, when set, is a role the login can switch to;
5. outside development: `DB_SESSION_ROLE` and `DB_EXPECTED_DATABASE` are set and `current_database()` equals
   `DB_EXPECTED_DATABASE`.

Mode: `DB_RUNTIME_SECURITY=enforce` raises and the process does not start; `warn` logs each problem and continues.
Unset means `enforce` everywhere except `APP_ENV=development`. `warn` with `staging`/`production` is rejected by the
settings validator. If the check itself fails (connection error, missing catalog access), the result is
"could not be verified", which is treated as unsafe. Messages contain role and database names, never credentials or
URLs. `deploy/docker-compose.production.yml` sets `enforce`, `DB_EXPECTED_DATABASE` and `DB_SESSION_ROLE`
explicitly for both the API and the worker.

## 5. Connection-level limits (P1-2)

Every connection of the API/worker is opened with libpq options for `statement_timeout`
(`DB_STATEMENT_TIMEOUT_MS`, 120 s), `lock_timeout` (`DB_LOCK_TIMEOUT_MS`, 30 s) and
`idle_in_transaction_session_timeout` (`DB_IDLE_IN_TRANSACTION_TIMEOUT_MS`, 300 s); the pool waits at most
`DB_POOL_TIMEOUT_SECONDS` (10 s) for a connection (`app/db/session.py`). PDF rendering never holds a connection.

## 6. Test database guard

The test suite migrates and writes its database, so it is fenced separately: it runs only against an explicitly
declared, loopback, disposable database whose live identity (database, cluster system identifier, owner, comment
marker) matches the declaration, on a different server from `DATABASE_URL`, and never against `vapt360`,
`postgres`, templates or `vapt360_restore*`. Details: [test-database-safety.md](test-database-safety.md).

## 7. Network exposure

* Development (`docker-compose.yml`): PostgreSQL publishes only on `127.0.0.1:${POSTGRES_PORT}`; the worker reaches
  it over the internal `vapt360_db` network.
* Production baseline (`deploy/docker-compose.production.yml`, not yet deployed): no published database port; only
  `api`, `worker` and the one-shot `migrate` share the internal `db` network with PostgreSQL. Password authentication
  is SCRAM-SHA-256 (`POSTGRES_INITDB_ARGS`, effective when the data directory is first initialised).

## 8. Not implemented / proposed

* Proposed: `FORCE ROW LEVEL SECURITY` on tenant tables (would also bind the owner); not implemented.
* Proposed: a dedicated non-superuser migration owner instead of the cluster superuser; not implemented.
* Proposed: TLS between application and PostgreSQL (today both sit on an internal Docker network); not implemented.
* Proposed: native `*_FILE` support for `DATABASE_URL`/`JWT_SECRET_KEY` in `config.py` (today bridged by
  `backend/docker/secret_env.py`); not implemented.
* Login success/failure is not written to the audit trail (only logout and account events are); see
  [monitoring.md](monitoring.md).
