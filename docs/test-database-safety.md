# Test database safety

The backend test suite migrates its database (`alembic upgrade head`) and writes to it. Since P1-8 (2026-12-11) it
runs only against a database that has been **explicitly declared** as a disposable test target and whose live
identity matches that declaration. The rules are implemented in `backend/tests/db_guard.py` and enforced by
`backend/tests/conftest.py` (`pytest_sessionstart` before anything connects, and again in the `test_engine`
fixture after connecting and before the first migration). Background: the earlier rule ("the name contains
`test`") accepted `vapt360_test` on the protected development cluster.

> Never run `pytest` without these variables set deliberately. Without them the suite stops with a usage error,
> which is the intended outcome.

## 1. Declaring an approved disposable target

All of the following must be set in the environment of the pytest process:

| Variable | Value |
|---|---|
| `VAPT360_TEST_DB_AUTHORIZED` | exactly `1` |
| `VAPT360_TEST_DB_HOST` | loopback host of the disposable cluster (`127.0.0.1`, `::1` or `localhost`) |
| `VAPT360_TEST_DB_PORT` | its TCP port |
| `VAPT360_TEST_DB_NAME` | the database name; must contain `_test`, `test_`, `-test` or `test-` |
| `VAPT360_TEST_DB_SYSTEM_IDENTIFIER` | the cluster's numeric system identifier: `SELECT system_identifier FROM pg_control_system();` |
| `VAPT360_TEST_DB_OWNER` | the database owner (`pg_get_userbyid(datdba)`) |
| `VAPT360_TEST_DB_MARKER` | the database COMMENT, exactly; must start with `Disposable: VAPT360` and be at least 8 characters longer than that prefix, single line |
| `TEST_DATABASE_URL` | `postgresql+psycopg://<user>:<password>@<host>:<port>/<name>` with exactly the declared host, port and name |
| `DATABASE_URL` | still required by the settings; must point to a **different server** (host/port) than `TEST_DATABASE_URL` |

Preparing a disposable cluster (example; run against the disposable cluster only, as its superuser):

```sql
COMMENT ON DATABASE vapt360_ci_test IS 'Disposable: VAPT360 CI run 123456-1';
SELECT system_identifier FROM pg_control_system();          -- -> VAPT360_TEST_DB_SYSTEM_IDENTIFIER
SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = current_database();  -- -> VAPT360_TEST_DB_OWNER
```

The CI workflow (`.github/workflows/ci.yml`, job `backend`) does exactly this against a `postgres:16` service
container: it sets the marker with `COMMENT ON DATABASE`, reads the system identifier, reads the comment back and
exports both to `$GITHUB_ENV`. Its `DATABASE_URL` points at `127.0.0.1:9`, where nothing listens, so the
"different server" rule holds and no development database can be reached. (The workflow has not been executed yet.)

## 2. What is refused

Before connecting (`assert_safe_test_database`, pure checks):

1. `VAPT360_TEST_DB_AUTHORIZED` is not `1`.
2. Any of the six `VAPT360_TEST_DB_*` declaration variables is missing; the port is not a TCP port; the system
   identifier is not numeric; the marker does not start with `Disposable: VAPT360`, is too short or too long
   (> 1000), or contains a line break or NUL.
3. `TEST_DATABASE_URL` is unset (there is no fallback to `DATABASE_URL`), is not a PostgreSQL URL, or names a
   protected database: `vapt360`, `postgres`, `template0`, `template1` or any name starting with `vapt360_restore`
   (restore copies, including restore rehearsals named `vapt360_restore_rehearsal_*`).
4. The database name carries no test marker (`_test`, `test_`, `-test`, `test-`).
5. `TEST_DATABASE_URL` is on the same server (host and port; `localhost`/`::1` normalised to `127.0.0.1`) as
   `DATABASE_URL`.
6. The host is not a loopback address (tests never reach another machine).
7. Host, port or database name differ from the declared target.

After connecting, before any migration or write (`verify_test_database_identity`):

8. `current_database()`, the cluster system identifier, the database owner or the database comment differ from the
   declaration, or the identity cannot be read at all (any error counts as "unproven").

Error messages describe URLs as `host:port/database` only; credentials never appear.

## 3. Disposable migration round-trip databases

The opt-in migration round-trip test creates and drops its own database on the approved server. Its name must start
with `vapt360_test_migration_`, contain only letters, digits and `_`, and differ from both the shared test database
and the development database; `TEST_DATABASE_URL` must pass all checks above first
(`assert_disposable_migration_database`).

## 4. Related settings

* `VAPT360_TEST_ARGON2_LOW_MEMORY=1` (optional, test process only): uses low-memory Argon2id parameters in the test
  process when the host has little free RAM. Production hashing is unchanged.
* The test fixtures always run as the table owner; `DB_SESSION_ROLE` from `backend/.env` is cleared for the test
  session. RLS tests switch roles explicitly.
