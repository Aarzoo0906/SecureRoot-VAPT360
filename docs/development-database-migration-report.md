# Development Database Migration Report

**Date:** 2026-11-16
**Outcome:** the development database moved from `c41f7b92d5e8` to **`a9c3e1f7d2b4` (head)**. Every check passed.

## 1. Database identity

| Item | Value |
|---|---|
| Source of URL | `backend/.env` `DATABASE_URL`, read by `alembic/env.py` (`alembic.ini` holds no URL). No `DATABASE_URL` override in the shell environment |
| Client endpoint | `127.0.0.1:5433`, database `vapt360`, role `vapt360` (password not printed) |
| Server | container `vapt360-postgres` (`postgres:16-alpine`), PostgreSQL 16.15; `current_database()` = `vapt360` |
| Not the test DB | The guarded test database is `vapt360_test` (`TEST_DATABASE_URL`); confirmed different |
| Not DPDPA | `dpdpa-postgres` (port 5432) not touched |

**Contents before migration:**
- 1 user (admin, active)
- 0 clients, projects, assets, authorizations, scan jobs, findings and audit events
- 6 scan profiles
- size 9,183 kB

## 2. Starting revision and chain

- Starting revision: **`c41f7b92d5e8`**.
- `alembic heads` returns the single head `a9c3e1f7d2b4`.
- The history is linear: `c41f7b92d5e8 → d7e2a9c4b1f3 → e8f3b0d5c2a4 → f4a1c9e7b2d6 → a9c3e1f7d2b4`.

## 3. Migration safety review

| Revision | Operation | Constraints / indexes | Data | Downgrade |
|---|---|---|---|---|
| `d7e2a9c4b1f3` | create `api_specifications` | PK; FKs asset/project CASCADE, created_by/archived_by SET NULL; unique (asset_id, version); indexes asset_id, project_id; partial unique `ix_api_specifications_current` | none | drops table |
| `e8f3b0d5c2a4` | insert 1 row into `scan_profiles` (`api-openapi-checks`, offline adapter, enabled) | — | seed row; pre-checked: no id or key conflict | deletes that row (fails safely if jobs reference it) |
| `f4a1c9e7b2d6` | create `finding_comments` | PK; FK finding CASCADE, author SET NULL; CHECK body 1–4000; indexes finding_id, author_id, created_at | none | drops table |
| `a9c3e1f7d2b4` | create `project_members` + backfill | PK; FK project/user CASCADE, created_by SET NULL; unique (project_id, user_id); CHECK role, origin; indexes project_id, user_id | `INSERT … SELECT` every analyst/viewer × project at global role, `origin='backfill'`, `ON CONFLICT DO NOTHING` | drops table |

**Findings of the review:**
- No existing table is altered.
- No columns are dropped.
- The only `DELETE` and drops are inside `downgrade()` functions.
- No unexpected operations.
- All four revisions ran in a single transaction (transactional DDL), so a failure would have rolled everything back.

## 4. Backup

| Item | Value |
|---|---|
| File | `D:\VAPT360-db-backups\vapt360-dev-pre-a9c3e1f7d2b4-20261116-104717.dump`, outside the repository so it can't be committed |
| Method | `docker exec vapt360-postgres pg_dump -U vapt360 -d vapt360 -Fc --no-owner`: a consistent single-snapshot dump, client version matching the server |
| Size | 59,202 bytes (non-empty) |
| SHA-256 | `872fdc5fda6875434b319bc7ba5a2aad3c9bee2cdd0d29cd0944aa82fd25588d` |
| Integrity | `pg_restore --list` succeeded (28 table/data entries); a full read of the archive with `pg_restore -f /dev/null` succeeded; spot checks show `alembic_version` = `c41f7b92d5e8` and 1 user row |
| Overwrite | New timestamped file; existence checked first |

**Restore if needed:** `docker exec -i vapt360-postgres pg_restore -U vapt360 -d vapt360 --clean --if-exists --no-owner < <file>`. Prefer `alembic downgrade c41f7b92d5e8` first, since no data was added.

## 5. Migration run

`cd D:\SecureRoot-VAPT360\backend` then `venv\Scripts\python.exe -m alembic upgrade head`. It returned exit 0 and ran the four upgrades in order. No other database modification was made.

## 6. Final revision and check

- `alembic current` returns **`a9c3e1f7d2b4 (head)`**.
- `alembic check` returns **"No new upgrade operations detected."**, so the schema matches the models.

## 7. Post-migration verification (read-only queries)

| Check | Result |
|---|---|
| `api_specifications` | present, 0 rows, all 6 constraints and 5 indexes listed in §3 |
| Seeded profile | `api-openapi-checks` / `api` / `openapi-checks` / enabled / `{"checks":"baseline","max_duration_minutes":5}`; profiles 6 → 7 |
| `finding_comments` | present, 0 rows, 4 constraints, 4 indexes |
| `project_members` | present, 7 constraints, 4 indexes |
| Users and projects preserved | 1 admin user (active), 0 projects: unchanged |
| **Backfill count** | **0 rows**, which matches the expected count: (analyst + viewer users = 0) × (projects = 0) = 0 |
| Admin membership rows | 0 |
| Rows whose role differs from the global role | 0 |

## 8. Project isolation verification

This ran through the normal application test process (`pytest`), against the guarded test database `vapt360_test` with synthetic users and projects. No real client data was used, and the development database holds none.

**`tests/test_project_membership.py`: 16 passed.**
- **Admin** reaches every project without membership.
- **Analyst member:** an analyst reaches only the projects they are a member of.
- **Viewer member:** a viewer reads only findings of projects they are a member of.
- **Analyst with a viewer membership** is read-only.
- **Non-members** get 404 on every read and write route of another project; unfiltered lists hide other projects.
- **Cross-project resource ids** expose nothing.
- **Membership management** is admin-only and audited; validation, duplicate and constraint tests pass.
- Cascades, backfill idempotence, the rollback switch and worker behaviour are covered.

**Full backend suite: 1,063 passed, 0 failed** (409.8 s).

**Project isolation state:** `PROJECT_ISOLATION_ENABLED` defaults to `true` in code. It took effect only once the `project_members` table existed, and was left unchanged until the verification above had passed. With no projects or non-admin users, nobody's access changes today. Projects and analyst/viewer users created from now on need explicit membership, assigned by an admin.

## 9. Warnings

1. **The backfill granted nothing,** because the database has no projects or non-admin users. Every future project needs members added explicitly through the Members panel, or non-admins will not see it. This is the intended secure default.
2. Backfill memberships were **not** pruned automatically (there are none).
3. The backup holds the database schema and the admin's password hash. Keep `D:\VAPT360-db-backups\` private.
4. The test-run warning is a third-party deprecation notice (`starlette.testclient`/`httpx`), not a test issue.

## 10. Git status

- Branch `main`, HEAD `5c5dc7c`.
- 0 files staged; 128 working-tree entries, all earlier uncommitted work preserved.
- No commit or push.
- This report is the only new repository file.

## 11. Services

- No scanner, worker or MobSF container was started.
- Every running container (`vapt360-postgres`, `vapt360-zap`, `vapt360-egress-proxy`, and the `dpdpa-*` set) shows "Up 3 days", which predates this work.
- No Compose or scanner configuration, DPDPA service, volume or storage was modified.
- No live scans were run.
