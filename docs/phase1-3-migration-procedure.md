# Phase 1–3 schema migration procedure (D-15)

**Status:** procedure only. **Not executed.** Written 2026-12-07 for the owner's review.
**Scope:** bring `vapt360` (and, separately, `vapt360_test`) on the PostgreSQL cluster at 127.0.0.1:5433 (container
`vapt360-postgres`) to the Phase 3 head `e5a7c9b1d3f4`.
**Out of scope:** the DPDPA environment (separate cluster, port 5432). Nothing here touches it.

**Who runs it:** the owner, or an operator the owner names, in an approved maintenance window. An assistant must not
run any step against 5433 without explicit approval for that run.

## 1. What the migration does

Alembic chain (linear, single head). Phase 1–3 revisions, in order:

| Revision | Phase | Change | Cluster-wide effect |
|---|---|---|---|
| `a7c9e2f4b6d8` | 1 (SBOM) | SBOM tables, RLS policies, grants | grants to existing roles only |
| `c8e1a3f5b7d9` | 2 | vulnerability catalogue | grants only |
| `e3b5d7f9a1c4` | 2 | SBOM vulnerability analysis | grants only |
| `a4c6e8f0b2d1` | 2 | VEX | grants only |
| `b6d8f0a2c4e6` | 2 | Phase 2 completion (promotion, KEV/EPSS, decisions) | grants only |
| `d3f5b7c9e1a2` | 2 | statistics maintenance | **creates role `vapt360_stats_maint`** (NOLOGIN, no privileges beyond five tables). It refuses if a role of that name exists with other attributes or memberships. |
| `e5a7c9b1d3f4` | 3 | container image scanning (assets type, registries, images, results, seed profile **disabled**) | grants only |

**Roles are cluster-wide.** `vapt360`, `vapt360_test`, `vapt360_migtest` and `vapt360_phase1_rehearsal` share the
roles `vapt360_app`, `vapt360_worker` and `vapt360_stats_maint`. A grant inside one database does not affect the
others. Creating `vapt360_stats_maint` does affect the cluster, but it is harmless to the others because the role has
no login and no privileges outside the database where it was granted.

**Transaction.** `alembic/env.py` runs all pending revisions inside one transaction (transactional DDL). If any step
fails, everything rolls back and the database stays at its starting revision. This was verified on disposable
databases (D-18: refused downgrades left the schema byte-identical).

**Evidence that the chain is sound (disposable databases only, D-18, 2026-12-07):**
- 34 revisions base → head: 7.17 s;
- head → base: 5.36 s. The script's strict check `every_downgrade_inverts_its_upgrade` was **false**: 18 per-revision
  differences, reviewed 2026-12-09 as 1 expected leftover (`alembic_version` at base) and 17 table-ACL representation
  differences only (NULL `relacl` versus an explicit owner-only ACL; identical effective privileges). No functional
  difference;
- re-upgrade: 3.28 s; the final schema is identical, and the autogenerate diff is empty;
- Phase 3 down/up with Phase 1/2 data (6,282 rows): every row count preserved.

## 2. Pre-checks (read-only; stop if any fails)

1. **Approval and window recorded:** who approved, the database, the time window, and the expected downtime.
2. **Right server:** connect to 127.0.0.1:5433 and confirm the cluster system identifier matches the restricted
   operator record. Never print it; report only "match". Confirm it is **not** 5432 (DPDPA).
3. **Current revision:** `SELECT version_num FROM alembic_version;`. Record it. It must be an ancestor of
   `e5a7c9b1d3f4` (`alembic history -r <current>:head`). If it is not on the chain, stop.
4. **Code version:** the checkout being deployed is the reviewed commit; `alembic heads` shows exactly
   `e5a7c9b1d3f4`.
5. **Roles:**
   - `SELECT rolname, rolsuper, rolbypassrls, rolinherit, rolcanlogin FROM pg_roles WHERE rolname LIKE 'vapt360%';`
   - `vapt360_worker` must be NOBYPASSRLS.
   - If `vapt360_stats_maint` exists, it must be NOLOGIN, NOSUPERUSER, NOINHERIT and have no memberships. Otherwise the
     migration will refuse; investigate first.
6. **Ownership:** the migration role owns the application tables (`SELECT tablename, tableowner FROM pg_tables WHERE
   schemaname='public'`). The statistics migration refuses otherwise.
7. **Activity:**
   - no long transactions (`pg_stat_activity` where `xact_start < now() - interval '1 minute'`);
   - no scan worker running;
   - API stopped, or in maintenance mode, for this database.
8. **Disk:** free space is at least 3× the size of the database (`pg_database_size`), to hold the backup plus WAL.
9. **Baseline snapshot:**
   - record row counts of every table, a schema dump (`pg_dump --schema-only`) and the role attributes from step 5;
   - keep them with the backup, as the comparison for the post-verification.

## 3. Backup (mandatory; verified before the migration starts)

```
docker exec vapt360-postgres pg_dump -U <owner> -d vapt360 -Fc --no-owner > D:\VAPT360-db-backups\vapt360-pre-e5a7c9b1d3f4-<UTC>.dump
```
- Store it outside the repository. Record the SHA-256.
- **Verify it:**
  - `pg_restore --list <file>` succeeds;
  - `pg_restore -f NUL <file>` reads the whole archive;
  - spot-check that `alembic_version` in the archive equals the revision from pre-check 3.
- **Restore test (strongly recommended):** restore into a new disposable database on a test cluster (not 5433), then
  compare row counts with the baseline.
- Also export the role attributes from pre-check 5: `pg_dump` does not include roles.

## 4. Maintenance window

- Expected run time: seconds for the schema steps (7 s for the whole chain on an empty database; 0.3 s for Phase 3 on
  6k rows). Large tables extend the grants and index builds only slightly, because every new index is on a new, empty
  table.
- **Plan 30 minutes**, covering the backup, its verification, the migration, the post-verification and a possible
  restore.
- **Downtime:** API and worker stopped for the database being migrated. Other databases on the cluster can stay
  online, but avoid their DDL during the window.

## 5. Execution

1. Stop the API and the worker for the target database. Confirm no sessions remain from `vapt360_app` or
   `vapt360_worker` logins.
2. From `backend/`, with `DATABASE_URL` set **in that shell only** to the target, run
   `venv\Scripts\python.exe -m alembic upgrade head`.
   - Do not edit `.env`.
   - Do not run `pytest` against this URL: it auto-migrates `TEST_DATABASE_URL`.
3. Record the exit code and the full output.
4. **Feature flags stay off.** Do not enable `FEATURE_CONTAINER_SCANNING_ENABLED` or
   `FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED` as part of this procedure. Enabling a module is a separate, approved
   change. The container scan profile is seeded **disabled**.

## 6. Post-verification

1. `alembic current` = `e5a7c9b1d3f4 (head)`.
2. **Row counts:** every pre-existing table has the same count as the baseline. New tables are empty, except the seed
   scan profile.
3. **Schema:** the dump differs from the baseline only by the Phase 1–3 objects. Alembic autogenerate against the
   models gives 0 differences.
4. **Roles:**
   - `vapt360_worker` is still NOBYPASSRLS;
   - `vapt360_stats_maint` exists with the expected attributes;
   - no other role attribute changed (compare with pre-check 5).
5. **RLS:** `SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname IN (…new tables…)`. All
   tenant tables must be true/true.
6. **Smoke test:** start the API with the production flags unchanged. Log in as an existing user, then check that
   dashboards, findings and reports load. SBOM modules stay hidden while their flags are off.
7. Start the worker; one ordinary scan completes.
8. Record the results with the backup checksum in the change record.

## 7. Failure handling

| Failure | What happens | Action |
|---|---|---|
| Migration error (any revision) | single transaction rolls back; database at its starting revision | capture the output, confirm `alembic current` = start revision, restart services at the old code version, open a defect; do not retry blindly |
| `vapt360_stats_maint` refusal | rolled back | investigate the existing role (who created it, why); never drop or alter it without approval |
| ownership refusal | rolled back | fix ownership only with approval, re-run pre-checks |
| Lock wait / timeout | rolled back | find the blocking session (pre-check 7 missed it), re-schedule |
| Post-verification fails after a successful upgrade | data at head | **do not downgrade blindly** (see §8); restore from the backup if the owner decides to roll back |

## 8. Rollback and recovery

**Downgrade is not a general rollback.** Downgrade can only roll back a database that has not yet been used at the new
head. The downgrades deliberately refuse, atomically, when the new features hold data:

- Phase 3 refuses while container image assets, container scan jobs or non-seed container profiles exist. Once
  container scans have run, audit records reference those jobs, so they cannot be removed.
- Phase 2 completion refuses while promoted SBOM findings (module `sbom` scan jobs), KEV/EPSS runs, in-flight VEX
  imports or re-imported withdrawn VEX documents exist.

**D-24, cluster-wide risk:** the downgrade of `f9b2d6e4a8c3` (Phase 0, worker under RLS) runs
`ALTER ROLE vapt360_worker BYPASSRLS`. That is a cluster-wide change: it would remove RLS enforcement from the worker
for **every** database on 5433. Never downgrade below `a3e5c7b9d2f6` on a shared cluster. If that were ever needed,
re-assert `ALTER ROLE vapt360_worker NOBYPASSRLS` immediately and verify it.

**D-24 guard (working tree, 2026-12-09; unit-tested 10/10, never run against a database):** the downgrade of `f9b2d6e4a8c3` now refuses before running any
statement unless the environment variable `VAPT360_ALLOW_CLUSTER_WORKER_BYPASSRLS_DOWNGRADE` is exactly `1`. Set it
only for that one command, only on a dedicated cluster that serves no other database, and never in an environment
file. Afterwards run `ALTER ROLE vapt360_worker NOBYPASSRLS` if the database is upgraded again and confirm
`SELECT rolbypassrls FROM pg_roles WHERE rolname = 'vapt360_worker'` returns `false`. A downgrade below
`f9b2d6e4a8c3` without the variable fails with `refused (D-24)` and the transaction rolls back.

**Rollback options, in order of preference:**
1. **Immediately after the upgrade, if no new-feature data exists:** `alembic downgrade <start revision>`. Verified on
   disposable databases to restore the exact schema. Then check roles: `vapt360_stats_maint` is intentionally not
   dropped by the downgrade.
2. **Otherwise:**
   - restore the verified backup into a **new** database;
   - compare it against the baseline;
   - then switch the application to it (rename, or change the connection target), with approval.
   - Restore in place (`pg_restore --clean --if-exists`) only with explicit approval, and only after taking a second
     backup of the current state.
3. **Fix forward:** for a defect found after go-live, prefer a new migration over a downgrade.

## 9. Order for the two protected databases

1. `vapt360_test` first, after a backup. It is the test database, but it holds the accepted test data. Run the full
   guarded backend suite afterwards.
2. Then `vapt360` in its own window, with its own backup and post-verification.

`vapt360_migtest` and `vapt360_phase1_rehearsal` are not migrated by this procedure.
