# Backup and restore rehearsal

Scripts: `infra/backup/backup.sh` (Linux), `infra/backup/backup.ps1` (Windows PowerShell 5.1+, same output
layout), `infra/backup/restore-rehearsal.sh`. **Status: written and syntax-checked (`bash -n`, PowerShell parser)
only. None of them has been run yet**, against any database. Run the first backup and the first rehearsal on a
non-production copy and record the result before relying on them.

All application data lives in PostgreSQL (reports, APKs and SBOM documents are stored as `bytea`), so a database
backup plus the deployment's secret files and configuration is a complete backup. Secret files are NOT included in
the database backup: back them up separately (offline, encrypted).

## 1. What a backup contains

One directory per run, `<VAPT360_BACKUP_DIR>/vapt360-backup-<db>-<UTC yyyymmddThhmmssZ>/`:

| File | Content |
|---|---|
| `db.dump` (or `.age` / `.gpg`) | `pg_dump -Fc -Z 6` of the database |
| `roles.sql` (or encrypted) | `pg_dumpall --roles-only --no-role-passwords`: role definitions and memberships, **no passwords** |
| `counts.tsv` | `schema.table<TAB>rows`, counted from the dump itself (`pg_restore --data-only` to stdout, COPY rows counted), so the numbers are exactly what the dump contains |
| `roles-attributes.tsv` | `rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls` of every non-`pg_*` role |
| `backup.meta` | database, UTC time, server version, cluster system identifier, Alembic revision, number of public tables, number of RLS-enabled public tables, encryption |
| `SHA256SUMS` | `sha256sum` manifest of all files above, verified before the run is declared complete |

A run is written to `<dir>.partial` and renamed only when every step succeeded; on any failure the partial
directory is deleted and the script exits non-zero (bash: `set -Eeuo pipefail` + trap; PowerShell:
`$ErrorActionPreference = 'Stop'` + `finally`).

## 2. Read-only on the source

* `psql` (metadata) and `pg_dumpall` run with `PGOPTIONS=-c default_transaction_read_only=on`;
* `pg_dump` uses its own read-only snapshot transaction;
* row counting reads the dump file, not the database;
* nothing is created, altered or dropped anywhere.

The dump must run as the table owner / cluster superuser (`VAPT360_DB_USER`): for every other role row-level
security would silently hide rows.

## 3. Running a backup

Container mode (production compose: PostgreSQL has no published port):

```bash
VAPT360_BACKUP_DIR=/srv/vapt360-backups \
VAPT360_DB_NAME=vapt360 \
VAPT360_DB_USER=vapt360_owner \
VAPT360_PG_CONTAINER=vapt360-prod-postgres-1 \
infra/backup/backup.sh
```

In container mode the tools run via `docker exec`; the password, if local authentication requires one, is read
inside the container from `VAPT360_PG_PASSWORD_FILE_IN_CONTAINER` (default `/run/secrets/postgres_password`, which
the production compose mounts). It never appears on a command line or in `docker inspect`.

Host mode (client tools on PATH): leave `VAPT360_PG_CONTAINER` unset and use libpq variables (`PGHOST`, `PGPORT`,
and `PGPASSFILE` pointing to a 0600 `.pgpass`).

Windows:

```powershell
.\infra\backup\backup.ps1 -BackupDir D:\vapt360-backups -Database vapt360 -DbUser vapt360_owner -Container vapt360-prod-postgres-1
```

Binary output is copied through process streams byte-for-byte; text files are written UTF-8 without BOM with LF
line endings so `restore-rehearsal.sh` can verify them on Linux.

### Retention

After a successful run, complete runs of the same database are pruned: everything beyond the newest
`VAPT360_BACKUP_KEEP_COUNT` (default 14) and everything older than `VAPT360_BACKUP_KEEP_DAYS` (default 35). The run
just written is never pruned; `.partial` directories are not touched by pruning.

### Encryption (optional hook)

* `VAPT360_BACKUP_AGE_RECIPIENTS_FILE=<file>`: `db.dump` and `roles.sql` are encrypted with
  `age -R <file>` (public keys only on the backup host; the private key stays offline);
* otherwise `VAPT360_BACKUP_GPG_RECIPIENT=<key id>`: `gpg --encrypt -r <id>`;
* the plaintext files are deleted after encryption; `counts.tsv`, `roles-attributes.tsv` and `backup.meta` stay in
  clear (table names and numbers only) so a run can be inventoried without the key. If the tool is configured but
  missing, the backup fails instead of writing plaintext.

Encryption is off by default. Proposed (not implemented): off-host copy (object storage with object lock), backup
alerting, WAL archiving / point-in-time recovery.

### Scheduling (proposed, not implemented)

Run daily from the host's scheduler (cron/systemd timer or Windows Task Scheduler) as a user that may run
`docker exec` on the postgres container; alert on a non-zero exit code (see [monitoring.md](monitoring.md)).

## 4. Restore rehearsal

```bash
VAPT360_DB_USER=postgres VAPT360_PG_CONTAINER=<rehearsal postgres container> \
infra/backup/restore-rehearsal.sh /srv/vapt360-backups/vapt360-backup-vapt360-20261211T020000Z \
    vapt360_restore_rehearsal_20261211
```

Exit codes: `0` passed, `1` failed or verification mismatch, `2` refused.

Refusals (nothing is created):

* target name without `restore_rehearsal`, with characters outside `[a-z0-9_]`, longer than 63, a system database,
  or equal to the backed-up database's name;
* `SHA256SUMS` does not verify, or the run is encrypted (decrypt `db.dump`/`roles.sql` into a separate directory
  together with the other files, then point the script there);
* the target database already exists (never overwritten or dropped);
* the target cluster is the source cluster (same system identifier as in `backup.meta`), unless
  `VAPT360_REHEARSAL_ALLOW_SAME_CLUSTER=1`; even then only the new database is created;
* roles recorded at backup time are missing on the target cluster, unless `VAPT360_REHEARSAL_APPLY_ROLES=1` **and**
  the target is a different cluster; then `roles.sql` (no passwords) is applied to that disposable cluster.

Then: `CREATE DATABASE`, a comment identifying the rehearsal, and `pg_restore --exit-on-error --single-transaction`
(object owners preserved). Verification:

| Check | Compared with |
|---|---|
| Alembic revision (`alembic_version`) | `backup.meta` |
| number of public tables | `backup.meta` |
| exact row count of every restored table (as superuser, so RLS hides nothing) | `counts.tsv` |
| number of RLS-enabled public tables | `backup.meta` |
| attributes of every recorded role on the target cluster | `roles-attributes.tsv` |

The script never connects to the source database; on the target cluster it uses the `postgres` maintenance database
and the new database only. The restored database is left in place for inspection. Drop it manually afterwards:

```sql
DROP DATABASE vapt360_restore_rehearsal_20261211;   -- on the rehearsal cluster, after review
```

Names starting with `vapt360_restore` are also refused by the test-suite guard, so a rehearsal copy can never be
used as a test database.

## 5. Real restore (outline; not scripted)

A production restore is a deliberate operator procedure, not automated here: stop `api` and `worker`, restore into
a new database with the same steps as the rehearsal, verify, then point `POSTGRES_DB`/`DB_EXPECTED_DATABASE` at it
(or rename databases) during a maintenance window, re-apply `infra/database/p0_runtime_logins.sql` if the logins are
missing on the target cluster (role passwords are never in backups), start `api` and `worker`, check
`/health/db` and the runtime security log line. Requires owner approval.
