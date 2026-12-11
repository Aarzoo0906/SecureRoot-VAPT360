#!/usr/bin/env bash
# SecureRoot VAPT360 - logical database backup (read-only on the source).
#
#   VAPT360_BACKUP_DIR=/srv/vapt360-backups VAPT360_DB_NAME=vapt360 VAPT360_DB_USER=vapt360_owner \
#   VAPT360_PG_CONTAINER=vapt360-prod-postgres-1 ./backup.sh
#
# Produces one directory per run:  <VAPT360_BACKUP_DIR>/vapt360-backup-<db>-<UTC yyyymmddThhmmssZ>/
#   db.dump              pg_dump custom format (-Fc) of the database
#   roles.sql            pg_dumpall --roles-only --no-role-passwords (role definitions and memberships; NO passwords)
#   counts.tsv           <schema.table> TAB <rows>, counted from db.dump itself (exactly what the dump contains)
#   roles-attributes.tsv role attributes at backup time (for the restore rehearsal's comparison)
#   backup.meta          key=value: database, time, server version, system identifier, Alembic revision, table and
#                        RLS-table counts, encryption
#   SHA256SUMS           sha256sum manifest of every file above (verified before the run is declared complete)
# A run is written to "<dir>.partial" and renamed only after every step succeeded; on failure it is removed and
# the script exits non-zero. Old runs are pruned afterwards (never the one just written).
#
# Configuration (environment):
#   VAPT360_BACKUP_DIR          required. Destination directory (created mode 700 if missing).
#   VAPT360_DB_NAME             required. Database to back up.
#   VAPT360_DB_USER             required. Role used for dumping: the table owner / cluster superuser. Row-level
#                               security applies to every other role and would silently drop rows.
#   VAPT360_PG_CONTAINER        optional. Run the PostgreSQL client tools inside this container (docker exec);
#                               otherwise pg_dump/pg_dumpall/pg_restore/psql from PATH with the usual libpq
#                               variables (PGHOST, PGPORT, PGPASSFILE; never put a password on the command line).
#   VAPT360_PG_PASSWORD_FILE_IN_CONTAINER  optional, container mode. Password file inside the container
#                               (default /run/secrets/postgres_password; ignored when absent, e.g. trust auth).
#   VAPT360_BACKUP_KEEP_COUNT   optional, default 14. Newest complete runs always kept.
#   VAPT360_BACKUP_KEEP_DAYS    optional, default 35. Runs older than this are removed even within KEEP_COUNT;
#                               the run just written is never removed.
#   VAPT360_BACKUP_AGE_RECIPIENTS_FILE  optional. Encrypt db.dump and roles.sql with `age -R <file>`.
#   VAPT360_BACKUP_GPG_RECIPIENT        optional. Encrypt with `gpg --encrypt -r <recipient>` (if age is not set).
#                               With encryption on, the plaintext dump and roles file are deleted after encryption;
#                               counts/metadata stay in clear (table names and numbers only).
#
# Read-only guarantee: the source is only read. psql/pg_dumpall sessions run with
# default_transaction_read_only=on, pg_dump uses its own read-only snapshot transaction, and nothing is written to
# any database. See docs/backup-restore.md.
set -Eeuo pipefail
umask 077

die() { printf 'backup: ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf 'backup: %s\n' "$*" >&2; }

BACKUP_DIR="${VAPT360_BACKUP_DIR:-}"
DB="${VAPT360_DB_NAME:-}"
DBUSER="${VAPT360_DB_USER:-}"
CTR="${VAPT360_PG_CONTAINER:-}"
CTR_PWFILE="${VAPT360_PG_PASSWORD_FILE_IN_CONTAINER:-/run/secrets/postgres_password}"
KEEP_COUNT="${VAPT360_BACKUP_KEEP_COUNT:-14}"
KEEP_DAYS="${VAPT360_BACKUP_KEEP_DAYS:-35}"
AGE_RECIPIENTS="${VAPT360_BACKUP_AGE_RECIPIENTS_FILE:-}"
GPG_RECIPIENT="${VAPT360_BACKUP_GPG_RECIPIENT:-}"

[ -n "$BACKUP_DIR" ] || die "VAPT360_BACKUP_DIR is not set"
[ -n "$DB" ] || die "VAPT360_DB_NAME is not set"
[ -n "$DBUSER" ] || die "VAPT360_DB_USER is not set"
[[ "$DB" =~ ^[A-Za-z0-9_]+$ ]] || die "VAPT360_DB_NAME may contain only letters, digits and _"
[[ "$KEEP_COUNT" =~ ^[0-9]+$ ]] && [ "$KEEP_COUNT" -ge 1 ] || die "VAPT360_BACKUP_KEEP_COUNT must be >= 1"
[[ "$KEEP_DAYS" =~ ^[0-9]+$ ]] && [ "$KEEP_DAYS" -ge 1 ] || die "VAPT360_BACKUP_KEEP_DAYS must be >= 1"

for tool in sha256sum awk sort date; do command -v "$tool" >/dev/null || die "$tool not found"; done
if [ -n "$CTR" ]; then
  command -v docker >/dev/null || die "docker not found (VAPT360_PG_CONTAINER is set)"
  docker inspect --format '{{.State.Running}}' "$CTR" 2>/dev/null | grep -qx true || die "container $CTR is not running"
else
  for tool in pg_dump pg_dumpall pg_restore psql; do command -v "$tool" >/dev/null || die "$tool not found"; done
fi
if [ -n "$AGE_RECIPIENTS" ]; then
  command -v age >/dev/null || die "VAPT360_BACKUP_AGE_RECIPIENTS_FILE is set but age is not installed"
  [ -r "$AGE_RECIPIENTS" ] || die "age recipients file is not readable"
elif [ -n "$GPG_RECIPIENT" ]; then
  command -v gpg >/dev/null || die "VAPT360_BACKUP_GPG_RECIPIENT is set but gpg is not installed"
fi

READ_ONLY_OPTS='-c default_transaction_read_only=on'

# Run a PostgreSQL client tool, either inside the container or on this host. stdin/stdout pass through untouched
# (binary safe). The password, if any, is read from a file; it never appears in argv or in `docker inspect`.
pg() {
  if [ -n "$CTR" ]; then
    docker exec -i -e PGOPTIONS="$READ_ONLY_OPTS" "$CTR" sh -c \
      'if [ -r "$1" ]; then PGPASSWORD="$(cat "$1")"; export PGPASSWORD; fi; shift; exec "$@"' \
      sh "$CTR_PWFILE" "$@"
  else
    PGOPTIONS="$READ_ONLY_OPTS" "$@"
  fi
}
q() {  # one read-only query, unaligned, tuples only
  pg psql -X -w -At -v ON_ERROR_STOP=1 -U "$DBUSER" -d "$DB" -c "$1"
}

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR" 2>/dev/null || true
TS="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="vapt360-backup-${DB}-${TS}"
FINAL="$BACKUP_DIR/$NAME"
WORK="$FINAL.partial"
[ ! -e "$FINAL" ] && [ ! -e "$WORK" ] || die "$FINAL already exists"
mkdir "$WORK"
SUCCESS=0
cleanup() { if [ "$SUCCESS" != 1 ]; then rm -rf -- "$WORK"; log "failed; partial output removed"; fi; }
trap cleanup EXIT

log "backing up database $DB into $FINAL"

# --- metadata (read-only) ------------------------------------------------------------------------------------
SERVER_VERSION="$(q 'SHOW server_version')"
SYSID="$(q 'SELECT system_identifier FROM pg_control_system()' 2>/dev/null || echo unknown)"
ALEMBIC="$(q "SELECT CASE WHEN to_regclass('public.alembic_version') IS NULL THEN 'none' ELSE (SELECT coalesce(string_agg(version_num, ',' ORDER BY version_num), 'none') FROM public.alembic_version) END")"
PUBLIC_TABLES="$(q "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")"
RLS_TABLES="$(q "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind IN ('r','p') AND c.relrowsecurity")"
pg psql -X -w -At -F $'\t' -v ON_ERROR_STOP=1 -U "$DBUSER" -d "$DB" -c \
  "SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls FROM pg_roles WHERE rolname !~ '^pg_' ORDER BY rolname" \
  > "$WORK/roles-attributes.tsv"

# --- dumps (read-only) ---------------------------------------------------------------------------------------
log "pg_dump (custom format)"
pg pg_dump -w -Fc -Z 6 -U "$DBUSER" -d "$DB" > "$WORK/db.dump"
[ -s "$WORK/db.dump" ] || die "pg_dump produced an empty file"
log "pg_dumpall --roles-only --no-role-passwords"
pg pg_dumpall -w --roles-only --no-role-passwords -U "$DBUSER" -l "$DB" > "$WORK/roles.sql"
[ -s "$WORK/roles.sql" ] || die "pg_dumpall produced an empty file"

# --- per-table row counts, read from the dump itself (no database involved) ----------------------------------
log "counting rows per table in the dump"
pg pg_restore --data-only --file=- < "$WORK/db.dump" | awk '
  /^COPY [^ ]+ .* FROM stdin;$/ { t = $2; inside = 1; n = 0; next }
  inside && $0 == "\\." { print t "\t" n; inside = 0; next }
  inside { n++ }
' | LC_ALL=C sort > "$WORK/counts.tsv"
DUMP_TABLES="$(wc -l < "$WORK/counts.tsv" | tr -d ' ')"
[ "$DUMP_TABLES" -gt 0 ] || die "no table data found in the dump"

ENCRYPTION=none
if [ -n "$AGE_RECIPIENTS" ]; then
  ENCRYPTION=age
  for f in db.dump roles.sql; do
    age -R "$AGE_RECIPIENTS" -o "$WORK/$f.age" "$WORK/$f"
    rm -f -- "$WORK/$f"
  done
elif [ -n "$GPG_RECIPIENT" ]; then
  ENCRYPTION=gpg
  for f in db.dump roles.sql; do
    gpg --batch --yes --quiet --encrypt --recipient "$GPG_RECIPIENT" --output "$WORK/$f.gpg" "$WORK/$f"
    rm -f -- "$WORK/$f"
  done
fi

{
  echo "database=$DB"
  echo "created_utc=$TS"
  echo "server_version=$SERVER_VERSION"
  echo "system_identifier=$SYSID"
  echo "alembic_version=$ALEMBIC"
  echo "public_tables=$PUBLIC_TABLES"
  echo "rls_tables=$RLS_TABLES"
  echo "dump_tables_with_data_section=$DUMP_TABLES"
  echo "dump_format=custom"
  echo "encryption=$ENCRYPTION"
} > "$WORK/backup.meta"

# --- manifest ------------------------------------------------------------------------------------------------
( cd "$WORK" && LC_ALL=C ls -1 | grep -v '^SHA256SUMS$' | xargs sha256sum -- > SHA256SUMS && sha256sum --quiet -c SHA256SUMS ) \
  || die "checksum manifest could not be written or verified"

mv -- "$WORK" "$FINAL"
SUCCESS=1
log "complete: $FINAL (alembic $ALEMBIC, $DUMP_TABLES tables, encryption $ENCRYPTION)"

# --- retention -----------------------------------------------------------------------------------------------
# Complete runs of this database only, newest first (the timestamp in the name sorts chronologically).
CUTOFF="$(date -u -d "-${KEEP_DAYS} days" +%Y%m%dT%H%M%SZ 2>/dev/null || date -u -v-"${KEEP_DAYS}"d +%Y%m%dT%H%M%SZ)"
i=0
while IFS= read -r dir; do
  [ -n "$dir" ] || continue
  i=$((i + 1))
  base="$(basename -- "$dir")"
  [ "$base" = "$NAME" ] && continue
  stamp="${base##*-}"
  if [ "$i" -gt "$KEEP_COUNT" ] || [[ "$stamp" < "$CUTOFF" ]]; then
    log "pruning $base"
    rm -rf -- "$dir"
  fi
done < <(find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name "vapt360-backup-${DB}-*Z" | LC_ALL=C sort -r)

exit 0
