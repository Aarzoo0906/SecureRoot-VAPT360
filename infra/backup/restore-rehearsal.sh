#!/usr/bin/env bash
# SecureRoot VAPT360 - restore rehearsal: restore one backup run into a NEW database and verify it.
#
#   VAPT360_DB_USER=postgres VAPT360_PG_CONTAINER=vapt360-rehearsal-postgres \
#   ./restore-rehearsal.sh /srv/vapt360-backups/vapt360-backup-vapt360-20261211T020000Z vapt360_restore_rehearsal_20261211
#
# What it does, in order (stops at the first refusal; exit 2 = refused, 1 = failed/verification mismatch, 0 = OK):
#   1. refuses a target name without "restore_rehearsal", with characters other than [a-z0-9_], or equal to the
#      backed-up database's name;
#   2. verifies the backup's SHA256SUMS; refuses encrypted runs (decrypt into a separate directory first);
#   3. connects to the TARGET cluster's maintenance database only and refuses when:
#        - the target database already exists (it is never overwritten or dropped),
#        - the target cluster is the SOURCE cluster (same system identifier as in backup.meta), unless
#          VAPT360_REHEARSAL_ALLOW_SAME_CLUSTER=1 (then only the new database is created; nothing else is touched),
#        - roles owned/used by the dump are missing, unless VAPT360_REHEARSAL_APPLY_ROLES=1 on a DIFFERENT cluster
#          (then roles.sql - definitions without passwords - is applied to that disposable cluster);
#   4. CREATE DATABASE <target>, then pg_restore --exit-on-error --single-transaction into it;
#   5. verifies: Alembic revision, number of public tables, per-table row counts against counts.tsv (written at
#      backup time from the dump), number of RLS-enabled public tables, and role attributes against
#      roles-attributes.tsv.
# The restored database is LEFT in place for inspection; drop it manually when done (docs/backup-restore.md).
# The source database is never connected to by this script.
#
# Configuration (environment):
#   VAPT360_DB_USER         required. Superuser of the TARGET (rehearsal) cluster.
#   VAPT360_PG_CONTAINER    optional. Run client tools inside this container (docker exec); otherwise from PATH with
#                           libpq variables (PGHOST, PGPORT, PGPASSFILE).
#   VAPT360_PG_PASSWORD_FILE_IN_CONTAINER  optional, container mode (default /run/secrets/postgres_password).
#   VAPT360_REHEARSAL_ALLOW_SAME_CLUSTER   optional, "1" to allow restoring next to the source database.
#   VAPT360_REHEARSAL_APPLY_ROLES          optional, "1" to apply roles.sql on a different, disposable cluster.
set -Eeuo pipefail
umask 077

refuse() { printf 'restore-rehearsal: REFUSED: %s\n' "$*" >&2; exit 2; }
die() { printf 'restore-rehearsal: ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf 'restore-rehearsal: %s\n' "$*" >&2; }

[ $# -eq 2 ] || { echo "usage: $0 <backup-run-directory> <new-database-name>" >&2; exit 2; }
RUN_DIR="$1"
TARGET="$2"
DBUSER="${VAPT360_DB_USER:-}"
CTR="${VAPT360_PG_CONTAINER:-}"
CTR_PWFILE="${VAPT360_PG_PASSWORD_FILE_IN_CONTAINER:-/run/secrets/postgres_password}"
ALLOW_SAME="${VAPT360_REHEARSAL_ALLOW_SAME_CLUSTER:-0}"
APPLY_ROLES="${VAPT360_REHEARSAL_APPLY_ROLES:-0}"

# --- 1. target name ------------------------------------------------------------------------------------------
[[ "$TARGET" =~ ^[a-z0-9_]{1,63}$ ]] || refuse "target name must match [a-z0-9_]{1,63}"
[[ "$TARGET" == *restore_rehearsal* ]] || refuse "target name must contain 'restore_rehearsal'"
case "$TARGET" in postgres|template0|template1) refuse "protected database name";; esac
[ -n "$DBUSER" ] || die "VAPT360_DB_USER is not set"

# --- 2. backup integrity -------------------------------------------------------------------------------------
[ -d "$RUN_DIR" ] || die "backup directory not found"
for f in SHA256SUMS backup.meta counts.tsv roles-attributes.tsv; do [ -s "$RUN_DIR/$f" ] || die "$f missing"; done
if [ ! -f "$RUN_DIR/db.dump" ]; then
  if ls "$RUN_DIR"/db.dump.* >/dev/null 2>&1; then
    refuse "this run is encrypted; decrypt db.dump and roles.sql into a separate directory (with the other files) first"
  fi
  die "db.dump missing"
fi
( cd "$RUN_DIR" && sha256sum --quiet -c SHA256SUMS ) || die "checksum verification failed"
meta() { sed -n "s/^$1=//p" "$RUN_DIR/backup.meta" | head -n1; }
SRC_DB="$(meta database)"; SRC_SYSID="$(meta system_identifier)"; SRC_ALEMBIC="$(meta alembic_version)"
SRC_TABLES="$(meta public_tables)"; SRC_RLS="$(meta rls_tables)"
[ "$TARGET" != "$SRC_DB" ] || refuse "target name equals the backed-up database's name"
log "backup verified: database $SRC_DB, alembic $SRC_ALEMBIC, $SRC_TABLES public tables"

pg() {
  if [ -n "$CTR" ]; then
    docker exec -i "$CTR" sh -c \
      'if [ -r "$1" ]; then PGPASSWORD="$(cat "$1")"; export PGPASSWORD; fi; shift; exec "$@"' \
      sh "$CTR_PWFILE" "$@"
  else
    "$@"
  fi
}
if [ -n "$CTR" ]; then
  docker inspect --format '{{.State.Running}}' "$CTR" 2>/dev/null | grep -qx true || die "container $CTR is not running"
else
  for tool in pg_restore psql; do command -v "$tool" >/dev/null || die "$tool not found"; done
fi
# psql against a given database; SQL from stdin so :'var' / :"var" interpolation quotes values safely.
sql() { local db="$1"; shift; pg psql -X -w -At -F $'\t' -v ON_ERROR_STOP=1 -U "$DBUSER" -d "$db" "$@"; }

# --- 3. target cluster checks --------------------------------------------------------------------------------
TGT_SYSID="$(printf 'SELECT system_identifier FROM pg_control_system();\n' | sql postgres)"
if [ "$TGT_SYSID" = "$SRC_SYSID" ] && [ "$ALLOW_SAME" != 1 ]; then
  refuse "the target cluster is the source cluster (system identifier $TGT_SYSID); set VAPT360_REHEARSAL_ALLOW_SAME_CLUSTER=1 to restore next to it"
fi
EXISTS="$(printf "SELECT count(*) FROM pg_database WHERE datname = :'t';\n" | sql postgres -v t="$TARGET")"
[ "$EXISTS" = 0 ] || refuse "database $TARGET already exists; it is never overwritten"

MISSING="$(cut -f1 "$RUN_DIR/roles-attributes.tsv" | while IFS= read -r role; do
  [ -n "$role" ] || continue
  n="$(printf "SELECT count(*) FROM pg_roles WHERE rolname = :'r';\n" | sql postgres -v r="$role")"
  [ "$n" = 1 ] || printf '%s ' "$role"
done)"
if [ -n "$MISSING" ]; then
  if [ "$APPLY_ROLES" = 1 ] && [ "$TGT_SYSID" != "$SRC_SYSID" ]; then
    [ -f "$RUN_DIR/roles.sql" ] || die "roles.sql missing"
    log "applying roles.sql (no passwords) to the rehearsal cluster; errors for roles that already exist are expected"
    pg psql -X -w -q -v ON_ERROR_STOP=0 -U "$DBUSER" -d postgres < "$RUN_DIR/roles.sql" || true
  else
    refuse "roles missing on the target cluster: $MISSING(set VAPT360_REHEARSAL_APPLY_ROLES=1 on a disposable cluster)"
  fi
fi

# --- 4. create and restore -----------------------------------------------------------------------------------
log "creating database $TARGET"
printf 'CREATE DATABASE :"t";\n' | sql postgres -v t="$TARGET" >/dev/null
COMMENT="VAPT360 restore rehearsal of $(basename -- "$RUN_DIR") ($(date -u +%Y-%m-%dT%H:%M:%SZ)); not a production database"
printf 'COMMENT ON DATABASE :"t" IS :'"'"'c'"'"';\n' | sql postgres -v t="$TARGET" -v c="$COMMENT" >/dev/null
log "pg_restore into $TARGET (single transaction, stop on first error)"
pg pg_restore -w --exit-on-error --single-transaction -U "$DBUSER" -d "$TARGET" < "$RUN_DIR/db.dump" \
  || die "pg_restore failed; database $TARGET left in place (empty or partial) for inspection"

# --- 5. verification -----------------------------------------------------------------------------------------
FAIL=0
check() {  # name expected actual
  if [ "$2" = "$3" ]; then log "OK   $1: $3"; else log "FAIL $1: expected $2, got $3"; FAIL=1; fi
}
GOT_ALEMBIC="$(printf "SELECT CASE WHEN to_regclass('public.alembic_version') IS NULL THEN 'none' ELSE (SELECT coalesce(string_agg(version_num, ',' ORDER BY version_num), 'none') FROM public.alembic_version) END;\n" | sql "$TARGET")"
check "alembic revision" "$SRC_ALEMBIC" "$GOT_ALEMBIC"
GOT_TABLES="$(printf "SELECT count(*) FROM pg_tables WHERE schemaname = 'public';\n" | sql "$TARGET")"
check "public tables" "$SRC_TABLES" "$GOT_TABLES"
GOT_RLS="$(printf "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind IN ('r','p') AND c.relrowsecurity;\n" | sql "$TARGET")"
check "RLS-enabled public tables" "$SRC_RLS" "$GOT_RLS"

# Exact row counts of every restored table (as superuser: RLS does not hide rows), named like pg_dump names them.
TMP="$(mktemp -d)"; trap 'rm -rf -- "$TMP"' EXIT
printf '%s\n' "SELECT format('%I.%I', schemaname, tablename), (xpath('/row/c/text()', query_to_xml(format('SELECT count(*) AS c FROM %I.%I', schemaname, tablename), false, true, '')))[1]::text FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1;" \
  | sql "$TARGET" | LC_ALL=C sort > "$TMP/restored-counts.tsv"
LC_ALL=C sort "$RUN_DIR/counts.tsv" > "$TMP/backup-counts.tsv"
if diff -u "$TMP/backup-counts.tsv" "$TMP/restored-counts.tsv" > "$TMP/counts.diff"; then
  log "OK   per-table row counts: $(wc -l < "$TMP/backup-counts.tsv" | tr -d ' ') tables identical"
else
  log "FAIL per-table row counts differ (- backup, + restored):"; cat "$TMP/counts.diff" >&2; FAIL=1
fi

# Role attributes on the target cluster for every role recorded at backup time.
: > "$TMP/restored-roles.tsv"
while IFS=$'\t' read -r role _; do
  [ -n "$role" ] || continue
  printf "SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls FROM pg_roles WHERE rolname = :'r';\n" \
    | sql postgres -v r="$role" >> "$TMP/restored-roles.tsv"
done < "$RUN_DIR/roles-attributes.tsv"
if diff -u "$RUN_DIR/roles-attributes.tsv" "$TMP/restored-roles.tsv" > "$TMP/roles.diff"; then
  log "OK   role attributes: identical for $(wc -l < "$RUN_DIR/roles-attributes.tsv" | tr -d ' ') roles"
else
  log "FAIL role attributes differ (- backup, + target cluster):"; cat "$TMP/roles.diff" >&2; FAIL=1
fi

if [ "$FAIL" = 0 ]; then
  log "REHEARSAL PASSED. Database $TARGET kept for inspection; drop it when done."
  exit 0
fi
log "REHEARSAL FAILED. Database $TARGET kept for investigation."
exit 1
