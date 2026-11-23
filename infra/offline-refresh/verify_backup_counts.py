"""Compare per-table row counts: live vapt360 vs a pg_dump custom-format file.

Read-only: SELECT count(*) on the live DB, pg_restore -a -t <table> -f - on
the dump (to stdout, nothing restored). Prints table names and counts only.
"""
import subprocess
import sys

DUMP = sys.argv[1]


def sh(args, stdin=None):
    return subprocess.run(args, input=stdin, capture_output=True, timeout=300)


tables = sh(["docker", "exec", "vapt360-postgres", "sh", "-c",
             "psql -U \"$POSTGRES_USER\" -d vapt360 -Atc \"select tablename from pg_tables where schemaname='public' order by 1\""]).stdout.decode().split()
data = open(DUMP, "rb").read()
mismatch = 0
for t in tables:
    live = sh(["docker", "exec", "vapt360-postgres", "sh", "-c",
               f"psql -U \"$POSTGRES_USER\" -d vapt360 -Atc 'select count(*) from \"{t}\"'"]).stdout.decode().strip()
    out = sh(["docker", "exec", "-i", "vapt360-postgres", "pg_restore", "-a", "-t", t, "-f", "-"], stdin=data).stdout.decode("utf-8", "replace")
    rows, inside = 0, False
    for line in out.splitlines():
        if line.startswith("COPY "):
            inside = True
            continue
        if inside:
            if line == "\\.":
                inside = False
            else:
                rows += 1
    ok = str(rows) == live
    mismatch += not ok
    print(f"{t:28} live={live:>4} backup={rows:>4} {'OK' if ok else 'MISMATCH'}")
print(f"tables={len(tables)} mismatches={mismatch}")
