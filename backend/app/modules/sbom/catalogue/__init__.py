"""Vulnerability catalogue: offline OSV / NVD importers (Phase 2A, checkpoint 2A.3).

Operator-only. Nothing here fetches anything: the operator downloads the files
and runs `python -m app.cli import-osv|import-nvd ...` against an explicitly
named database (see target.py for the identity checks).

* limits.py    every size, count and ratio limit (bounded memory)
* records.py   the normalised catalogue record handed to the store
* readers.py   bounded file readers: OSV JSON / ZIP, NVD JSON / JSON.GZ (streaming)
* osv.py       OSV schema 1.x record -> CatalogueRecord
* nvd.py       NVD CVE API 2.0 item  -> CatalogueRecord (configuration tree kept)
* importer.py  batching, idempotency, counters, dry run (store-agnostic)
* sql_store.py the PostgreSQL store (owner connection, one transaction per batch)
* target.py    database identity checks before any connection is used
* commands.py  the CLI handlers registered in app/cli.py
"""
