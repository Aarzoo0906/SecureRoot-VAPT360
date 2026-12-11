"""PostgreSQL store for the catalogue importers (checkpoint 2A.3).

Used only by the operator CLI, on an owner connection to a database that
target.py has verified. Each `apply_batch` is ONE transaction:

* one SELECT finds the existing rows of the batch's source ids;
* new record -> INSERT record and children;
* same raw_sha256 -> unchanged (nothing written);
* newer-or-equal `modified` with different content -> UPDATE the record,
  DELETE its children, INSERT the new children;
* older `modified` -> stale (nothing written);
* the run's counters and cursor are updated in the same transaction.

Any error rolls the whole batch back. A session-level advisory lock
(`lock()`) allows one catalogue import at a time.
"""
from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import delete, func, insert, null, select, text, update
from sqlalchemy.engine import Engine

from app.models.vulnerability import (
    VulnAffectedPackage, VulnAlias, VulnReference, VulnSeverity, VulnSourceRecord, VulnSyncRun,
)
from app.modules.sbom.catalogue.importer import BatchCounts, ImportSummary
from app.modules.sbom.catalogue.records import CatalogueRecord

LOCK_KEY = "vapt360.vulnerability_catalogue_import"
R, RUN = VulnSourceRecord.__table__, VulnSyncRun.__table__
CHILDREN = (VulnAlias.__table__, VulnAffectedPackage.__table__, VulnSeverity.__table__, VulnReference.__table__)


def calculated_columns(kind: str, vector: str | None, cvss_version: str | None) -> dict[str, Any]:
    """Phase 2 completion: the score calculated from the stored vector, never written into base_score."""
    if kind != "cvss":
        return {"calculated_base_score": None, "calculation_code": None}
    from app.modules.sbom.vulnerabilities.cvss import calculate
    result = calculate(vector, cvss_version)
    return {"calculated_base_score": result.score, "calculation_code": "calculated" if result.calculated else result.reason}


def keep_assigned_key(rec: CatalogueRecord, previous: str | None) -> CatalogueRecord:
    """P1-6 C: the record with the canonical id identifiers.stable_canonical_id keeps for it (decisions and finding
    links are keyed by it). Unchanged when the stored and the freshly computed ids agree."""
    from app.modules.sbom.vulnerabilities.identifiers import stable_canonical_id
    try:
        stable = stable_canonical_id(rec.source_id, list(rec.aliases), previous)
    except ValueError:                                   # not an identifier: keep what the parser computed
        return rec
    return rec if stable == rec.canonical_id else dataclasses.replace(rec, canonical_id=stable)


class ImportBusy(RuntimeError):
    pass


def _record_values(rec: CatalogueRecord, run_id: Any) -> dict[str, Any]:
    return {"source": rec.source, "source_id": rec.source_id, "canonical_id": rec.canonical_id,
            "schema_version": rec.schema_version, "source_identifier": rec.source_identifier, "status": rec.status,
            "vuln_status": rec.vuln_status, "published_at": rec.published_at, "modified_at": rec.modified_at,
            "withdrawn_at": rec.withdrawn_at, "summary": rec.summary, "details": rec.details,
            # SQL NULL, not JSON null: a plain None in a JSONB column is stored as the JSON value null, which the
            # configurations_shape CHECK rejects (found in the 2026-12-01 PostgreSQL validation: every OSV import failed).
            "configurations": rec.configurations if rec.source == "nvd" and rec.configurations is not None else null(),
            "raw_sha256": rec.raw_sha256,
            "sync_run_id": run_id, "imported_at": func.now(), "updated_at": func.now()}


def _children(record_id: Any, rec: CatalogueRecord) -> dict[Any, list[dict[str, Any]]]:
    return {
        VulnAlias.__table__: [{"record_id": record_id, "alias": a, "alias_type": t} for a, t in rec.aliases],
        VulnAffectedPackage.__table__: [{
            "record_id": record_id, "ordinal": a.ordinal, "source": a.source, "ecosystem": a.ecosystem,
            "package_name": a.package_name, "package_name_original": a.package_name_original, "purl": a.purl,
            "cpe_criteria": a.cpe_criteria, "cpe_part": a.cpe_part, "cpe_vendor": a.cpe_vendor, "cpe_product": a.cpe_product,
            "vulnerable": a.vulnerable, "configuration_ref": a.configuration_ref, "ranges": a.ranges, "versions": a.versions,
            "versions_truncated": a.versions_truncated} for a in rec.affected],
        VulnSeverity.__table__: [{
            "record_id": record_id, "ordinal": s.ordinal, "affected_ordinal": s.affected_ordinal, "kind": s.kind,
            "cvss_version": s.cvss_version, "vector": s.vector, "base_score": s.base_score, "base_severity": s.base_severity,
            "source_label": s.source_label, "metric_type": s.metric_type, **calculated_columns(s.kind, s.vector, s.cvss_version)}
            for s in rec.severities],
        VulnReference.__table__: [{
            "record_id": record_id, "ordinal": r.ordinal, "url": r.url, "ref_type": r.ref_type,
            "source_label": r.source_label, "tags": r.tags} for r in rec.references],
    }


class SqlCatalogueStore:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    @contextmanager
    def lock(self) -> Iterator[None]:
        with self.engine.connect() as conn:
            got = conn.execute(text("SELECT pg_try_advisory_lock(hashtext(:k))"), {"k": LOCK_KEY}).scalar()
            conn.commit()
            if not got:
                raise ImportBusy("another catalogue import is running")
            try:
                yield
            finally:
                conn.execute(text("SELECT pg_advisory_unlock(hashtext(:k))"), {"k": LOCK_KEY})
                conn.commit()

    def begin_run(self, source: str, file_label: str, file_sha256: str, file_size: int) -> Any:
        with self.engine.begin() as conn:
            return conn.execute(insert(RUN).values(source=source, file_label=file_label, file_sha256=file_sha256,
                                                   file_size=file_size, status="running").returning(RUN.c.id)).scalar_one()

    def apply_batch(self, run_id: Any, records: list[CatalogueRecord], cursor: str) -> BatchCounts:
        counts = BatchCounts()
        with self.engine.begin() as conn:                      # one transaction; any error rolls it all back
            source = records[0].source
            rows = conn.execute(select(R.c.id, R.c.source_id, R.c.raw_sha256, R.c.modified_at, R.c.canonical_id)
                                .where(R.c.source == source, R.c.source_id.in_([r.source_id for r in records]))).all()
            existing = {row.source_id: row for row in rows}
            for rec in records:
                old = existing.get(rec.source_id)
                if old is None:
                    record_id = conn.execute(insert(R).values(**_record_values(rec, run_id)).returning(R.c.id)).scalar_one()
                    counts.inserted += 1
                elif old.raw_sha256 == rec.raw_sha256:
                    counts.unchanged += 1
                    continue
                elif rec.modified_at < old.modified_at:
                    counts.stale += 1
                    continue
                else:
                    record_id = old.id
                    rec = keep_assigned_key(rec, old.canonical_id)       # P1-6 C: never move an assigned CVE key
                    conn.execute(update(R).where(R.c.id == record_id).values(**_record_values(rec, run_id)))
                    for child in CHILDREN:
                        conn.execute(delete(child).where(child.c.record_id == record_id))
                    counts.updated += 1
                for table, values in _children(record_id, rec).items():
                    if values:
                        conn.execute(insert(table), values)
            conn.execute(update(RUN).where(RUN.c.id == run_id).values(
                records_seen=RUN.c.records_seen + len(records), inserted_count=RUN.c.inserted_count + counts.inserted,
                updated_count=RUN.c.updated_count + counts.updated, unchanged_count=RUN.c.unchanged_count + counts.unchanged,
                stale_count=RUN.c.stale_count + counts.stale, cursor=cursor[:200], updated_at=func.now()))
        return counts

    def finish_run(self, run_id: Any, summary: ImportSummary) -> None:
        codes = summary.error_codes[:50]
        with self.engine.begin() as conn:
            conn.execute(update(RUN).where(RUN.c.id == run_id).values(
                status="completed" if summary.status == "completed" else "failed", finished_at=func.now(),
                records_seen=summary.records_seen, rejected_count=summary.rejected,
                error_codes=json.loads(json.dumps(codes)), updated_at=func.now()))

    def status(self) -> dict[str, Any]:
        with self.engine.connect() as conn:
            records = conn.execute(select(R.c.source, R.c.status, func.count()).group_by(R.c.source, R.c.status)).all()
            runs = conn.execute(select(RUN.c.source, RUN.c.status, RUN.c.file_label, RUN.c.started_at, RUN.c.finished_at,
                                       RUN.c.inserted_count, RUN.c.updated_count, RUN.c.unchanged_count, RUN.c.stale_count,
                                       RUN.c.rejected_count).order_by(RUN.c.started_at.desc()).limit(10)).all()
        return {"records": [tuple(r) for r in records], "runs": [tuple(r) for r in runs]}
