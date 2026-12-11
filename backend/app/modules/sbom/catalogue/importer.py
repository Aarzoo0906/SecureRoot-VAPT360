"""Import orchestration, independent of the storage (checkpoint 2A.3).

* Records are parsed one at a time and written in batches of at most
  `limits.batch_size` (<= 500); each batch is ONE store transaction, so a
  failing batch leaves nothing half-written and earlier batches stay valid.
* Idempotency is decided by the store per (source, source_id): identical
  raw_sha256 -> unchanged; a newer or equal `modified` with different content
  -> updated (children replaced); an older `modified` -> stale (kept as is).
  Inside one batch, duplicates of a source id keep the newest version.
* A rejected record is counted with a fixed code and never silently dropped;
  only the first `limits.max_error_codes` (position, code) pairs are kept,
  positions being indexes, never paths or content.
* A file-level refusal stops the run (status failed); committed batches stay
  and a re-run is idempotent.
* Dry run: everything is parsed and validated, nothing is written and no
  database is needed.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, Protocol

from app.modules.sbom.catalogue.limits import ImportLimits
from app.modules.sbom.catalogue.readers import Item, NvdHeader
from app.modules.sbom.catalogue.records import CatalogueRecord, FileRejected, RecordRejected


@dataclass
class BatchCounts:
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    stale: int = 0


@dataclass
class ImportSummary:
    source: str
    dry_run: bool
    status: str = "running"
    records_seen: int = 0
    valid: int = 0
    rejected: int = 0
    duplicates_in_file: int = 0
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    stale: int = 0
    batches: int = 0
    file_error: str | None = None
    rejected_by_code: Counter = field(default_factory=Counter)
    warnings_by_code: Counter = field(default_factory=Counter)
    error_codes: list[str] = field(default_factory=list)      # bounded "position: code"
    cursor: str | None = None

    def add(self, counts: BatchCounts) -> None:
        self.inserted += counts.inserted
        self.updated += counts.updated
        self.unchanged += counts.unchanged
        self.stale += counts.stale


class CatalogueStore(Protocol):
    def begin_run(self, source: str, file_label: str, file_sha256: str, file_size: int) -> Any: ...
    def apply_batch(self, run_id: Any, records: list[CatalogueRecord], cursor: str) -> BatchCounts: ...
    def finish_run(self, run_id: Any, summary: ImportSummary) -> None: ...


Parser = Callable[[Any, ImportLimits, str | None], CatalogueRecord]


def run_import(*, source: str, items: Iterator[Item | NvdHeader], parse: Parser, limits: ImportLimits,
               store: CatalogueStore | None, file_label: str, file_sha256: str, file_size: int,
               max_records: int | None = None) -> ImportSummary:
    dry_run = store is None
    summary = ImportSummary(source=source, dry_run=dry_run)
    run_id = None if dry_run else store.begin_run(source, file_label, file_sha256, file_size)
    batch: dict[str, CatalogueRecord] = {}
    feed_version: str | None = None
    cap = min(max_records or limits.max_records, limits.max_records)

    def note(position: str, code: str) -> None:
        if len(summary.error_codes) < limits.max_error_codes:
            summary.error_codes.append(f"{position}: {code}")

    def flush(position: str) -> bool:
        if not batch:
            return True
        records = list(batch.values())
        batch.clear()
        summary.batches += 1
        summary.cursor = position
        if dry_run:
            return True
        try:
            summary.add(store.apply_batch(run_id, records, position))
            return True
        except Exception as exc:                    # the store rolled the batch back
            summary.status = "failed"
            summary.file_error = "batch_failed"
            note(position, f"batch_failed ({type(exc).__name__})")
            return False

    position = "start"
    try:
        for item in items:
            if isinstance(item, NvdHeader):
                feed_version = item.version
                continue
            position = item.position
            if summary.records_seen >= cap:           # checked before counting: "seen" never exceeds the limit
                raise FileRejected("record_limit_reached")
            summary.records_seen += 1
            if item.rejected:
                summary.rejected += 1
                summary.rejected_by_code[item.rejected] += 1
                note(position, item.rejected)
                continue
            try:
                record = parse(item.value, limits, feed_version)
            except RecordRejected as exc:
                summary.rejected += 1
                summary.rejected_by_code[exc.code] += 1
                note(position, exc.code)
                continue
            summary.valid += 1
            for w in record.warnings:
                summary.warnings_by_code[w] += 1
            if any(w.endswith("_record_partial") for w in record.warnings):
                note(position, "record_partial")    # RW-16: kept with invalid parts skipped; locate it for review
            previous = batch.get(record.source_id)
            if previous is not None:
                summary.duplicates_in_file += 1
                if previous.modified_at > record.modified_at:
                    continue
            batch[record.source_id] = record
            if len(batch) >= limits.batch_size and not flush(position):
                break
        else:
            if flush(position):
                summary.status = "completed"
    except FileRejected as exc:
        summary.status = "failed"
        summary.file_error = exc.code
        note(position, exc.code)
        if exc.code == "record_limit_reached":
            flush(position)                         # the records before the limit are valid: keep them
        else:
            batch.clear()                           # the file is refused: write nothing more from it
    if summary.status == "running":
        summary.status = "failed"
    if not dry_run:
        store.finish_run(run_id, summary)
    return summary


def parse_osv(value: Any, limits: ImportLimits, _feed_version: str | None) -> CatalogueRecord:
    from app.modules.sbom.catalogue.osv import parse_osv_record
    return parse_osv_record(value, limits)


def parse_nvd(value: Any, limits: ImportLimits, feed_version: str | None) -> CatalogueRecord:
    from app.modules.sbom.catalogue.nvd import parse_nvd_item
    return parse_nvd_item(value, limits, feed_version=feed_version)
