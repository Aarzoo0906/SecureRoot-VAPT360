"""Resource limits for the offline importers (checkpoint 2A.3).

Every limit is checked before the corresponding work can grow: file size
before reading, ZIP entry count and declared sizes before decompression, the
actual decompressed bytes while reading, item size while streaming NVD JSON,
and per-record counts while parsing. Exceeding a per-record limit rejects that
record with a code (it is counted, never silently dropped); exceeding a file
limit rejects the file.
"""
from __future__ import annotations

from dataclasses import dataclass

MIB = 1024 * 1024
GIB = 1024 * MIB
MAX_BATCH_SIZE = 500


@dataclass(frozen=True)
class ImportLimits:
    max_file_bytes: int = 2 * GIB                   # the file as stored (compressed for .zip / .gz)
    max_entry_bytes: int = 4 * MIB                  # one OSV JSON document (zip entry or single file)
    max_item_bytes: int = 4 * MIB                   # one NVD vulnerabilities[] item, as JSON text
    max_header_value_bytes: int = 64 * 1024         # NVD top-level scalar values
    max_total_uncompressed_bytes: int = 8 * GIB     # all ZIP entries / the whole decompressed NVD stream
    max_compression_ratio: int = 100                # per ZIP entry: uncompressed / compressed
    max_archive_entries: int = 500_000
    max_records: int = 1_000_000
    max_affected: int = 1000
    max_ranges: int = 100
    max_events: int = 1000
    max_versions: int = 10_000                      # longer lists are truncated and flagged
    max_aliases: int = 50
    max_references: int = 50
    max_severities: int = 50
    max_configurations: int = 100
    max_nodes: int = 100
    max_cpe_matches: int = 10_000                   # per NVD record, all configurations together
    max_summary_chars: int = 1000                   # longer text is truncated (display text only)
    max_details_chars: int = 65_536
    max_error_codes: int = 50                       # recorded per run; the rest are counted
    batch_size: int = MAX_BATCH_SIZE
    read_chunk_chars: int = 256 * 1024              # NVD streaming read size

    def __post_init__(self) -> None:
        if not 1 <= self.batch_size <= MAX_BATCH_SIZE:
            raise ValueError(f"batch_size must be between 1 and {MAX_BATCH_SIZE}")
        for name, value in self.__dict__.items():
            if not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")


DEFAULT_LIMITS = ImportLimits()
