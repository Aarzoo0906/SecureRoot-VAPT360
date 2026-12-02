"""The normalised catalogue record and shared helpers (checkpoint 2A.3)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


class RecordRejected(ValueError):
    """One source record cannot be imported; `code` is a fixed, content-free reason."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class FileRejected(ValueError):
    """The whole input file is refused (unsupported, malformed container or over a limit)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class AffectedRow:
    ordinal: int
    source: str
    ecosystem: str | None = None
    package_name: str | None = None
    package_name_original: str | None = None
    purl: str | None = None
    cpe_criteria: str | None = None
    cpe_part: str | None = None
    cpe_vendor: str | None = None
    cpe_product: str | None = None
    vulnerable: bool | None = None
    configuration_ref: str | None = None
    ranges: list[Any] = field(default_factory=list)
    versions: list[str] = field(default_factory=list)
    versions_truncated: bool = False


@dataclass(frozen=True)
class SeverityRow:
    ordinal: int
    kind: str                                   # cvss | qualitative
    cvss_version: str | None = None
    vector: str | None = None
    base_score: float | None = None             # only when the source supplies it
    base_severity: str | None = None
    source_label: str | None = None
    metric_type: str | None = None
    affected_ordinal: int | None = None


@dataclass(frozen=True)
class ReferenceRow:
    ordinal: int
    url: str
    ref_type: str | None = None
    source_label: str | None = None
    tags: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CatalogueRecord:
    source: str                                 # osv | nvd
    source_id: str
    canonical_id: str
    status: str                                 # active | withdrawn | rejected
    modified_at: datetime
    raw_sha256: str
    schema_version: str | None = None
    source_identifier: str | None = None
    vuln_status: str | None = None
    published_at: datetime | None = None
    withdrawn_at: datetime | None = None
    summary: str | None = None
    details: str | None = None
    configurations: list[Any] | None = None
    aliases: list[tuple[str, str]] = field(default_factory=list)
    affected: list[AffectedRow] = field(default_factory=list)
    severities: list[SeverityRow] = field(default_factory=list)
    references: list[ReferenceRow] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)   # content-free codes (e.g. unknown severity type skipped)


def canonical_sha256(obj: Any) -> str:
    """SHA-256 of the record's canonical JSON: key order and whitespace do not matter."""
    text = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_timestamp(value: object, code: str, *, required: bool = True) -> datetime | None:
    """RFC 3339 timestamp -> aware UTC datetime. A value without an offset is taken as UTC
    (NVD writes "2021-12-10T10:15:09.143" without one)."""
    if value is None:
        if required:
            raise RecordRejected(code)
        return None
    if not isinstance(value, str) or not 10 <= len(value) <= 40:
        raise RecordRejected(code)
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        raise RecordRejected(code) from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def bounded_text(value: object, limit: int) -> str | None:
    """Plain text, control characters (except newline/tab) removed, at most `limit` characters."""
    if not isinstance(value, str):
        return None
    text = "".join(c for c in value if c in "\n\t" or ord(c) >= 0x20 and ord(c) != 0x7F).strip()
    return text[:limit] or None


def safe_url(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    url = value.strip()
    if len(url) > 2048 or any(ord(c) < 0x21 or ord(c) == 0x7F for c in url):
        return None
    for scheme in ("https://", "http://"):
        if url[:len(scheme)].lower() == scheme:
            return scheme + url[len(scheme):]          # the scheme is case-insensitive; the stored form is lower case
    return None
