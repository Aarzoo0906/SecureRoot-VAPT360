"""OSV record -> CatalogueRecord (checkpoint 2A.3).

Reference: OSV Schema 1.9.3 (https://ossf.github.io/osv-schema/, checked
2026-12-01). Records declaring schema_version major 1 are accepted; a missing
schema_version means 1.0.0 (as the schema states); other majors are refused.

Kept as the source states it: id, modified, published, withdrawn, aliases,
summary, details, severity (type + score as given), every `affected` entry
(package ecosystem/name/purl, ranges with type/repo/events, versions) and
references. The structures are validated, never rewritten:

* events: exactly one of introduced / fixed / last_affected / limit per event
  object, string values; at least one `introduced`; `fixed` and
  `last_affected` never together in one range; GIT ranges need `repo`.
* severity: CVSS_V2 / CVSS_V3 / CVSS_V4 scores are vector strings and are
  stored as vectors with NO base score (nothing is computed); the CVSS
  version comes from the vector prefix ("CVSS:3.1/" -> 3.1; a V2 vector is
  2.0). "Ubuntu" scores are qualitative priorities. Unknown types are skipped
  with a warning code. `database_specific.severity` (e.g. GHSA's "HIGH") is
  kept as a qualitative value labelled "database_specific".
* fixed versions are never derived: they remain `fixed` events.

Not imported (documented): related, upstream, credits, ecosystem_specific and
other database_specific fields.

Malformed-element policy (RW-16, 2026-12-09). One malformed element no longer
rejects the whole record (which made every package it lists invisible to
matching, a silent false negative). Instead:

* a malformed severity entry (shape or CVSS vector) is skipped;
* a malformed range is KEPT as {"type": "MALFORMED", "events": [], "malformed":
  <code>}; the matcher evaluates it as UNDETERMINED (insufficient information),
  never as "not affected" (ranges.MALFORMED_RANGE_TYPE);
* malformed items of an explicit `versions` list are dropped and the list is
  marked truncated, so a miss in the remaining list is never a proof;
* an `affected` entry without a usable package ecosystem/name (it cannot match
  any component) and a malformed reference are skipped.

Each case adds a fixed warning code (counted in the import summary) plus
"osv_record_partial". Still rejected as a whole: not an object, id, schema
version, timestamps, aliases, and every size limit (resource bounds).
"""
from __future__ import annotations

import re
from typing import Any

from app.modules.sbom.catalogue.limits import ImportLimits
from app.modules.sbom.catalogue.records import (
    AffectedRow, CatalogueRecord, RecordRejected, ReferenceRow, SeverityRow, bounded_text, canonical_sha256,
    parse_timestamp, safe_url,
)
from app.modules.sbom.vulnerabilities.identifiers import canonical_id, normalise_aliases
from app.modules.sbom.vulnerabilities.purl import normalise_name
from app.modules.sbom.vulnerabilities.ranges import MALFORMED_RANGE_TYPE

_ID = re.compile(r"^[A-Za-z0-9:_.-]{1,100}$")
_SCHEMA_VERSION = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_EVENT_KINDS = ("introduced", "fixed", "last_affected", "limit")
_CVSS_TYPES = {"CVSS_V2", "CVSS_V3", "CVSS_V4"}
_VECTOR = re.compile(r"^[A-Za-z0-9:./]{3,300}$")


def _str(value: object, code: str, *, limit: int, required: bool = True) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise RecordRejected(code)
    return value.strip()


def _list(value: object, code: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise RecordRejected(code)
    return value


def _cvss_version(kind: str, vector: str) -> str | None:
    if kind == "CVSS_V2":
        return None if vector.upper().startswith("CVSS:") else "2.0"
    m = re.match(r"^CVSS:(\d\.\d)/", vector)
    if not m:
        return None
    version = m.group(1)
    expected = {"CVSS_V3": ("3.0", "3.1"), "CVSS_V4": ("4.0",)}[kind]
    return version if version in expected else None


def _severities(items: list, limits: ImportLimits, start: int, affected_ordinal: int | None,
                warnings: list[str]) -> list[SeverityRow]:
    rows: list[SeverityRow] = []
    if len(items) > limits.max_severities * 4:
        raise RecordRejected("osv_too_many_severities")     # resource bound before any per-item work
    for item in items:
        if not isinstance(item, dict):
            warnings += ["osv_invalid_severity_skipped", "osv_record_partial"]
            continue
        kind, score, label = item.get("type"), item.get("score"), item.get("source")
        if not isinstance(kind, str) or not isinstance(score, str) or not score.strip():
            warnings += ["osv_invalid_severity_skipped", "osv_record_partial"]
            continue
        label = label if isinstance(label, str) and label in ("NVD", "CNA", "SELF") else None
        score = score.strip()
        if kind in _CVSS_TYPES:
            version = _cvss_version(kind, score)
            if version is None or not _VECTOR.match(score):
                warnings += ["osv_invalid_cvss_vector_skipped", "osv_record_partial"]
                continue
            rows.append(SeverityRow(start + len(rows), "cvss", version, score, None, None, label, None, affected_ordinal))
        elif kind == "Ubuntu":
            rows.append(SeverityRow(start + len(rows), "qualitative", None, None, None, score[:30], label or "Ubuntu",
                                    None, affected_ordinal))
        else:
            warnings.append("osv_unknown_severity_type_skipped")
        if len(rows) > limits.max_severities:
            raise RecordRejected("osv_too_many_severities")
    return rows


def _range(item: object, limits: ImportLimits) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise RecordRejected("osv_invalid_range")
    rtype = item.get("type")
    if not isinstance(rtype, str) or not rtype.strip() or len(rtype) > 50:
        raise RecordRejected("osv_invalid_range")
    events = _list(item.get("events"), "osv_invalid_range")
    if not events or len(events) > limits.max_events:
        raise RecordRejected("osv_invalid_range_events")
    out_events = []
    for ev in events:
        if not isinstance(ev, dict) or len(ev) != 1:
            raise RecordRejected("osv_invalid_range_events")
        (kind, value), = ev.items()
        if kind not in _EVENT_KINDS or not isinstance(value, str) or not value or len(value) > 200:
            raise RecordRejected("osv_invalid_range_events")
        out_events.append({kind: value})
    kinds = {k for e in out_events for k in e}
    if "introduced" not in kinds:
        raise RecordRejected("osv_range_without_introduced")
    if {"fixed", "last_affected"} <= kinds:
        raise RecordRejected("osv_range_fixed_and_last_affected")
    out: dict[str, Any] = {"type": rtype, "events": out_events}
    repo = item.get("repo")
    if rtype == "GIT":
        if not isinstance(repo, str) or not repo.strip() or len(repo) > 2000:
            raise RecordRejected("osv_git_range_without_repo")
        out["repo"] = repo.strip()
    return out


def _range_or_marker(item: object, limits: ImportLimits, warnings: list[str]) -> dict[str, Any]:
    """RW-16: a malformed range is kept as an explicit MALFORMED marker (evaluated as UNDETERMINED), never dropped."""
    try:
        return _range(item, limits)
    except RecordRejected as exc:
        warnings += ["osv_malformed_range_kept_undetermined", "osv_record_partial"]
        return {"type": MALFORMED_RANGE_TYPE, "events": [], "malformed": exc.code}


def parse_osv_record(obj: object, limits: ImportLimits) -> CatalogueRecord:
    if not isinstance(obj, dict):
        raise RecordRejected("osv_not_an_object")
    raw_sha = canonical_sha256(obj)
    record_id = _str(obj.get("id"), "osv_invalid_id", limit=100)
    if not _ID.match(record_id):
        raise RecordRejected("osv_invalid_id")
    schema_version = obj.get("schema_version")
    if schema_version is not None:
        m = _SCHEMA_VERSION.match(schema_version) if isinstance(schema_version, str) else None
        if m is None:
            raise RecordRejected("osv_invalid_schema_version")
        if m.group(1) != "1":
            raise RecordRejected("osv_unsupported_schema_version")
    modified = parse_timestamp(obj.get("modified"), "osv_invalid_modified")
    published = parse_timestamp(obj.get("published"), "osv_invalid_published", required=False)
    withdrawn = parse_timestamp(obj.get("withdrawn"), "osv_invalid_withdrawn", required=False)

    raw_aliases = _list(obj.get("aliases"), "osv_invalid_aliases")
    if len(raw_aliases) > limits.max_aliases * 4:
        raise RecordRejected("osv_too_many_aliases")
    aliases = normalise_aliases(record_id, raw_aliases)[:limits.max_aliases]
    try:
        canonical = canonical_id(record_id, aliases)
    except ValueError:
        canonical = record_id                    # OSV ids outside the known families keep their own id

    warnings: list[str] = []
    severities = _severities(_list(obj.get("severity"), "osv_invalid_severity"), limits, 0, None, warnings)
    db_specific = obj.get("database_specific")
    if isinstance(db_specific, dict) and isinstance(db_specific.get("severity"), str) and db_specific["severity"].strip():
        severities.append(SeverityRow(len(severities), "qualitative", None, None, None, db_specific["severity"].strip()[:30],
                                      "database_specific"))

    affected_items = _list(obj.get("affected"), "osv_invalid_affected")
    if len(affected_items) > limits.max_affected:
        raise RecordRejected("osv_too_many_affected")
    affected: list[AffectedRow] = []
    for item in affected_items:
        index = len(affected)
        if not isinstance(item, dict) or not isinstance(item.get("package"), dict):
            warnings += ["osv_invalid_affected_skipped", "osv_record_partial"]
            continue
        package = item["package"]
        try:
            ecosystem = _str(package.get("ecosystem"), "osv_invalid_package", limit=100)
            name = _str(package.get("name"), "osv_invalid_package", limit=1000)
        except RecordRejected:
            warnings += ["osv_invalid_affected_skipped", "osv_record_partial"]    # cannot match any component
            continue
        purl = package.get("purl")
        purl = purl.strip() if isinstance(purl, str) and purl.strip() and len(purl) <= 2000 else None
        ranges_raw = _list(item.get("ranges"), "osv_invalid_range")
        if len(ranges_raw) > limits.max_ranges:
            raise RecordRejected("osv_too_many_ranges")
        ranges = [_range_or_marker(r, limits, warnings) for r in ranges_raw]
        versions_raw = _list(item.get("versions"), "osv_invalid_versions")
        if len(versions_raw) > limits.max_versions * 4:
            raise RecordRejected("osv_invalid_versions")             # resource bound
        versions = [v for v in versions_raw if isinstance(v, str) and v and len(v) <= 200]
        dropped = len(versions) != len(versions_raw)
        if dropped:
            warnings += ["osv_invalid_versions_dropped", "osv_record_partial"]
        # an incomplete list (cut at the limit, or with malformed items removed) never proves "not affected"
        truncated = len(versions) > limits.max_versions or dropped
        affected.append(AffectedRow(index, "osv", ecosystem, normalise_name(ecosystem, name), name, purl,
                                    ranges=ranges, versions=versions[:limits.max_versions], versions_truncated=truncated))
        severities += _severities(_list(item.get("severity"), "osv_invalid_severity"), limits, len(severities), index, warnings)
        if truncated:
            warnings.append("osv_versions_truncated")
    if len(severities) > limits.max_severities:
        raise RecordRejected("osv_too_many_severities")

    references: list[ReferenceRow] = []
    for item in _list(obj.get("references"), "osv_invalid_references"):
        if len(references) >= limits.max_references:
            warnings.append("osv_references_truncated")
            break
        if not isinstance(item, dict):
            warnings += ["osv_invalid_reference_skipped", "osv_record_partial"]
            continue
        url = safe_url(item.get("url"))
        if url is None:
            warnings.append("osv_reference_url_skipped")
            continue
        ref_type = item.get("type") if isinstance(item.get("type"), str) and len(item["type"]) <= 50 else None
        references.append(ReferenceRow(len(references), url, ref_type))

    return CatalogueRecord(
        source="osv", source_id=record_id, canonical_id=canonical, status="withdrawn" if withdrawn else "active",
        modified_at=modified, raw_sha256=raw_sha, schema_version=schema_version, published_at=published,
        withdrawn_at=withdrawn, summary=bounded_text(obj.get("summary"), limits.max_summary_chars),
        details=bounded_text(obj.get("details"), limits.max_details_chars), aliases=aliases, affected=affected,
        severities=severities, references=references, warnings=sorted(set(warnings)))
