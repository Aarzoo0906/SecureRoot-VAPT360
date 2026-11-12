"""Parse Nuclei JSONL output into NormalizedFindings.

JSONL = one JSON object per line. Nuclei prints one line per match. The
parser is bounded and forgiving per line, strict per run:

* total input, line length, lines examined and findings kept are all capped;
* a malformed or oversized line is counted and skipped, it never aborts the
  run; but if *no* line is usable while some were present, the output as a
  whole is rejected (`OutputParsingFailure`);
* a match is kept only if it points at the approved target: same origin for
  HTTP matches, same host and port for TLS matches. Scanner output is data,
  not authorization;
* nothing that can carry secrets is kept: `request`, `response`,
  `curl-command` and `extracted-results` are never read into a finding. The
  only evidence is the matcher name and protocol type, redacted and bounded;
* identity is not computed here. The parser reports template id, matcher
  (`identity_extra`) and location; `app.scanners.identity` fingerprints them.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from app.models.enums import Severity
from app.scanners.errors import InvalidScannerOutput, OutputParsingFailure
from app.scanners.schemas import Confidence, CvssInfo, EvidenceReference, NormalizedFinding
from app.scanners.severity import map_severity
from app.scanners.web.zap_results import origin_of
from app.workers.redaction import redact_text

SCANNER_ID = "nuclei-api"
MAX_JSONL_BYTES = 10 * 1024 * 1024
MAX_LINE_BYTES = 256 * 1024
MAX_LINES_EXAMINED = 5000
MAX_FINDINGS_HARD = 500
MAX_EXCERPT = 2048
MAX_REFERENCES = 10
MAX_CVES = 10
MAX_TEXT = 20_000
_CVSS_VERSIONS = ("2.0", "3.0", "3.1", "4.0")


@dataclass
class ParseStats:
    lines_total: int = 0
    records_valid: int = 0
    findings_kept: int = 0
    skipped_malformed: int = 0
    skipped_oversized: int = 0
    skipped_invalid: int = 0
    dropped_out_of_scope: int = 0
    dropped_duplicate: int = 0
    cvss_incomplete: int = 0
    truncated: bool = False
    by_severity: dict[str, int] = field(default_factory=dict)

    def as_metadata(self) -> dict[str, Any]:
        return {
            "records_valid": self.records_valid, "findings_kept": self.findings_kept,
            "skipped_malformed": self.skipped_malformed, "skipped_oversized": self.skipped_oversized,
            "skipped_invalid": self.skipped_invalid, "dropped_out_of_scope": self.dropped_out_of_scope,
            "dropped_duplicate": self.dropped_duplicate, "results_truncated": self.truncated,
        }


def _text(value: Any, limit: int) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = " ".join(str(value).split())
    return text[:limit] or None


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _host_port(origin: str) -> tuple[str, int]:
    parts = urlsplit(origin)
    return (parts.hostname or "").lower(), parts.port or (443 if parts.scheme == "https" else 80)


def normalise_location(matched_at: str, target_origin: str) -> str | None:
    """Return the in-scope location, or None when the match points anywhere
    other than the approved target.

    HTTP matches must share the exact origin (scheme, host, port). Path is
    kept, query and fragment are dropped so the fingerprint is stable. TLS and
    network matches look like `host:port`; host and port must equal the
    target's."""
    matched_at = (matched_at or "").strip()
    if not matched_at or any(c.isspace() for c in matched_at) or len(matched_at) > 2000:
        return None
    target_host, target_port = _host_port(target_origin)
    if "://" in matched_at:
        parts = urlsplit(matched_at)
        if parts.username or parts.password:
            return None
        if origin_of(matched_at) != target_origin:
            return None
        return (target_origin + (parts.path or "/"))[:500]
    # host:port (IPv6 literals arrive as [::1]:443)
    host, sep, port = matched_at.rpartition(":")
    if not sep or not port.isdigit():
        host, port = matched_at, str(target_port)
    host = host.strip("[]").lower()
    if host != target_host or int(port) != target_port:
        return None
    return f"{target_host}:{target_port}"


def _cvss(classification: dict[str, Any], stats: ParseStats) -> CvssInfo | None:
    score = classification.get("cvss-score")
    vector = classification.get("cvss-metrics")
    if score in (None, "", 0, 0.0):
        return None
    try:
        score = float(score)
    except (TypeError, ValueError):
        stats.cvss_incomplete += 1
        return None
    version = None
    if isinstance(vector, str) and vector.upper().startswith("CVSS:"):
        candidate = vector[5:].split("/", 1)[0]
        version = candidate if candidate in _CVSS_VERSIONS else None
    if version is None or not 0.0 <= score <= 10.0:
        # A score without a versioned vector is incomplete; nothing is invented.
        stats.cvss_incomplete += 1
        return None
    try:
        return CvssInfo(version=version, base_score=score, vector=vector[:200])
    except ValueError:
        stats.cvss_incomplete += 1
        return None


def _record_to_finding(record: dict[str, Any], *, asset_id, job_id, target_origin: str, index: int,
                       stats: ParseStats, seen: set[tuple[str, str, str]], now: datetime) -> NormalizedFinding | None:
    template_id = _text(record.get("template-id"), 255)
    info = record.get("info")
    if not template_id or not isinstance(info, dict):
        raise InvalidScannerOutput("record lacks template-id or info")
    name = _text(info.get("name"), 300) or template_id

    location = normalise_location(str(record.get("matched-at") or record.get("url") or record.get("host") or ""), target_origin)
    if location is None:
        stats.dropped_out_of_scope += 1
        return None

    severity, source = map_severity(SCANNER_ID, info.get("severity"))
    matcher = _text(record.get("matcher-name") or record.get("extractor-name"), 100)
    key = (template_id.lower(), (matcher or "").lower(), location.lower())
    if key in seen:
        stats.dropped_duplicate += 1
        return None
    seen.add(key)

    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    cwe_id = None
    for raw in _as_list(classification.get("cwe-id")):
        value = str(raw).strip().upper()
        if value.startswith("CWE-") and value[4:].isdigit() and int(value[4:]) > 0:
            cwe_id = value
            break
    cve_ids: list[str] = []
    for raw in _as_list(classification.get("cve-id")):
        value = str(raw).strip().upper()
        parts = value.split("-")
        if len(parts) == 3 and parts[0] == "CVE" and len(parts[1]) == 4 and parts[1].isdigit() and parts[2].isdigit() and len(parts[2]) >= 4:
            if value not in cve_ids:
                cve_ids.append(value)
        if len(cve_ids) >= MAX_CVES:
            break
    references: list[str] = []
    for raw in _as_list(info.get("reference")):
        value = str(raw).strip()
        if value.startswith(("http://", "https://")) and len(value) <= 500 and not any(c.isspace() for c in value):
            if value not in references:
                references.append(value)
        if len(references) >= MAX_REFERENCES:
            break

    excerpt_parts = [f"template: {template_id}"]
    if matcher:
        excerpt_parts.append(f"matcher: {matcher}")
    kind = _text(record.get("type"), 20)
    if kind:
        excerpt_parts.append(f"type: {kind}")
    excerpt = (redact_text(" | ".join(excerpt_parts)) or "")[:MAX_EXCERPT]

    title = name if not matcher else f"{name} ({matcher})"
    return NormalizedFinding(
        title=title[:300],
        description=_text(info.get("description"), MAX_TEXT),
        severity=severity,
        severity_source=source,
        scanner_severity=_text(info.get("severity"), 32),
        # A template match is the scanner's opinion; an analyst confirms it.
        confidence=Confidence.TENTATIVE,
        asset_id=asset_id,
        location=location,
        scanner=SCANNER_ID,
        scanner_finding_id=template_id,
        # One template can report several distinct matchers at one location.
        identity_extra=matcher.lower() if matcher else None,
        cwe_id=cwe_id,
        cve_ids=cve_ids,
        cvss=_cvss(classification, stats),
        remediation=_text(info.get("remediation"), MAX_TEXT),
        references=references,
        evidence=[EvidenceReference(kind="excerpt", reference=f"nuclei/{job_id}/{index}", excerpt=excerpt)],
        first_seen=now,
        last_seen=now,
        raw_reference=f"line[{index}]",
    )


def parse_nuclei_jsonl(content: str, *, asset_id, job_id, target_origin: str, max_findings: int,
                       truncated: bool = False) -> tuple[list[NormalizedFinding], ParseStats]:
    if origin_of(target_origin) != target_origin:
        raise InvalidScannerOutput("target origin is not a normalised http(s) origin")
    if len(content.encode("utf-8", "replace")) > MAX_JSONL_BYTES:
        raise OutputParsingFailure(f"nuclei output exceeds {MAX_JSONL_BYTES} bytes")

    lines = content.splitlines()
    if truncated and lines:
        lines = lines[:-1]  # the last line may be cut mid-record
    stats = ParseStats(truncated=truncated)
    limit = min(max(int(max_findings), 1), MAX_FINDINGS_HARD)
    findings: list[NormalizedFinding] = []
    seen: set[tuple[str, str, str]] = set()
    now = datetime.now(UTC)

    for index, line in enumerate(lines):
        line = line.strip()
        if not line:
            continue
        stats.lines_total += 1
        if stats.lines_total > MAX_LINES_EXAMINED or len(findings) >= limit:
            stats.truncated = True
            break
        if len(line.encode("utf-8", "replace")) > MAX_LINE_BYTES:
            stats.skipped_oversized += 1
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            stats.skipped_malformed += 1
            continue
        if not isinstance(record, dict):
            stats.skipped_invalid += 1
            continue
        try:
            finding = _record_to_finding(record, asset_id=asset_id, job_id=job_id, target_origin=target_origin,
                                         index=index, stats=stats, seen=seen, now=now)
        except (InvalidScannerOutput, ValueError):
            # Unknown severity label, missing ids, or a value the finding
            # schema refuses: skip this record, keep the rest.
            stats.skipped_invalid += 1
            continue
        stats.records_valid += 1
        if finding is not None:
            findings.append(finding)
            stats.by_severity[finding.severity.value] = stats.by_severity.get(finding.severity.value, 0) + 1

    unusable = stats.skipped_malformed + stats.skipped_oversized + stats.skipped_invalid
    if stats.records_valid == 0 and unusable > 0:
        raise OutputParsingFailure(f"nuclei output contained no usable JSONL record ({unusable} rejected)")
    stats.findings_kept = len(findings)
    for sev in Severity:
        stats.by_severity.setdefault(sev.value, 0)
    return findings, stats
