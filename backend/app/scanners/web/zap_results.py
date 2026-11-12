"""Parse ZAP alert JSON into NormalizedFindings.

Input is the JSON document the adapter assembled from the ZAP API
(`{"zap_version": ..., "target_origin": ..., "alerts": [...]}`). The parser
is strict about shape and generous about optional detail: an alert without a
name or plugin id is invalid output; an alert without a CWE simply has none.

Scope: only alerts whose URL has the same origin (scheme, host, port) as the
approved target are kept. Everything else is dropped and counted, so a
redirect or a crawl escape can never turn into a finding against something
that was not approved.

Sensitive data: `evidence`, `otherinfo` and `param` go through the redaction
layer and are truncated before they become an excerpt. Request and response
bodies are never fetched.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from app.models.enums import Severity
from app.scanners.errors import InvalidScannerOutput, OutputParsingFailure
from app.scanners.schemas import Confidence, EvidenceReference, NormalizedFinding
from app.scanners.severity import map_severity
from app.workers.redaction import redact_text

MAX_ALERTS_HARD = 2000
MAX_EXCERPT = 1500
MAX_DESCRIPTION = 20_000
MAX_REFERENCES = 20

# ZAP confidence vocabulary -> platform confidence. "False Positive" alerts
# are dropped entirely rather than reported with low confidence.
CONFIDENCE_MAP: dict[str, Confidence | None] = {
    "false positive": None, "0": None,
    "low": Confidence.TENTATIVE, "1": Confidence.TENTATIVE,
    "medium": Confidence.TENTATIVE, "2": Confidence.TENTATIVE,
    "high": Confidence.FIRM, "3": Confidence.FIRM,
    "user confirmed": Confidence.CONFIRMED, "confirmed": Confidence.CONFIRMED, "4": Confidence.CONFIRMED,
}


@dataclass
class ParseStats:
    alerts_total: int = 0
    alerts_kept: int = 0
    dropped_out_of_scope: int = 0
    dropped_false_positive: int = 0
    dropped_duplicate: int = 0
    alerts_truncated: bool = False
    by_severity: dict[str, int] = field(default_factory=dict)


def origin_of(url: str) -> str | None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    default = 443 if parts.scheme == "https" else 80
    host = parts.hostname.lower()
    return f"{parts.scheme}://{host}" if port in (None, default) else f"{parts.scheme}://{host}:{port}"


def _text(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    text = " ".join(str(value).split())
    return text[:limit] or None


def _references(raw: Any) -> list[str]:
    refs: list[str] = []
    for item in str(raw or "").replace("\r", "\n").split("\n"):
        item = item.strip()
        if item.startswith(("http://", "https://")) and len(item) <= 500 and not any(c.isspace() for c in item):
            if item not in refs:
                refs.append(item)
        if len(refs) >= MAX_REFERENCES:
            break
    return refs


def parse_zap_results(content: str, *, asset_id, job_id, max_alerts: int) -> tuple[list[NormalizedFinding], ParseStats]:
    try:
        payload = json.loads(content)
    except json.JSONDecodeError as exc:
        raise OutputParsingFailure(f"ZAP result document is not valid JSON at position {exc.pos}") from None
    if not isinstance(payload, dict) or not isinstance(payload.get("alerts"), list):
        raise InvalidScannerOutput("ZAP result document lacks an 'alerts' list")
    target_origin = payload.get("target_origin")
    if not isinstance(target_origin, str) or origin_of(target_origin) != target_origin:
        raise InvalidScannerOutput("ZAP result document lacks a valid 'target_origin'")

    alerts = payload["alerts"]
    stats = ParseStats(alerts_total=len(alerts))
    limit = min(max_alerts, MAX_ALERTS_HARD)
    if len(alerts) > limit:
        stats.alerts_truncated = True
        alerts = alerts[:limit]

    now = datetime.now(UTC)
    seen: set[tuple[str, str, str]] = set()
    findings: list[NormalizedFinding] = []
    for index, alert in enumerate(alerts):
        if not isinstance(alert, dict):
            raise InvalidScannerOutput(f"alert #{index} is not an object")
        plugin_id = _text(alert.get("pluginId") or alert.get("pluginid"), 64)
        name = _text(alert.get("alert") or alert.get("name"), 300)
        if not plugin_id or not name:
            raise InvalidScannerOutput(f"alert #{index} lacks a plugin id or name")

        risk_label = alert.get("risk") if alert.get("risk") not in (None, "") else alert.get("riskcode")
        severity, source = map_severity("zap-baseline", risk_label)
        confidence_label = str(alert.get("confidence") if alert.get("confidence") not in (None, "") else alert.get("confidencecode") or "").strip().lower()
        if confidence_label not in CONFIDENCE_MAP:
            raise InvalidScannerOutput(f"alert #{index} has unknown confidence '{confidence_label}'")
        confidence = CONFIDENCE_MAP[confidence_label]
        if confidence is None:
            stats.dropped_false_positive += 1
            continue

        url = str(alert.get("url") or "")
        if origin_of(url) != target_origin:
            stats.dropped_out_of_scope += 1
            continue

        param = _text(alert.get("param"), 200) or ""
        key = (plugin_id, url[:500], param)
        if key in seen:
            stats.dropped_duplicate += 1
            continue
        seen.add(key)

        cwe_raw = str(alert.get("cweid") or "").strip()
        cwe_id = f"CWE-{cwe_raw}" if cwe_raw.isdigit() and int(cwe_raw) > 0 else None

        excerpt_parts = []
        if param:
            excerpt_parts.append(f"param: {param}")
        if alert.get("evidence"):
            excerpt_parts.append("evidence: " + str(alert["evidence"]))
        if alert.get("otherinfo"):
            excerpt_parts.append("info: " + str(alert["otherinfo"]))
        excerpt = _text(redact_text(" | ".join(excerpt_parts)) if excerpt_parts else None, MAX_EXCERPT)

        findings.append(NormalizedFinding(
            title=name,
            description=_text(alert.get("description") or alert.get("desc"), MAX_DESCRIPTION),
            severity=severity,
            severity_source=source,
            scanner_severity=_text(risk_label, 32),
            confidence=confidence,
            asset_id=asset_id,
            location=url[:500],
            scanner="zap-baseline",
            scanner_finding_id=plugin_id,
            # Same rule and URL on two parameters are two findings.
            identity_extra=param[:100] or None,
            cwe_id=cwe_id,
            remediation=_text(alert.get("solution"), MAX_DESCRIPTION),
            references=_references(alert.get("reference")),
            evidence=[EvidenceReference(kind="excerpt", reference=f"zap/{job_id}/{index}", excerpt=excerpt)] if excerpt else [],
            first_seen=now,
            last_seen=now,
            raw_reference=f"alerts[{index}]",
        ))
        stats.by_severity[severity.value] = stats.by_severity.get(severity.value, 0) + 1

    stats.alerts_kept = len(findings)
    for sev in Severity:
        stats.by_severity.setdefault(sev.value, 0)
    return findings, stats
