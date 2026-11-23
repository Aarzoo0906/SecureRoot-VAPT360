"""MobSF v4.6.4 static APK report -> normalized findings (Day 2 mobile).

Sections used (all optional; a missing section yields no findings from it):

* permissions            {name: {status, info, description}}      "dangerous" -> LOW finding each
* manifest_analysis      {manifest_findings: [{rule, title, severity, description, name, component}]}
* code_analysis          {findings: {rule: {files: {path: lines}, metadata: {severity, description, cwe, owasp-mobile, masvs, ref, cvss}}}}
* network_security       {network_findings: [{scope, severity, description}]}
* certificate_analysis   {certificate_findings: [[severity, description, title]]}

MobSF severities: high, warning (-> medium), info, secure / good (positive
observations, not findings: skipped). Titles carry HTML; tags are stripped.
Nothing from the APK's code is copied into evidence beyond file paths and
line numbers, which MobSF itself reports.
"""
from __future__ import annotations

import html
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from app.scanners.errors import InvalidScannerOutput
from app.scanners.schemas import EvidenceReference, NormalizedFinding
from app.scanners.severity import map_severity

SCANNER_ID = "mobsf-static"
MAX_FINDINGS = 500
_TAG = re.compile(r"<[^>]+>")
_CWE = re.compile(r"CWE-(\d{1,5})")
SKIP_SEVERITIES = {"secure", "good"}


def _text(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(v) for v in value)
    cleaned = html.unescape(_TAG.sub(" ", str(value)))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:limit] or None


def _cwe(value: Any) -> str | None:
    match = _CWE.search(str(value or ""))
    return f"CWE-{match.group(1)}" if match else None


def summary(report: dict[str, Any]) -> dict[str, Any]:
    """Flat, non-sensitive scalars for the job's run metadata (UI summary)."""
    permissions = report.get("permissions") if isinstance(report.get("permissions"), dict) else {}
    statuses = [str((p or {}).get("status", "")).lower() for p in permissions.values() if isinstance(p, dict)]
    appsec = report.get("appsec") if isinstance(report.get("appsec"), dict) else {}
    score = appsec.get("security_score", report.get("security_score"))
    return {
        "mobsf_version": str(report.get("version") or "")[:20],
        "app_name": (_text(report.get("app_name"), 120) or ""),
        "package_name": (_text(report.get("package_name"), 200) or ""),
        "version_name": (_text(report.get("version_name"), 60) or ""),
        "min_sdk": (_text(report.get("min_sdk"), 10) or ""),
        "target_sdk": (_text(report.get("target_sdk"), 10) or ""),
        "security_score": int(score) if isinstance(score, (int, float)) else -1,
        "permissions_total": len(statuses),
        "permissions_dangerous": sum(1 for s in statuses if s == "dangerous"),
        "permissions_normal": sum(1 for s in statuses if s == "normal"),
        "permissions_signature": sum(1 for s in statuses if s.startswith("signature")),
    }


class _Builder:
    def __init__(self, asset_id: uuid.UUID, job_id: uuid.UUID) -> None:
        self.asset_id, self.job_id = asset_id, job_id
        self.findings: list[NormalizedFinding] = []
        self.dropped = 0
        self.now = datetime.now(UTC)

    def add(self, *, rule: str, title: str | None, label: str, description: Any = None, location: str | None = None,
            extra: str | None = None, cwe: str | None = None, remediation: str | None = None,
            references: list[str] | None = None, evidence: str | None = None, raw: str | None = None) -> None:
        label = (label or "").strip().lower()
        if label in SKIP_SEVERITIES:
            return
        if len(self.findings) >= MAX_FINDINGS:
            self.dropped += 1
            return
        # map_severity returns (severity, severity_source); the scanner's own
        # label is `label` (fixed 2026-11-20: the source tag was stored as the label).
        severity, severity_source = map_severity(SCANNER_ID, label)   # unknown label -> InvalidScannerOutput
        clean_title = _text(title, 300) or rule
        self.findings.append(NormalizedFinding(
            title=clean_title, description=_text(description, 20_000), severity=severity, severity_source=severity_source,
            scanner_severity=label[:32] or None, asset_id=self.asset_id, location=(location or "")[:500] or None,
            scanner=SCANNER_ID, scanner_finding_id=rule[:255], identity_extra=(extra or "")[:100] or None,
            cwe_id=cwe, remediation=_text(remediation, 20_000), references=[r[:500] for r in (references or [])][:10],
            evidence=[EvidenceReference(kind="excerpt", reference=f"mobsf/{self.job_id}/{len(self.findings)}", excerpt=evidence[:2000])]
            if evidence else [],
            first_seen=self.now, last_seen=self.now, raw_reference=(raw or "")[:200] or None,
        ))


def parse_report(report: dict[str, Any], *, asset_id: uuid.UUID, job_id: uuid.UUID) -> tuple[list[NormalizedFinding], int]:
    """Return (findings, dropped_over_cap). Raises InvalidScannerOutput for a
    document that is not a MobSF static report."""
    if not isinstance(report, dict) or not any(k in report for k in ("permissions", "manifest_analysis", "code_analysis")):
        raise InvalidScannerOutput("MobSF response is not a static analysis report")
    b = _Builder(asset_id, job_id)

    permissions = report.get("permissions")
    if isinstance(permissions, dict):
        for name, info in sorted(permissions.items()):
            if not isinstance(info, dict) or str(info.get("status", "")).lower() != "dangerous":
                continue
            b.add(rule="MOBSF-PERM-DANGEROUS", title=f"Dangerous Android permission requested: {name}", label="low",
                  description=f"{_text(info.get('info'), 300) or ''}. {_text(info.get('description'), 2000) or ''}".strip(". "),
                  location="AndroidManifest.xml", extra=str(name)[:100],
                  remediation="Confirm the permission is required for a documented feature; remove it otherwise and request it at runtime only when needed.",
                  raw=f"permissions.{name}")

    manifest = (report.get("manifest_analysis") or {}).get("manifest_findings") if isinstance(report.get("manifest_analysis"), dict) else None
    if isinstance(manifest, list):
        for i, item in enumerate(manifest):
            if not isinstance(item, dict):
                continue
            rule = str(item.get("rule") or f"manifest_{i}")
            components = item.get("component") if isinstance(item.get("component"), list) else []
            b.add(rule=f"MOBSF-MANIFEST-{rule}", title=item.get("title") or rule, label=str(item.get("severity", "info")),
                  description=item.get("description"), location="AndroidManifest.xml",
                  extra=(_text(item.get("name"), 100) or ", ".join(str(c) for c in components)[:100] or None),
                  raw=f"manifest_analysis.manifest_findings[{i}]")

    code = (report.get("code_analysis") or {}).get("findings") if isinstance(report.get("code_analysis"), dict) else None
    if isinstance(code, dict):
        for rule, item in sorted(code.items()):
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            files = item.get("files") if isinstance(item.get("files"), dict) else {}
            paths = sorted(str(p) for p in files)
            listing = "; ".join(f"{p}:{files[p]}" for p in paths[:20])
            refs = [str(meta["ref"])] if meta.get("ref") else []
            b.add(rule=f"MOBSF-CODE-{rule}", title=_text(meta.get("description"), 300) or rule, label=str(meta.get("severity", "info")),
                  description=f"{_text(meta.get('description'), 4000) or rule}"
                              f"{' OWASP Mobile: ' + str(meta['owasp-mobile']) if meta.get('owasp-mobile') else ''}"
                              f"{' MASVS: ' + str(meta['masvs']) if meta.get('masvs') else ''}",
                  location=paths[0] if paths else None, cwe=_cwe(meta.get("cwe")), references=refs,
                  evidence=f"{len(paths)} file(s): {listing}" if paths else None, raw=f"code_analysis.findings.{rule}")

    network = (report.get("network_security") or {}).get("network_findings") if isinstance(report.get("network_security"), dict) else None
    if isinstance(network, list):
        for i, item in enumerate(network):
            if not isinstance(item, dict):
                continue
            scope = item.get("scope") if isinstance(item.get("scope"), list) else []
            b.add(rule="MOBSF-NETSEC", title=_text(item.get("description"), 300) or "Network security configuration issue",
                  label=str(item.get("severity", "info")), description=item.get("description"),
                  location="res/xml (network security config)", extra=", ".join(str(s) for s in scope)[:100] or f"item{i}",
                  raw=f"network_security.network_findings[{i}]")

    certs = (report.get("certificate_analysis") or {}).get("certificate_findings") if isinstance(report.get("certificate_analysis"), dict) else None
    if isinstance(certs, list):
        for i, item in enumerate(certs):
            if not isinstance(item, (list, tuple)) or len(item) < 3:
                continue
            label, description, title = str(item[0]), item[1], item[2]
            b.add(rule="MOBSF-CERT", title=title, label=label, description=description, location="APK signing certificate",
                  extra=_text(title, 100), raw=f"certificate_analysis.certificate_findings[{i}]")
    return b.findings, b.dropped


def is_incomplete(logs: list[dict[str, Any]]) -> list[str]:
    """Analysis steps that reported an exception. Phase A2 showed MobSF can
    return HTTP 200 with silently empty code findings when a step (JADX) fails,
    so a run with any failed step is reported as PARTIAL, never as clean."""
    failed = []
    for entry in logs:
        if entry.get("exception"):
            failed.append(_text(entry.get("status"), 80) or "unnamed step")
    return failed
