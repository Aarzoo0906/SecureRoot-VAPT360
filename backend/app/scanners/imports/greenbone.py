"""Greenbone / OpenVAS XML report import (`greenbone-import`).

Accepted input: a GMP report export (`<get_reports_response><report><report>`
or a bare `<report>`), as produced by "Export report -> XML" in GSA. Parsing
is defensive:

* the input must be strict UTF-8 (optionally with a UTF-8 BOM), with no
  encoding declaration other than UTF-8. UTF-16/UTF-32 (BOM or not), NUL
  bytes, invalid UTF-8 and any other declared encoding are refused, so the
  bytes the guard below inspects are exactly the characters the parser sees
  (2026-11-19 audit, D1: a UTF-16 document used to slip past a byte-level
  check);
* any DOCTYPE or ENTITY declaration is then refused before parsing (no
  entity expansion, no external entities); size is capped by the caller;
* only `<results>/<result>` entries are read; free text is length-capped;
* every result's host must belong to the asset (IP equal, inside the asset's
  range, or hostname equal for a domain/host asset). Others are dropped and
  counted, never attached to the asset;
* results for hosts inside the project's excluded ranges are dropped;
* results below the minimum Quality of Detection (70, Greenbone's own
  default filter) are dropped and counted;
* severity comes from the CVSS score when present (`severity_source=cvss`),
  otherwise from the threat label; "Log" with score 0 is informational.
"""
from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from typing import Any, ClassVar

from app.models.enums import AssetType, Confidence, ScanModule
from app.scanners.base import AdapterCapabilities
from app.scanners.errors import InvalidScannerOutput, OutputParsingFailure, UnsupportedTarget
from app.scanners.imports.base import ImportAdapter, ImportOutcome
from app.scanners.schemas import CvssInfo, ExecutionMode, NormalizedFinding, ScanTarget
from app.scanners.severity import map_severity, severity_from_cvss

SCANNER_ID = "greenbone-import"
MIN_QOD = 70
MAX_RESULTS = 5000
_FORBIDDEN = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.I)
_UTF8_BOM = b"\xef\xbb\xbf"
_OTHER_BOMS = (b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00", b"\xfe\xff", b"\xff\xfe",
               b"\x2b\x2f\x76", b"\xf7\x64\x4c", b"\xdd\x73\x66\x73", b"\x0e\xfe\xff", b"\xfb\xee\x28", b"\x84\x31\x95\x33")
# The XML declaration, if any, must be the very first thing (after an optional BOM).
_XML_DECL = re.compile(r"^<\?xml\s[^>]*?\?>")
_DECL_ENCODING = re.compile(r"""\bencoding\s*=\s*(["'])([A-Za-z0-9._-]+)\1""")
_UTF8_NAMES = frozenset({"utf-8", "utf8"})


def decode_strict_utf8(content: bytes) -> bytes:
    """Return bytes that are guaranteed UTF-8 (BOM removed) or raise.

    Everything the DOCTYPE/ENTITY guard checks must be what the XML parser
    reads, so only one encoding is accepted and nothing may redeclare it."""
    if content.startswith(_OTHER_BOMS) and not content.startswith(_UTF8_BOM):
        raise InvalidScannerOutput("only UTF-8 encoded reports are accepted (UTF-16/UTF-32 or other byte-order mark found)")
    body = content[len(_UTF8_BOM):] if content.startswith(_UTF8_BOM) else content
    if b"\x00" in body:
        raise InvalidScannerOutput("only UTF-8 encoded reports are accepted (NUL bytes found; UTF-16/UTF-32?)")
    try:
        text = body.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise InvalidScannerOutput("only UTF-8 encoded reports are accepted (invalid UTF-8)") from None
    decl = _XML_DECL.match(text)
    if decl:
        enc = _DECL_ENCODING.search(decl.group(0))
        if enc and enc.group(2).lower() not in _UTF8_NAMES:
            raise InvalidScannerOutput(f"only UTF-8 encoded reports are accepted (declared encoding '{enc.group(2)[:20]}')")
    elif "<?xml" in text[:1024].lower():
        raise InvalidScannerOutput("the XML declaration must be at the start of the report")
    if _FORBIDDEN.search(text):
        raise InvalidScannerOutput("DOCTYPE and ENTITY declarations are not accepted in imported reports")
    return body
_OID = re.compile(r"^[0-9]+(\.[0-9]+){3,30}$")
_PORT = re.compile(r"^(\d{1,5})/(tcp|udp)$")
_VECTOR_VERSION = re.compile(r"^CVSS:(3\.[01]|4\.0)/")


def _text(node: ET.Element | None, limit: int) -> str | None:
    if node is None or node.text is None:
        return None
    value = node.text.strip()
    return value[:limit] or None


def _float(value: str | None) -> float | None:
    try:
        return float(value) if value is not None else None
    except ValueError:
        return None


def _tags(raw: str | None) -> dict[str, str]:
    """`summary=...|insight=...|solution=...` -> dict (values length-capped)."""
    out: dict[str, str] = {}
    for part in (raw or "").split("|"):
        key, sep, value = part.partition("=")
        if sep and key.strip() in {"summary", "insight", "impact", "affected", "solution", "vuldetect"}:
            out[key.strip()] = value.strip()[:4000]
    return out


def host_matches(asset_type: AssetType, target: str, host_ip: str | None, host_name: str | None) -> bool:
    try:
        ip = ipaddress.ip_address(host_ip) if host_ip else None
    except ValueError:
        ip = None
    if asset_type is AssetType.IP_ADDRESS:
        return ip is not None and ip == ipaddress.ip_address(target)
    if asset_type is AssetType.NETWORK_RANGE:
        return ip is not None and ip in ipaddress.ip_network(target, strict=False)
    if asset_type in (AssetType.DOMAIN, AssetType.HOST):
        try:                                                    # HOST may be an IP literal
            return ip is not None and ip == ipaddress.ip_address(target)
        except ValueError:
            return bool(host_name) and host_name.lower().rstrip(".") == target.lower().rstrip(".")
    return False


class GreenboneImportAdapter(ImportAdapter):
    capabilities: ClassVar[AdapterCapabilities] = AdapterCapabilities(
        scanner_id=SCANNER_ID,
        display_name="Greenbone/OpenVAS report import",
        module=ScanModule.NETWORK,
        asset_types=frozenset({AssetType.IP_ADDRESS, AssetType.NETWORK_RANGE, AssetType.DOMAIN, AssetType.HOST}),
        execution_mode=ExecutionMode.IMPORT,
        implemented=True,
        description="Imports an exported Greenbone XML report for an approved network asset; nothing is executed.",
    )
    content_types: ClassVar[frozenset[str]] = frozenset({"application/xml", "text/xml"})

    def parse_import(self, content: bytes, target: ScanTarget, *, excluded=()) -> ImportOutcome:
        self.check_target(target)
        body = decode_strict_utf8(content)
        try:
            # Explicit UTF-8 parser: the encoding cannot be switched by the document.
            parser = ET.XMLParser(encoding="utf-8")
            parser.feed(body)
            root = parser.close()
        except (ET.ParseError, RecursionError, ValueError):
            raise OutputParsingFailure("the report is not well-formed XML") from None
        if root.tag not in ("get_reports_response", "report"):
            raise InvalidScannerOutput("not a Greenbone report export (expected <report> or <get_reports_response>)")
        results = root.findall(".//results/result")
        stats: dict[str, Any] = {"results_total": len(results), "imported": 0, "dropped_other_host": 0,
                                 "dropped_excluded_host": 0, "dropped_low_qod": 0, "dropped_invalid": 0,
                                 "dropped_over_cap": 0}
        findings: list[NormalizedFinding] = []
        for index, res in enumerate(results):
            host_node = res.find("host")
            host_ip = (host_node.text or "").strip() if host_node is not None and host_node.text else None
            host_name = _text(host_node.find("hostname"), 253) if host_node is not None else None
            if not host_matches(target.asset_type, target.target, host_ip, host_name):
                stats["dropped_other_host"] += 1
                continue
            try:
                ip = ipaddress.ip_address(host_ip) if host_ip else None
            except ValueError:
                ip = None
            if ip is not None and any(ip in net for net in excluded if net.version == ip.version):
                stats["dropped_excluded_host"] += 1
                continue
            qod = _float(_text(res.find("qod/value"), 10))
            if qod is not None and qod < MIN_QOD:
                stats["dropped_low_qod"] += 1
                continue
            nvt = res.find("nvt")
            oid = nvt.get("oid") if nvt is not None else None
            name = _text(res.find("name"), 300) or (_text(nvt.find("name"), 300) if nvt is not None else None)
            if not name or not oid or not _OID.match(oid):
                stats["dropped_invalid"] += 1
                continue
            if len(findings) >= MAX_RESULTS:
                stats["dropped_over_cap"] += 1
                continue
            findings.append(self._finding(res, nvt, target, oid, name, host_ip or host_name, qod, index))
            stats["imported"] += 1
        return ImportOutcome(findings=findings, metadata={**stats, "min_qod": MIN_QOD, "format": "greenbone-xml"})

    def _finding(self, res: ET.Element, nvt: ET.Element, target: ScanTarget, oid: str, name: str,
                 host: str | None, qod: float | None, index: int) -> NormalizedFinding:
        threat = _text(res.find("threat"), 32)
        score = _float(_text(res.find("severity"), 10))
        vector = None
        for sev in nvt.findall("severities/severity"):
            value = _text(sev.find("value"), 200)
            if value and _VECTOR_VERSION.match(value):
                vector = value
                break
        cvss = None
        if score is not None and 0.0 < score <= 10.0:
            version = _VECTOR_VERSION.match(vector).group(1) if vector else "2.0"
            cvss = CvssInfo(version="3.1" if version == "3.1" else version, base_score=score,
                            vector=vector if vector else None)
            severity, source = severity_from_cvss(score), "cvss"
        else:
            severity, source = map_severity(SCANNER_ID, threat)
        port = _text(res.find("port"), 30) or ""
        m = _PORT.match(port)
        location = f"{host}:{m.group(1)}/{m.group(2)}" if m else (host or target.target)
        tags = _tags(_text(nvt.find("tags"), 20_000))
        cves, refs, cwe = [], [], None
        for ref in nvt.findall("refs/ref"):
            kind, rid = (ref.get("type") or "").lower(), (ref.get("id") or "").strip()
            if kind == "cve" and re.match(r"^CVE-\d{4}-\d{4,}$", rid, re.I) and len(cves) < 50:
                cves.append(rid.upper())
            elif kind == "url" and rid.startswith(("http://", "https://")) and len(rid) <= 500 \
                    and not any(c.isspace() for c in rid) and len(refs) < 20:
                refs.append(rid)
            elif kind == "cwe" and cwe is None and re.match(r"^CWE-\d{1,6}$", rid, re.I):
                cwe = rid.upper()
        description = "\n\n".join(p for p in (tags.get("summary"), tags.get("insight"), tags.get("impact"),
                                              _text(res.find("description"), 4000)) if p) or None
        solution = _text(nvt.find("solution"), 8000) or tags.get("solution")
        confidence = Confidence.FIRM if qod is None or qod >= 80 else Confidence.TENTATIVE
        return NormalizedFinding(
            title=name, description=description, severity=severity, severity_source=source,
            scanner_severity=threat, confidence=confidence, asset_id=target.asset_id, location=location[:500],
            scanner=SCANNER_ID, scanner_finding_id=oid, cwe_id=cwe, cve_ids=cves, cvss=cvss,
            remediation=solution, references=refs, raw_reference=f"result[{index}]",
        )

    def check_target(self, target: ScanTarget) -> None:
        if target.asset_type not in self.capabilities.asset_types:
            raise UnsupportedTarget(f"greenbone-import does not support asset type '{target.asset_type.value}'")
