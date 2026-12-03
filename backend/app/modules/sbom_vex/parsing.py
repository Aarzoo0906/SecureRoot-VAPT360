"""VEX document parsing and validation (Phase 2B). Pure: no database, no network, no filesystem.

Supported (and nothing else is accepted as VEX):

* CycloneDX VEX, JSON, specVersion 1.4 / 1.5 / 1.6: a CycloneDX BOM whose `vulnerabilities[]` carry an
  `analysis.state`. One statement per `affects[]` entry. `affects[].ref` is resolved against the
  document's own `components[]` (bom-ref -> purl / cpe), or used directly when it is itself a PURL; a
  BOM-Link (`urn:cdx:...`) is kept but cannot be correlated (no external BOM is fetched).
  analysis.state -> status: exploitable -> affected; in_triage -> under_investigation;
  not_affected / false_positive -> not_affected; resolved / resolved_with_pedigree -> fixed.
* OpenVEX, JSON, @context https://openvex.dev/ns/v0.2.0: one statement per product, or per subcomponent
  when a product lists subcomponents (the statement then concerns the subcomponent inside that product).

CycloneDX XML VEX and other OpenVEX versions are refused as unsupported; arbitrary JSON is refused as
"not a VEX document". JSON is loaded with the Phase 1 bounded loader (node limit, depth limit, no
untrusted deserialisation). URLs inside documents are stored as text and never fetched. Missing
justifications are never invented: a CycloneDX not_affected without justification stays without one.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.modules.sbom.parsers.safe_json import load_json
from app.modules.sbom.validation.errors import SbomParseError
from app.modules.sbom.validation.limits import ParserLimits
from app.modules.sbom.vulnerabilities.cpe import CpeError, parse_cpe
from app.modules.sbom.vulnerabilities.identifiers import normalise_aliases, normalise_identifier
from app.modules.sbom.vulnerabilities.purl import PurlError, parse_purl

MAX_DOCUMENT_BYTES = 5 * 1024 * 1024
MAX_STATEMENTS = 10_000                     # statement rows (statement x product) per document
MAX_COMPONENTS = 50_000                     # CycloneDX components (for bom-ref resolution)
MAX_TEXT = 8_000                            # impact / action / detail characters kept
MAX_SOURCE_BYTES = 16_384                   # bounded copy of each original statement
MAX_ISSUES = 50
LIMITS = ParserLimits(max_document_bytes=MAX_DOCUMENT_BYTES, max_nodes=500_000, max_json_depth=40)

CYCLONEDX_VERSIONS = ("1.4", "1.5", "1.6")
OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"

CDX_STATE = {"exploitable": "affected", "in_triage": "under_investigation", "not_affected": "not_affected",
             "false_positive": "not_affected", "resolved": "fixed", "resolved_with_pedigree": "fixed"}
# CycloneDX impactAnalysisJustification -> internal vocabulary (OpenVEX terms where an equivalent exists).
CDX_JUSTIFICATION = {"code_not_present": "vulnerable_code_not_present", "code_not_reachable": "vulnerable_code_not_in_execute_path",
                     "requires_configuration": "requires_configuration", "requires_dependency": "requires_dependency",
                     "requires_environment": "requires_environment", "protected_by_compiler": "protected_by_compiler",
                     "protected_at_runtime": "protected_at_runtime", "protected_at_perimeter": "protected_at_perimeter",
                     "protected_by_mitigating_control": "protected_by_mitigating_control"}
CDX_RESPONSES = ("can_not_fix", "will_not_fix", "update", "rollback", "workaround_available")
OPENVEX_STATUS = ("not_affected", "affected", "fixed", "under_investigation")
OPENVEX_JUSTIFICATION = ("component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
                         "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist")


class VexRejected(Exception):
    """The document is refused. `status` is "invalid" or "unsupported"; `issues` lists bounded, content-free reasons."""

    def __init__(self, code: str, message: str, path: str | None = None, *, status: str = "invalid",
                 issues: list[dict[str, str]] | None = None) -> None:
        super().__init__(message)
        self.code, self.status = code, status
        self.issues = issues or [{"code": code, "message": message, **({"path": path} if path else {})}]


@dataclass
class ParsedStatement:
    ordinal: int
    vulnerability_id: str
    aliases: list[str]
    product_ref: str
    product_purl: str | None
    product_cpe: str | None
    status: str
    status_source: str
    justification: str | None
    justification_source: str | None
    impact_statement: str | None
    action_statement: str | None
    detail: str | None
    responses: list[str]
    timestamp: datetime | None
    product_issue: str | None            # why the product cannot be correlated (bom_link_not_supported, ...)
    source: dict[str, Any]


@dataclass
class ParsedVex:
    format: str
    spec_version: str
    source_document_id: str | None
    source_version: int | None
    author: str | None
    author_role: str | None
    publisher: str | None
    issued_at: datetime | None
    updated_at: datetime | None
    statements: list[ParsedStatement]
    warnings: list[dict[str, str]] = field(default_factory=list)


# ---------------------------------------------------------------- helpers

class _Issues:
    def __init__(self) -> None:
        self.errors: list[dict[str, str]] = []
        self.warnings: list[dict[str, str]] = []

    def error(self, code: str, message: str, path: str) -> None:
        if len(self.errors) < MAX_ISSUES:
            self.errors.append({"code": code, "message": message, "path": path})

    def warn(self, code: str, message: str, path: str) -> None:
        if len(self.warnings) < MAX_ISSUES:
            self.warnings.append({"code": code, "message": message, "path": path})


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def _timestamp(value: Any, path: str, issues: _Issues, *, required: bool = False) -> datetime | None:
    if value is None:
        if required:
            issues.error("missing_timestamp", "a timestamp is required", path)
        return None
    if not isinstance(value, str) or len(value) > 64:
        issues.error("invalid_timestamp", "not an RFC 3339 timestamp", path)
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        issues.error("invalid_timestamp", "not an RFC 3339 timestamp", path)
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _bounded(obj: Any) -> dict[str, Any]:
    """A bounded copy of an original statement (as JSON); oversized copies keep their identifying fields only."""
    if not isinstance(obj, dict):
        return {}
    if len(json.dumps(obj, ensure_ascii=False).encode()) <= MAX_SOURCE_BYTES:
        return obj
    keep = {k: obj[k] for k in ("id", "vulnerability", "status", "justification", "analysis", "timestamp", "bom-ref") if k in obj}
    keep["_truncated"] = True
    if len(json.dumps(keep, ensure_ascii=False).encode()) > MAX_SOURCE_BYTES:
        return {"_truncated": True}
    return keep


def _vulnerability_id(value: Any, path: str, issues: _Issues) -> str | None:
    norm = normalise_identifier(value)
    if norm is None:
        issues.error("invalid_vulnerability_id", "not a vulnerability identifier", path)
        return None
    return norm[0]


def _purl(value: str, path: str, issues: _Issues) -> str | None:
    try:
        parse_purl(value)
    except PurlError:
        issues.error("invalid_product_identifier", "invalid package URL", path)
        return None
    return value.strip()


def _cpe(value: str, path: str, issues: _Issues) -> str | None:
    try:
        parse_cpe(value)
    except CpeError:
        issues.error("invalid_product_identifier", "invalid CPE", path)
        return None
    return value.strip()


# ---------------------------------------------------------------- entry point

def precheck(content: bytes) -> str:
    """The cheap checks that need no JSON parsing (size, UTF-8, XML, JSON object). Run synchronously by the upload route
    (Phase 2 completion, F) so XML or binary input is refused before any byte is stored; parse_vex repeats them."""
    if len(content) > MAX_DOCUMENT_BYTES:
        raise VexRejected("document_too_large", "the document exceeds the VEX upload limit")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise VexRejected("not_utf8", "the document is not UTF-8 text") from None
    stripped = text.lstrip()
    if stripped.startswith("<"):
        raise VexRejected("unsupported_format", "XML VEX documents are not supported (JSON only)", status="unsupported")
    if not stripped.startswith("{"):
        raise VexRejected("not_json", "the document is not a JSON object")
    return text


def parse_vex(content: bytes) -> ParsedVex:
    """Parse and validate one VEX document; raises VexRejected (never returns a partial document)."""
    text = precheck(content)
    try:
        data = load_json(text, LIMITS)
    except SbomParseError as exc:
        raise VexRejected(exc.issue.code, exc.issue.message) from None
    if not isinstance(data, dict):
        raise VexRejected("not_json", "the document is not a JSON object")
    context = data.get("@context")
    if isinstance(context, str) and context.startswith("https://openvex.dev/ns"):
        if context != OPENVEX_CONTEXT:
            raise VexRejected("unsupported_version", "only OpenVEX v0.2.0 is supported", "@context", status="unsupported")
        return _openvex(data)
    if data.get("bomFormat") == "CycloneDX":
        return _cyclonedx(data)
    raise VexRejected("not_a_vex_document", "neither a CycloneDX VEX nor an OpenVEX document")


# ---------------------------------------------------------------- OpenVEX v0.2.0

def _openvex(data: dict[str, Any]) -> ParsedVex:
    issues = _Issues()
    doc_id = data.get("@id")
    if not isinstance(doc_id, str) or not doc_id.strip() or len(doc_id) > 500:
        issues.error("missing_document_id", "@id is required (an IRI of at most 500 characters)", "@id")
    author = _text(data.get("author"), 500)
    if author is None:
        issues.error("missing_author", "author is required", "author")
    issued = _timestamp(data.get("timestamp"), "timestamp", issues, required=True)
    updated = _timestamp(data.get("last_updated"), "last_updated", issues)
    version = data.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        issues.error("invalid_version", "version must be a positive integer", "version")
        version = None
    raw_statements = data.get("statements")
    if not isinstance(raw_statements, list) or not raw_statements:
        issues.error("missing_statements", "statements must be a non-empty array", "statements")
        raw_statements = []
    out: list[ParsedStatement] = []
    for i, st in enumerate(raw_statements):
        path = f"statements[{i}]"
        if not isinstance(st, dict):
            issues.error("invalid_statement", "a statement must be an object", path)
            continue
        vuln = st.get("vulnerability")
        if not isinstance(vuln, dict):
            issues.error("missing_vulnerability", "vulnerability must be an object with a name", f"{path}.vulnerability")
            continue
        vid = _vulnerability_id(vuln.get("name"), f"{path}.vulnerability.name", issues)
        raw_aliases = vuln.get("aliases") if isinstance(vuln.get("aliases"), list) else []
        if vuln.get("@id") is not None:
            raw_aliases = [*raw_aliases, vuln.get("@id")]
        status = st.get("status")
        if status not in OPENVEX_STATUS:
            issues.error("invalid_status", "status must be not_affected, affected, fixed or under_investigation", f"{path}.status")
            continue
        justification = st.get("justification")
        if justification is not None and justification not in OPENVEX_JUSTIFICATION:
            issues.error("invalid_justification", "unknown OpenVEX justification", f"{path}.justification")
            continue
        impact, action = _text(st.get("impact_statement")), _text(st.get("action_statement"))
        if status == "not_affected" and justification is None and impact is None:
            issues.error("missing_justification", "not_affected requires a justification or an impact_statement", path)
            continue
        if status == "affected" and action is None:
            issues.error("missing_action_statement", "affected requires an action_statement", path)
            continue
        products = st.get("products")
        if not isinstance(products, list) or not products:
            issues.error("missing_products", "products must be a non-empty array", f"{path}.products")
            continue
        when = _timestamp(st.get("timestamp"), f"{path}.timestamp", issues)
        if vid is None:
            continue
        aliases = [a for a, _ in normalise_aliases(vid, raw_aliases)]
        for j, product in enumerate(products):
            ppath = f"{path}.products[{j}]"
            targets = []
            subs = product.get("subcomponents") if isinstance(product, dict) else None
            if isinstance(subs, list) and subs:
                targets = [(s, f"{ppath}.subcomponents[{k}]") for k, s in enumerate(subs)]
            else:
                targets = [(product, ppath)]
            for target, tpath in targets:
                ref, purl, cpe, problem = _openvex_product(target, tpath, issues)
                if ref is None:
                    continue
                if len(out) >= MAX_STATEMENTS:
                    raise VexRejected("too_many_statements", f"more than {MAX_STATEMENTS} statements", path)
                out.append(ParsedStatement(
                    ordinal=len(out), vulnerability_id=vid, aliases=aliases, product_ref=ref, product_purl=purl, product_cpe=cpe,
                    status=status, status_source=status, justification=justification, justification_source=justification,
                    impact_statement=impact, action_statement=action, detail=_text(st.get("status_notes")), responses=[],
                    timestamp=when, product_issue=problem, source=_bounded(st)))
    if issues.errors:
        raise VexRejected(issues.errors[0]["code"], issues.errors[0]["message"], issues=issues.errors)
    return ParsedVex("openvex", "0.2.0", doc_id.strip(), version, author, _text(data.get("role"), 200), author, issued, updated,
                     out, issues.warnings)


def _openvex_product(product: Any, path: str, issues: _Issues) -> tuple[str | None, str | None, str | None, str | None]:
    if not isinstance(product, dict):
        issues.error("invalid_product", "a product must be an object", path)
        return None, None, None, None
    ref = product.get("@id")
    ids = product.get("identifiers") if isinstance(product.get("identifiers"), dict) else {}
    purl = ids.get("purl") or (ref if isinstance(ref, str) and ref.startswith("pkg:") else None)
    cpe = ids.get("cpe23") or ids.get("cpe22") or (ref if isinstance(ref, str) and ref.lower().startswith("cpe:") else None)
    if not isinstance(ref, str) or not ref.strip():
        ref = purl or cpe
    if not isinstance(ref, str) or not ref.strip() or len(ref) > 2000:
        issues.error("invalid_product", "a product needs an @id or identifiers", path)
        return None, None, None, None
    purl = _purl(purl, f"{path}.identifiers.purl", issues) if isinstance(purl, str) else None
    cpe = _cpe(cpe, f"{path}.identifiers.cpe", issues) if isinstance(cpe, str) else None
    problem = None if (purl or cpe) else "no_product_identifier"
    return ref.strip(), purl, cpe, problem


# ---------------------------------------------------------------- CycloneDX VEX 1.4-1.6 (JSON)

def _cyclonedx(data: dict[str, Any]) -> ParsedVex:
    issues = _Issues()
    spec = data.get("specVersion")
    if spec not in CYCLONEDX_VERSIONS:
        raise VexRejected("unsupported_version", "CycloneDX VEX 1.4, 1.5 and 1.6 are supported", "specVersion", status="unsupported")
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list) or not any(isinstance(v, dict) and isinstance(v.get("analysis"), dict) and v["analysis"].get("state")
                                              for v in vulns):
        raise VexRejected("not_a_vex_document", "a CycloneDX VEX needs vulnerabilities with an analysis state", "vulnerabilities")
    refs = _cdx_components(data, issues)
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    issued = _timestamp(meta.get("timestamp"), "metadata.timestamp", issues)
    authors = [a.get("name") for a in meta.get("authors", []) if isinstance(a, dict) and isinstance(a.get("name"), str)] \
        if isinstance(meta.get("authors"), list) else []
    publisher = None
    for key in ("manufacturer", "manufacture", "supplier"):
        org = meta.get(key)
        if isinstance(org, dict) and isinstance(org.get("name"), str):
            publisher = _text(org["name"], 500)
            break
    author = _text(", ".join(authors), 500) or publisher
    serial = data.get("serialNumber")
    if serial is not None and (not isinstance(serial, str) or not serial.startswith("urn:uuid:") or len(serial) > 100):
        issues.error("invalid_serial_number", "serialNumber must be a urn:uuid", "serialNumber")
        serial = None
    version = data.get("version", 1)
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        issues.error("invalid_version", "version must be a positive integer", "version")
        version = None
    out: list[ParsedStatement] = []
    latest: datetime | None = None
    for i, v in enumerate(vulns):
        path = f"vulnerabilities[{i}]"
        if not isinstance(v, dict):
            issues.error("invalid_vulnerability", "a vulnerability must be an object", path)
            continue
        analysis = v.get("analysis")
        if not isinstance(analysis, dict) or not analysis.get("state"):
            issues.warn("no_analysis_state", "a vulnerability without analysis.state is not a VEX statement and was skipped", path)
            continue
        state = analysis.get("state")
        if state not in CDX_STATE:
            issues.error("invalid_status", "unknown analysis.state", f"{path}.analysis.state")
            continue
        raw_just = analysis.get("justification")
        if raw_just is not None and raw_just not in CDX_JUSTIFICATION:
            issues.error("invalid_justification", "unknown analysis.justification", f"{path}.analysis.justification")
            continue
        responses = analysis.get("response") if isinstance(analysis.get("response"), list) else []
        if any(r not in CDX_RESPONSES for r in responses):
            issues.error("invalid_response", "unknown analysis.response value", f"{path}.analysis.response")
            continue
        vid = _vulnerability_id(v.get("id"), f"{path}.id", issues)
        raw_aliases = [r.get("id") for r in v.get("references", []) if isinstance(r, dict)] if isinstance(v.get("references"), list) else []
        first = _timestamp(analysis.get("firstIssued"), f"{path}.analysis.firstIssued", issues)
        last = _timestamp(analysis.get("lastUpdated"), f"{path}.analysis.lastUpdated", issues)
        when = last or first
        if when and (latest is None or when > latest):
            latest = when
        affects = v.get("affects")
        if not isinstance(affects, list) or not affects:
            issues.error("missing_affects", "a VEX statement needs affects[] (the products it concerns)", f"{path}.affects")
            continue
        if vid is None:
            continue
        aliases = [a for a, _ in normalise_aliases(vid, raw_aliases)]
        detail = _text(analysis.get("detail"))
        recommendation = _text(v.get("recommendation")) or _text(v.get("workaround"))
        for j, affect in enumerate(affects):
            apath = f"{path}.affects[{j}]"
            ref = affect.get("ref") if isinstance(affect, dict) else None
            if not isinstance(ref, str) or not ref.strip() or len(ref) > 2000:
                issues.error("invalid_product", "affects[].ref is required", apath)
                continue
            ref = ref.strip()
            purl, cpe, problem = None, None, None
            if ref in refs:
                purl, cpe = refs[ref]
                if purl is None and cpe is None:
                    problem = "no_product_identifier"
            elif ref.startswith("pkg:"):
                purl = _purl(ref, f"{apath}.ref", issues)
            elif ref.startswith("urn:cdx:"):
                problem = "bom_link_not_supported"
            else:
                problem = "unresolved_reference"
            if isinstance(affect.get("versions"), list) and affect["versions"]:
                problem = problem or "version_ranges_not_supported"
                issues.warn("version_ranges_not_supported", "affects[].versions is kept but not evaluated", apath)
            if len(out) >= MAX_STATEMENTS:
                raise VexRejected("too_many_statements", f"more than {MAX_STATEMENTS} statements", path)
            out.append(ParsedStatement(
                ordinal=len(out), vulnerability_id=vid, aliases=aliases, product_ref=ref, product_purl=purl, product_cpe=cpe,
                status=CDX_STATE[state], status_source=state,
                justification=CDX_JUSTIFICATION.get(raw_just) if raw_just else None, justification_source=raw_just,
                impact_statement=detail if CDX_STATE[state] == "not_affected" else None,
                action_statement=recommendation if CDX_STATE[state] in ("affected", "under_investigation") else None,
                detail=detail, responses=list(responses), timestamp=when, product_issue=problem, source=_bounded(v)))
    if issues.errors:
        raise VexRejected(issues.errors[0]["code"], issues.errors[0]["message"], issues=issues.errors)
    if not out:
        raise VexRejected("not_a_vex_document", "the document contains no VEX statement", "vulnerabilities")
    return ParsedVex("cyclonedx", spec, serial, version, author, None, publisher, issued, latest, out, issues.warnings)


def _cdx_components(data: dict[str, Any], issues: _Issues) -> dict[str, tuple[str | None, str | None]]:
    """bom-ref -> (purl, cpe) for the document's components (nested ones included), bounded."""
    out: dict[str, tuple[str | None, str | None]] = {}
    stack: list[tuple[Any, str]] = []
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    if isinstance(meta.get("component"), dict):
        stack.append((meta["component"], "metadata.component"))
    if isinstance(data.get("components"), list):
        stack.extend((c, f"components[{i}]") for i, c in enumerate(data["components"]))
    seen = 0
    while stack:
        comp, path = stack.pop()
        seen += 1
        if seen > MAX_COMPONENTS:
            raise VexRejected("too_many_components", f"more than {MAX_COMPONENTS} components", "components")
        if not isinstance(comp, dict):
            continue
        ref = comp.get("bom-ref")
        purl = comp.get("purl") if isinstance(comp.get("purl"), str) else None
        cpe = comp.get("cpe") if isinstance(comp.get("cpe"), str) else None
        if purl is not None:
            purl = _purl(purl, f"{path}.purl", issues)
        if cpe is not None:
            cpe = _cpe(cpe, f"{path}.cpe", issues)
        if isinstance(ref, str) and ref.strip():
            out[ref.strip()] = (purl, cpe)
        if isinstance(comp.get("components"), list):
            stack.extend((c, f"{path}.components[{i}]") for i, c in enumerate(comp["components"]))
    return out
