"""Offline OpenAPI conformance checks (`openapi-checks`, IMPORT mode) — Day 23.

What it is: a set of declarative checks over an `api` asset's **current
imported specification** (the canonical, redacted document stored by the
Day 23 import). It reads one row from the platform's own database through an
injectable loader and never opens a socket: no HTTP request, no DNS, no
Nuclei, no ZAP, no external `$ref`, no file access. It therefore cannot
discover anything about the live API; every finding is a statement about
the *document* ("no authentication requirement is declared for POST /x"),
never proof that the deployed API is exploitable, and the wording and
severities say so.

Contract: `ScannerAdapter` like every other adapter, so a job runs through
the normal queue → worker revalidation → ingestion → audit path. The target
is still the approved asset and nothing in the document can change it.
"""
from __future__ import annotations

import json
import re
import threading
import uuid
from collections.abc import Callable
from typing import Any, ClassVar, Literal

from pydantic import Field, ValidationError

from app.models.enums import AssetType, ScanModule, Severity
from app.scanners.base import AdapterCapabilities, ScannerAdapter
from app.scanners.errors import AdapterUnavailable, InvalidConfiguration, InvalidScannerOutput, OutputParsingFailure
from app.scanners.schemas import Confidence, EvidenceReference, ExecutionMode, ExecutionRequest, NormalizedFinding, RawOutput, ScanTarget
from app.schemas.scan_profile import _BaseConfig, _check_shape
from app.services.openapi_parser import HTTP_METHODS, REDACTED, _origin, extract_servers
from app.workers.redaction import redact_text

SCANNER_ID = "openapi-checks"
CHECKS_VERSION = "1"
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_FINDINGS = 500

# A loader returns {"version", "content_sha256", "content"} for the asset's
# current specification, or None. The default reads the platform database;
# tests inject a dict-backed one. Nothing else is ever consulted.
DocumentLoader = Callable[[uuid.UUID], dict[str, Any] | None]


def load_current_document(asset_id: uuid.UUID) -> dict[str, Any] | None:
    """Default loader: the asset's current, non-archived specification row.
    Read-only, short-lived session; nothing is written."""
    from app.db import rls
    from app.db.session import SessionLocal
    from app.services.openapi_service import current_specification

    with SessionLocal() as db:
        # Worker under RLS (found in the post-recovery live run, 2026-11-23):
        # read in the organisation of the job being executed, as the APK
        # loader does; without it the specification is invisible to the role.
        rls.preset_context(db, organization_id=rls.current_job_org(), scope="tenant")
        spec = current_specification(db, asset_id)
        if spec is None:
            return None
        return {"version": spec.version, "content_sha256": spec.content_sha256, "content": spec.content}


class OpenApiChecksConfig(_BaseConfig):
    """Closed schema; the seeded profile uses the defaults."""

    max_duration_minutes: int = Field(default=5, ge=5, le=60)
    checks: Literal["baseline"] = "baseline"


# check id → (title, severity label, cwe, remediation)
RULES: dict[str, tuple[str, str, str | None, str]] = {
    "OAS-SERVER-HTTP": ("API server declared over plaintext HTTP", "medium", "CWE-319",
                        "Serve the API over HTTPS only and declare https:// servers in the specification."),
    "OAS-SERVER-ORIGIN-MISMATCH": ("Declared server origin differs from the registered asset", "informational", None,
                                   "Confirm which origin is in the approved scope; register or exclude the other origin explicitly. This check does not assess it."),
    "OAS-NO-SECURITY-SCHEMES": ("No security schemes declared in the specification", "medium", "CWE-306",
                                "Declare the authentication mechanism under components.securitySchemes and apply it with a top-level or per-operation security requirement."),
    "OAS-OP-SECURITY-UNDECLARED": ("Operation has no declared authentication requirement", "low", "CWE-306",
                                   "Add a security requirement to the operation (or a top-level one) if the endpoint is not meant to be public; if it is public, declare 'security: []' explicitly."),
    "OAS-OP-SECURITY-DISABLED": ("State-changing operation explicitly declared without authentication", "low", "CWE-306",
                                 "Review whether this unauthenticated write endpoint is intended; if not, require a security scheme."),
    "OAS-SCHEME-BASIC": ("HTTP Basic authentication scheme declared", "low", "CWE-522",
                         "Prefer token-based schemes (bearer/OAuth2) and ensure Basic credentials only travel over TLS."),
    "OAS-SCHEME-APIKEY-QUERY": ("API key declared in the query string", "low", "CWE-598",
                                "Move the API key to a request header; query strings are logged by proxies and servers."),
    "OAS-SCHEME-OAUTH-IMPLICIT": ("OAuth2 implicit flow declared", "low", "CWE-1390",
                                  "Use the authorization-code flow with PKCE; the implicit flow is deprecated by the OAuth 2.0 Security BCP."),
    "OAS-OP-DEPRECATED": ("Deprecated operation still documented", "informational", None,
                          "Plan removal of the deprecated endpoint or document its sunset date."),
    "OAS-OP-NO-OPERATIONID": ("Operation without operationId", "informational", None,
                              "Give every operation a stable operationId; it improves traceability of findings across versions."),
    "OAS-OP-NO-RESPONSES": ("Operation declares no responses", "informational", None,
                            "Declare at least the success and error responses so clients and reviewers know the contract."),
    "OAS-DOC-REDACTED-VALUES": ("Specification contained secret-like values (redacted at import)", "medium", "CWE-798",
                                "Remove real credentials, tokens and keys from examples and defaults; rotate any value that was committed to the document."),
}


def run_checks(document: dict[str, Any], *, asset_id: uuid.UUID, asset_target: str) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []

    def add(rule: str, location: str, description: str, excerpt: str | None = None, confidence: Confidence = Confidence.FIRM) -> None:
        if len(findings) >= MAX_FINDINGS:
            return
        title, sev, cwe, remediation = RULES[rule]
        safe_excerpt = (redact_text(excerpt) or "")[:500] if excerpt else None
        findings.append(NormalizedFinding(
            title=title, description=redact_text(description)[:4000], severity=Severity(sev), severity_source="default",
            confidence=confidence, asset_id=asset_id, location=location[:500], scanner=SCANNER_ID, scanner_finding_id=rule,
            cwe_id=cwe, remediation=remediation,
            evidence=[EvidenceReference(kind="excerpt", reference=f"openapi/{rule}/{location[:200]}", excerpt=safe_excerpt)] if safe_excerpt else [],
            raw_reference=location[:200],
        ))

    asset_origin = _origin(asset_target)
    # --- servers
    for i, s in enumerate(extract_servers(document)):
        loc = f"servers[{i}]"
        if s.kind == "absolute" and s.origin and s.origin.startswith("http://"):
            add("OAS-SERVER-HTTP", loc, f"Server {i} is declared as {s.url}. Requests to it would travel unencrypted.", f"url: {s.url}")
        if s.kind == "absolute" and asset_origin and s.origin != asset_origin:
            add("OAS-SERVER-ORIGIN-MISMATCH", loc, f"Server {i} ({s.origin}) is not the registered asset origin ({asset_origin}). Scope is decided by the authorization, not by this document.", f"url: {s.url}")

    # --- security schemes
    components = document.get("components") if isinstance(document.get("components"), dict) else {}
    schemes = components.get("securitySchemes") if isinstance(components.get("securitySchemes"), dict) else {}
    root_security = document.get("security") if isinstance(document.get("security"), list) else None
    if not schemes:
        add("OAS-NO-SECURITY-SCHEMES", "components/securitySchemes", "The document declares no components.securitySchemes, so no operation can reference an authentication mechanism. This is a documentation fact; the deployed API may still enforce authentication.", confidence=Confidence.TENTATIVE)
    for name, scheme in schemes.items():
        if not isinstance(scheme, dict):
            continue
        loc = f"components/securitySchemes/{name}"
        stype = str(scheme.get("type", "")).lower()
        if stype == "http" and str(scheme.get("scheme", "")).lower() == "basic":
            add("OAS-SCHEME-BASIC", loc, f"Security scheme '{name}' uses HTTP Basic authentication.", f"type: http, scheme: basic")
        if stype == "apikey" and str(scheme.get("in", "")).lower() == "query":
            add("OAS-SCHEME-APIKEY-QUERY", loc, f"Security scheme '{name}' passes the API key as a query parameter '{str(scheme.get('name', ''))[:50]}'.", "type: apiKey, in: query")
        if stype == "oauth2" and isinstance(scheme.get("flows"), dict) and "implicit" in scheme["flows"]:
            add("OAS-SCHEME-OAUTH-IMPLICIT", loc, f"Security scheme '{name}' offers the OAuth2 implicit flow.", "flows: implicit")

    # --- operations
    paths = document.get("paths") if isinstance(document.get("paths"), dict) else {}
    for path, item in paths.items():
        if not isinstance(item, dict) or str(path).startswith("x-"):
            continue
        for method in HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            loc = f"{path}#{method.upper()}"
            if "security" in op:
                if isinstance(op["security"], list) and len(op["security"]) == 0 and method not in ("get", "head", "options"):
                    add("OAS-OP-SECURITY-DISABLED", loc, f"{method.upper()} {path} declares 'security: []', i.e. explicitly no authentication, although it changes state.", "security: []")
            elif not root_security:
                add("OAS-OP-SECURITY-UNDECLARED", loc, f"{method.upper()} {path} has no security requirement and the document declares no top-level one. The endpoint may still be protected by means the document does not describe.", None, Confidence.TENTATIVE)
            if op.get("deprecated") is True:
                add("OAS-OP-DEPRECATED", loc, f"{method.upper()} {path} is marked deprecated.", "deprecated: true")
            if not op.get("operationId"):
                add("OAS-OP-NO-OPERATIONID", loc, f"{method.upper()} {path} has no operationId.", None)
            if not isinstance(op.get("responses"), dict) or not op["responses"]:
                add("OAS-OP-NO-RESPONSES", loc, f"{method.upper()} {path} declares no responses.", None)

    # --- redacted values (the import replaced them; count what remains)
    text = json.dumps(document, ensure_ascii=False)
    n = len(re.findall(re.escape(REDACTED), text))
    if n:
        add("OAS-DOC-REDACTED-VALUES", "document", f"{n} value(s) in the submitted document matched secret or credential patterns and were replaced by {REDACTED} at import time. The original values were not stored.", f"{n} redacted value(s)")
    return findings


class OpenApiChecksAdapter(ScannerAdapter):
    capabilities: ClassVar[AdapterCapabilities] = AdapterCapabilities(
        scanner_id=SCANNER_ID,
        display_name="OpenAPI specification checks (offline)",
        module=ScanModule.API,
        asset_types=frozenset({AssetType.API}),
        execution_mode=ExecutionMode.IMPORT,
        implemented=True,
        version_constraint=None,
        description="Declarative checks over the asset's current imported OpenAPI document. No network access; nothing is contacted.",
    )

    def __init__(self, loader: DocumentLoader | None = None) -> None:
        self._loader = loader or load_current_document
        self._local = threading.local()

    def validate_config(self, config: dict[str, Any]) -> dict[str, Any]:
        try:
            _check_shape(config)
            return OpenApiChecksConfig.model_validate(config).model_dump()
        except ValueError as exc:
            if not isinstance(exc, ValidationError):
                raise InvalidConfiguration(f"invalid openapi-checks config: {exc}") from None
            first = exc.errors()[0]
            loc = ".".join(str(p) for p in first["loc"]) or "config"
            raise InvalidConfiguration(f"invalid openapi-checks config: {loc}: {first['msg']}") from None

    def execute(self, request: ExecutionRequest) -> RawOutput:
        row = self._loader(request.target.asset_id)
        if row is None:
            raise AdapterUnavailable("no current OpenAPI specification is imported for this asset; import one first")
        content = str(row.get("content") or "")
        if len(content.encode("utf-8", "replace")) > MAX_DOCUMENT_BYTES:
            raise OutputParsingFailure("stored specification exceeds the size limit")
        self._local.meta = {"specification_version": row.get("version"), "specification_sha256": row.get("content_sha256")}
        return RawOutput(format="json", content=content, scanner_version=f"{SCANNER_ID}/{CHECKS_VERSION}")

    def parse(self, raw: RawOutput, request: ExecutionRequest) -> list[NormalizedFinding]:
        try:
            document = json.loads(raw.content)
        except json.JSONDecodeError as exc:
            raise OutputParsingFailure(f"stored specification is not valid JSON at position {exc.pos}") from None
        if not isinstance(document, dict) or not isinstance(document.get("openapi"), str):
            raise InvalidScannerOutput("stored specification is not an OpenAPI document")
        return run_checks(document, asset_id=request.target.asset_id, asset_target=request.target.target)

    def check_target(self, target: ScanTarget) -> None:
        super().check_target(target)   # type must be api; no network reachability check is meaningful offline

    def run(self, job_id, target: ScanTarget, config: dict[str, Any]):
        self._local.meta = {}
        try:
            return super().run(job_id, target, config)
        finally:
            self._local.meta = {}

    def run_metadata(self, raw: RawOutput, findings: list[NormalizedFinding]) -> dict[str, Any]:
        meta = super().run_metadata(raw, findings)
        meta.update(getattr(self._local, "meta", {}) or {})
        meta.update({"offline": True, "network_access": False, "checks_version": CHECKS_VERSION})
        # Flat scalars only (AdapterResult.metadata rule), keyed by rule index so no
        # key contains words the metadata secret-guard refuses (e.g. "apikey").
        for i, rule in enumerate(RULES, start=1):
            n = sum(1 for f in findings if f.scanner_finding_id == rule)
            if n:
                meta[f"rule_{i:02d}_count"] = n
        meta["rules_fired"] = ",".join(r for r in RULES if any(f.scanner_finding_id == r for f in findings))[:500]
        return meta
