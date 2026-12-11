"""The SBOM parsing entry point (Phase 1, checkpoint 3A).

    outcome = parse_sbom(content_bytes)
    outcome.result.status   # valid | valid_with_warnings | invalid | unsupported
    outcome.sbom            # CanonicalSbom when the status is valid*, else None

Pure and offline: no database, no network, no filesystem, no subprocess.
Only the bytes are taken; a file name or declared media type is
deliberately not a parameter, so it cannot influence detection.

Expected failures never raise: they come back as an `invalid` (cannot be
parsed, or breaks the specification / a limit) or `unsupported` (an SBOM
this release does not handle) result with safe error messages.
"""
from __future__ import annotations

from app.modules.sbom.normalization.models import ParseOutcome, ValidationResult
from app.modules.sbom.normalization.values import FieldReader
from app.modules.sbom.parsers.base import MappingContext, decode_document
from app.modules.sbom.parsers.detector import Detection, detect
from app.modules.sbom.parsers.registry import ParserRegistry, registry as default_registry
from app.modules.sbom.validation.errors import IssueCollector, SbomParseError
from app.modules.sbom.validation.limits import DEFAULT_LIMITS, ParseDeadline, ParserLimits


def parse_sbom(content: bytes, *, limits: ParserLimits = DEFAULT_LIMITS,
               parsers: ParserRegistry | None = None) -> ParseOutcome:
    # The wall-clock budget covers everything after the bytes arrive:
    # decoding, detection (JSON/XML loading), parsing and mapping.
    deadline = ParseDeadline(limits.max_parse_seconds)
    issues = IssueCollector(limits.max_issues)
    reader = FieldReader(issues, limits, deadline)
    detection: Detection | None = None
    try:
        text = decode_document(content, limits)
        detection = detect(text, limits, deadline)
        entry = (parsers or default_registry).resolve(detection.format, detection.serialization,
                                                      detection.specification_version)
        ctx = MappingContext(reader=reader, serialization=detection.serialization,
                             specification_version=detection.specification_version)
        sbom = entry.parse(detection.payload, ctx)
        deadline.check_now()
    except SbomParseError as exc:
        errors, warnings = issues.finalised()
        return ParseOutcome(result=ValidationResult(
            status=exc.status,  # type: ignore[arg-type]
            errors=[exc.issue, *errors], warnings=warnings,
            detected_format=detection.format if detection else None,
            serialization=detection.serialization if detection else None,
            specification_version=detection.specification_version[:20] if detection else None,
        ))

    errors, warnings = issues.finalised()
    unresolved = int(sbom.metadata.provenance.get("unresolved_reference_count", 0))
    result = ValidationResult(
        status="invalid" if errors else ("valid_with_warnings" if warnings else "valid"),
        errors=errors, warnings=warnings, detected_format=detection.format, serialization=detection.serialization,
        specification_version=detection.specification_version, component_count=len(sbom.components),
        dependency_count=len(sbom.dependencies), unresolved_reference_count=unresolved,
    )
    return ParseOutcome(result=result, sbom=None if errors else sbom)
