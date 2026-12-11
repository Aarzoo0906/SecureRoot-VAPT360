"""Limits and error types shared by every SBOM parser (Phase 1, checkpoint 3A)."""
from app.modules.sbom.validation.errors import (
    IssueCollector,
    LimitExceeded,
    ParseBudgetExceeded,
    SbomParseError,
    UnsupportedDocument,
)
from app.modules.sbom.validation.limits import ABSOLUTE_MAX_DOCUMENT_BYTES, DEFAULT_LIMITS, ParseDeadline, ParserLimits

__all__ = [
    "ABSOLUTE_MAX_DOCUMENT_BYTES",
    "DEFAULT_LIMITS",
    "IssueCollector",
    "LimitExceeded",
    "ParseBudgetExceeded",
    "ParseDeadline",
    "ParserLimits",
    "SbomParseError",
    "UnsupportedDocument",
]
