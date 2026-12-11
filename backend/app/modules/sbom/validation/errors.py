"""Parser exceptions and issue collection (Phase 1, checkpoint 3A).

Messages are written for API clients and logs: they name a location and a
reason, and quote at most a short, sanitised identifier from the document,
never document content.
"""
from __future__ import annotations

from app.modules.sbom.normalization.models import Issue

_MAX_QUOTE = 80


def quote(value: object) -> str:
    """A short, printable rendering of an identifier taken from the document."""
    text = str(value)
    # Truncate BEFORE sanitising: the per-character pass must not run over a
    # multi-megabyte value (called for every reported issue, even dropped ones).
    truncated = len(text) > _MAX_QUOTE
    text = "".join(ch if ch.isprintable() else "?" for ch in text[:_MAX_QUOTE])
    return repr(text + "…" if truncated else text)


class SbomParseError(Exception):
    """The document cannot be parsed at all (status `invalid`)."""

    status = "invalid"

    def __init__(self, code: str, message: str, path: str | None = None) -> None:
        super().__init__(message)
        self.issue = Issue(code=code, message=message, path=path)


class LimitExceeded(SbomParseError):
    """A size, depth or count limit was exceeded; parsing stopped (status `invalid`)."""


class ParseBudgetExceeded(LimitExceeded):
    """The parse ran past its wall-clock budget and was stopped (status `invalid`)."""


class UnsupportedDocument(SbomParseError):
    """Recognised as an SBOM, but a format, serialization or version this
    release does not support (status `unsupported`)."""

    status = "unsupported"


class IssueCollector:
    """Errors and warnings found while mapping a document, capped per kind."""

    def __init__(self, max_issues: int) -> None:
        self.max_issues = max_issues
        self.errors: list[Issue] = []
        self.warnings: list[Issue] = []
        self.dropped_errors = 0
        self.dropped_warnings = 0

    def error(self, code: str, message: str, path: str | None = None) -> None:
        if len(self.errors) < self.max_issues:
            self.errors.append(Issue(code=code, message=message, path=path))
        else:
            self.dropped_errors += 1

    def warning(self, code: str, message: str, path: str | None = None) -> None:
        if len(self.warnings) < self.max_issues:
            self.warnings.append(Issue(code=code, message=message, path=path))
        else:
            self.dropped_warnings += 1

    def finalised(self) -> tuple[list[Issue], list[Issue]]:
        errors, warnings = list(self.errors), list(self.warnings)
        if self.dropped_errors:
            errors.append(Issue(code="issues_truncated", message=f"{self.dropped_errors} further errors not listed"))
        if self.dropped_warnings:
            warnings.append(Issue(code="issues_truncated", message=f"{self.dropped_warnings} further warnings not listed"))
        return errors, warnings
