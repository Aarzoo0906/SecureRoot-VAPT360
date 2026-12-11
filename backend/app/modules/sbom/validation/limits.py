"""Central parser limits (Phase 1, checkpoint 3A).

Every limit is enforced before the corresponding work can grow without
bound: the byte size before decoding, JSON/XML depth and node counts while
or immediately after the safe loader runs (the XML loader stops inside the
parser callback), component and dependency counts as rows are produced, and
field sizes as each value is read.

Field lengths mirror the sbom_* columns (app/models/sbom.py), so a parsed
document can always be stored; tests/test_sbom_parser_normalization.py checks
that they stay in step with the models.
"""
from __future__ import annotations

import math
import time
from collections.abc import Callable
from dataclasses import dataclass

from app.modules.sbom.validation.errors import LimitExceeded, ParseBudgetExceeded

MIB = 1024 * 1024
DEFAULT_MAX_DOCUMENT_BYTES = 20 * MIB
ABSOLUTE_MAX_DOCUMENT_BYTES = 50 * MIB


@dataclass(frozen=True)
class ParserLimits:
    max_document_bytes: int = DEFAULT_MAX_DOCUMENT_BYTES
    max_json_depth: int = 100           # CycloneDX nests components; ~2 levels per nesting step
    max_xml_depth: int = 100
    max_nodes: int = 3_000_000          # JSON containers + scalars (checked before and after loading)
    max_xml_elements: int = 1_000_000   # enforced inside the XML parser callback
    max_components: int = 50_000
    max_dependencies: int = 200_000
    max_reference_bytes: int = 1_000    # = app.models.sbom.MAX_REFERENCE_BYTES
    max_text_field_bytes: int = 64 * 1024            # descriptions, comments, copyright texts
    max_component_metadata_bytes: int = 256 * 1024   # licences + checksums + references + metadata, as JSON
    max_document_metadata_bytes: int = 1 * MIB       # provenance, as JSON
    max_issues: int = 200                            # per kind (errors, warnings); the rest are counted
    # Line-oriented (SPDX tag-value, and the YAML probe) limits, checked on the
    # whole text with C-speed scans BEFORE any per-line work (P1-1, 2026-12-11).
    # A real 50 000-package tag-value document has well under 1.5 M lines.
    max_lines: int = 2_000_000
    max_line_chars: int = 1 * MIB                    # one physical line; multi-line <text> values are many lines
    # Wall-clock budget of one parse (detection + parsing + mapping). Checked
    # cooperatively inside every parser loop, so exceeding it really stops the
    # work. A valid 20 MiB document parses in ~10-15 s (checkpoint 3A).
    max_parse_seconds: float = 60.0

    def __post_init__(self) -> None:
        if not 1 <= self.max_document_bytes <= ABSOLUTE_MAX_DOCUMENT_BYTES:
            raise ValueError(f"max_document_bytes must be between 1 and {ABSOLUTE_MAX_DOCUMENT_BYTES}")
        for name in ("max_json_depth", "max_xml_depth", "max_nodes", "max_xml_elements", "max_components", "max_dependencies",
                     "max_reference_bytes", "max_text_field_bytes", "max_component_metadata_bytes",
                     "max_document_metadata_bytes", "max_issues", "max_lines", "max_line_chars"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be positive")
        if not (isinstance(self.max_parse_seconds, (int, float)) and math.isfinite(self.max_parse_seconds)
                and self.max_parse_seconds > 0):
            raise ValueError("max_parse_seconds must be a positive number")


DEFAULT_LIMITS = ParserLimits()


def limits_from_settings(max_document_bytes: int | None = None) -> ParserLimits:
    """ParserLimits from the SBOM_* settings (app.core.config). Imported
    lazily so the parser package itself never reads configuration."""
    from app.core.config import get_settings

    s = get_settings()
    return ParserLimits(
        max_document_bytes=max_document_bytes if max_document_bytes is not None else s.sbom_upload_max_bytes,
        max_json_depth=s.sbom_max_nesting_depth, max_xml_depth=s.sbom_max_nesting_depth,
        max_components=s.sbom_max_components, max_dependencies=s.sbom_max_relationships,
        max_reference_bytes=s.sbom_max_identifier_bytes, max_lines=s.sbom_max_lines,
        max_line_chars=s.sbom_max_line_chars, max_parse_seconds=float(s.sbom_parse_timeout_seconds),
    )


# ---------------------------------------------------------------- line limits

# Every boundary str.splitlines() honours; "\r\n" counts once.
_LINE_BREAKS = ("\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")


def count_lines(text: str) -> int:
    """len(text.splitlines()), computed with C-speed counts and no allocation."""
    if not text:
        return 0
    breaks = sum(text.count(ch) for ch in _LINE_BREAKS) - text.count("\r\n")
    return breaks + (0 if text[-1] in _LINE_BREAKS else 1)


def check_line_count(text: str, limits: ParserLimits) -> None:
    if count_lines(text) > limits.max_lines:
        raise LimitExceeded("too_many_lines", f"the document has more than {limits.max_lines} lines")


def check_line_lengths(lines: list[str], limits: ParserLimits) -> None:
    longest = max(map(len, lines), default=0)
    if longest > limits.max_line_chars:
        raise LimitExceeded("line_too_long", f"a line is longer than {limits.max_line_chars} characters")


# ---------------------------------------------------------------- wall-clock budget

_CHECK_EVERY = 512      # clock reads are amortised over this many check() calls


class ParseDeadline:
    """Cooperative wall-clock budget for one parse.

    Parser loops call `check()` once per unit of work (line, element, field);
    every `_CHECK_EVERY` calls it reads the monotonic clock and raises
    ParseBudgetExceeded once the budget is spent, which unwinds the parse:
    the work genuinely stops (no thread is left running in the background).
    Work inside a single C call (json.loads of an already size-capped
    document) cannot be interrupted; it is bounded by the size limits.
    """

    __slots__ = ("seconds", "_clock", "_expires", "_countdown")

    def __init__(self, seconds: float | None, clock: Callable[[], float] | None = None) -> None:
        self.seconds = seconds
        self._clock = clock if clock is not None else time.monotonic
        self._expires = None if seconds is None else self._clock() + seconds
        self._countdown = _CHECK_EVERY

    @classmethod
    def unlimited(cls) -> ParseDeadline:
        return cls(None)

    def check(self) -> None:
        self._countdown -= 1
        if self._countdown > 0:
            return
        self._countdown = _CHECK_EVERY
        self.check_now()

    def check_now(self) -> None:
        if self._expires is not None and self._clock() > self._expires:
            raise ParseBudgetExceeded("parse_time_exceeded",
                                      f"the document could not be processed within {self.seconds:g} seconds")

# Column sizes of the sbom_* tables (characters), see app/models/sbom.py.
FIELD_MAX_CHARS = {
    "document_name": 500,
    "document_serial_number": 255,
    "document_namespace": 2000,
    "specification_version": 20,
    "name": 500,
    "version": 200,
    "group": 500,
    "component_type": 40,
    "purl": 2000,
    "cpe": 1000,
    "supplier": 500,
    "publisher": 500,
    "relationship_type": 64,
}
