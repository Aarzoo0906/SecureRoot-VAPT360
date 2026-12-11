"""Value-level normalisation shared by all formats: text, timestamps, parties.

Untrusted documents can put any JSON type anywhere; `FieldReader` turns a
raw value into a clean string or None and records why when it cannot,
instead of raising halfway through a document.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

from app.modules.sbom.normalization.models import Party
from app.modules.sbom.validation.errors import IssueCollector, quote
from app.modules.sbom.validation.limits import FIELD_MAX_CHARS, ParseDeadline, ParserLimits


class FieldReader:
    def __init__(self, issues: IssueCollector, limits: ParserLimits, deadline: ParseDeadline | None = None) -> None:
        self.issues = issues
        self.limits = limits
        # Every mapper reads its fields through text(): checking the parse
        # budget there bounds all mapping loops without touching each one.
        self.deadline = deadline if deadline is not None else ParseDeadline.unlimited()

    def text(self, value: Any, path: str, *, field: str | None = None, required: bool = False) -> str | None:
        """A stripped string, or None. Numbers are accepted with a warning
        (e.g. a version written as 1.2); other types are errors."""
        self.deadline.check()
        if value is None:
            if required:
                self.issues.error("missing_field", f"required value {path.rsplit('/', 1)[-1]!r} is missing", path)
            return None
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            self.issues.error("wrong_type", f"expected a string, found {type(value).__name__}", path)
            return None
        if not isinstance(value, str):
            self.issues.warning("coerced_to_string", "a number was given where the specification expects a string", path)
            value = str(value)
        text = value.strip()
        if not text:
            if required:
                self.issues.error("missing_field", f"required value {path.rsplit('/', 1)[-1]!r} is empty", path)
            return None
        max_chars = FIELD_MAX_CHARS.get(field) if field else None
        if max_chars is not None and len(text) > max_chars:
            self.issues.error("field_too_long", f"value is longer than {max_chars} characters", path)
            return None
        limit = self.limits.max_text_field_bytes
        if len(text.encode("utf-8")) > limit:
            self.issues.error("field_too_long", f"value is larger than {limit} bytes", path)
            return None
        return text

    def reference(self, value: Any, path: str, *, required: bool = False) -> str | None:
        """A source identifier (bom-ref, SPDXID, dependency endpoint): kept
        exactly (only surrounding whitespace removed), bounded in bytes."""
        ref = self.text(value, path, required=required)
        if ref is None:
            return None
        if len(ref.encode("utf-8")) > self.limits.max_reference_bytes:
            self.issues.error("reference_too_long", f"reference is longer than {self.limits.max_reference_bytes} bytes", path)
            return None
        return ref

    def integer(self, value: Any, path: str, *, minimum: int | None = None) -> int | None:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            if isinstance(value, str) and value.strip().isdigit() and len(value.strip()) < 10:
                self.issues.warning("coerced_to_integer", "a string was given where an integer is expected", path)
                value = int(value.strip())
            else:
                self.issues.warning("wrong_type", "expected an integer; value ignored", path)
                return None
        if minimum is not None and value < minimum:
            self.issues.warning("out_of_range", f"expected an integer >= {minimum}; value ignored", path)
            return None
        if value > 2**31 - 1:
            self.issues.warning("out_of_range", "integer too large; value ignored", path)
            return None
        return value

    def as_list(self, value: Any, path: str) -> list[Any]:
        if value is None:
            return []
        if not isinstance(value, list):
            self.issues.error("wrong_type", f"expected a list, found {type(value).__name__}", path)
            return []
        return value

    def as_dict(self, value: Any, path: str) -> dict[str, Any]:
        if value is None:
            return {}
        if not isinstance(value, dict):
            self.issues.error("wrong_type", f"expected an object, found {type(value).__name__}", path)
            return {}
        return value

    def json_size_ok(self, value: Any, limit: int, path: str, what: str) -> bool:
        size = len(json.dumps(value, ensure_ascii=False, default=str).encode("utf-8"))
        if size > limit:
            self.issues.error("metadata_too_large", f"{what} is larger than {limit} bytes", path)
            return False
        return True


def parse_timestamp(value: str | None, path: str, issues: IssueCollector) -> datetime | None:
    """ISO 8601 date-time with an explicit offset (both formats require one).
    A value without a time zone is not guessed: it is reported and left out."""
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        issues.warning("invalid_timestamp", "not an ISO 8601 date-time; kept only as text", path)
        return None
    if parsed.tzinfo is None:
        issues.warning("timestamp_without_timezone", "date-time has no time zone; kept only as text", path)
        return None
    return parsed


# Only the kind prefix is matched with a regex (anchored, linear). The rest
# used to be `\s*(.*?)\s*(?:\(([^()]*)\))?\s*$` (re.S), which backtracks
# cubically on a long run of inner whitespace ("Person: x<10 000 spaces>y"
# took minutes); it is now split by hand with the same result.
_ACTOR_KIND = re.compile(r"(Person|Organization|Tool)\s*:")
_ACTOR_KINDS = {"Person": "person", "Organization": "organization", "Tool": "tool"}
SPDX_SPECIAL = frozenset({"NOASSERTION", "NONE"})


def parse_spdx_actor(value: str) -> tuple[str | None, str | None, str | None]:
    """'Person: Jane (jane@example.org)' -> ('person', 'Jane', 'jane@example.org').
    Anything else -> (None, None, None); the caller keeps the original text.

    Linear time. Same result as the former regex: the e-mail is a trailing
    parenthesised group without inner parentheses (its "(" is therefore the
    last one), the name is everything before it; both stripped."""
    match = _ACTOR_KIND.match(value)
    if not match:
        return None, None, None
    kind = _ACTOR_KINDS[match.group(1)]
    rest = value[match.end():].strip()
    email = None
    if rest.endswith(")"):
        opening = rest.rfind("(")
        if opening != -1 and ")" not in rest[opening + 1:-1]:
            email = rest[opening + 1:-1]
            rest = rest[:opening]
    name = rest.strip() or None
    email = (email or "").strip() or None
    return kind, name, email


def party_from_spdx(value: str) -> Party | None:
    kind, name, email = parse_spdx_actor(value)
    if kind in ("person", "organization") and (name or email):
        return Party(name=name, email=email, kind=kind)  # type: ignore[arg-type]
    return None


def json_pointer(*parts: object) -> str:
    def esc(part: object) -> str:
        return str(part).replace("~", "~0").replace("/", "~1")
    return "/" + "/".join(esc(p) for p in parts)


__all__ = ["SPDX_SPECIAL", "FieldReader", "json_pointer", "parse_spdx_actor", "parse_timestamp", "party_from_spdx", "quote"]
