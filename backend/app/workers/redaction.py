"""Secret redaction applied to anything that leaves the worker: process
output, error details, audit metadata.

Two layers: key-based (any mapping key that looks like a credential is
replaced wholesale) and pattern-based (well-known token shapes and
`key=value` / `Authorization:` forms inside free text). Extra literal
values (e.g. the worker's own environment secrets) can be registered so
they are scrubbed wherever they appear.
"""
import re
from typing import Any

from app.schemas.asset import SECRET_KEY_MARKERS

REDACTED = "[REDACTED]"

_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"AKIA[0-9A-Z]{16}"),                                   # AWS access key id
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._\-+/=]{8,}"),     # HTTP auth values
    re.compile(r"(?i)(authorization|x-api-key|cookie)\s*[:=]\s*\S+"),  # header lines
    re.compile(r"(?i)\b(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential)s?\s*[=:]\s*\S+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,})\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}"),                      # Anthropic API keys (2026-12-11)
    re.compile(r"://[^/\s:@]+:[^/\s@]+@"),                            # user:pass@ in URLs
)

_extra_literals: list[str] = []


def register_secret(value: str | None) -> None:
    """Scrub this literal wherever it appears (minimum 8 characters)."""
    if value and len(value) >= 8 and value not in _extra_literals:
        _extra_literals.append(value)


def clear_registered_secrets() -> None:
    _extra_literals.clear()


def redact_text(text: str | None) -> str | None:
    if text is None:
        return None
    for literal in _extra_literals:
        text = text.replace(literal, REDACTED)
    for pattern in _PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text


def is_secret_key(key: str) -> bool:
    lowered = key.lower()
    return any(marker in lowered for marker in SECRET_KEY_MARKERS)


def redact_mapping(values: dict[str, Any]) -> dict[str, Any]:
    """Flat, scalar-only, secret-free copy suitable for JSONB storage."""
    out: dict[str, Any] = {}
    for key, value in values.items():
        key = str(key)[:64]
        if is_secret_key(key):
            out[key] = REDACTED
        elif isinstance(value, str):
            out[key] = redact_text(value)[:500]
        elif isinstance(value, (int, float, bool)) or value is None:
            out[key] = value
        else:
            out[key] = redact_text(str(value))[:500]
    return out
