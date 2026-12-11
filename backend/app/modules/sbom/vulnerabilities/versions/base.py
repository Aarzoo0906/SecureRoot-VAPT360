"""Common comparator contract."""
from __future__ import annotations

from typing import Any, Protocol

MAX_VERSION_LENGTH = 200          # = sbom_components.version


class InvalidVersion(ValueError):
    """The string is not a version of this scheme."""


class VersionScheme(Protocol):
    name: str

    def parse(self, text: str) -> Any:
        """A totally ordered value; raises InvalidVersion."""
        ...


def check_text(text: object, scheme: str) -> str:
    if not isinstance(text, str):
        raise InvalidVersion(f"{scheme}: not a string")
    value = text.strip()
    if not value or len(value) > MAX_VERSION_LENGTH or any(ord(c) < 0x20 or c.isspace() for c in value):
        raise InvalidVersion(f"{scheme}: empty, too long or contains whitespace/control characters")
    return value


def compare(scheme: VersionScheme, a: str, b: str) -> int:
    """-1, 0 or 1 under `scheme`; raises InvalidVersion."""
    x, y = scheme.parse(a), scheme.parse(b)
    return (x > y) - (x < y)
