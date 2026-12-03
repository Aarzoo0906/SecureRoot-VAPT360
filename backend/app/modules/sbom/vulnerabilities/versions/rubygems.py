"""RubyGems versions: the ordering of Ruby's Gem::Version (rubygems/version.rb).

* Valid strings match Gem::Version's anchored pattern: digits first, then dot-separated alphanumeric
  segments, optionally a "-" pre-release suffix (normalised to ".pre." exactly as RubyGems does).
* Segments are the runs of digits and of letters ("1.0.0.rc1" -> 1, 0, 0, "rc", 1).
* Canonical segments drop trailing zeros of the numeric release part and of the pre-release part
  separately (1.0 == 1.0.0; 1.0.a == 1.a).
* Comparison is pairwise with 0 for missing segments; a string segment (pre-release) sorts BEFORE a number,
  strings compare as Ruby compares them (byte order), so 1.0.0.rc1 < 1.0.0 and 1.0.0.a < 1.0.0.b.
An empty string (which Ruby treats as "0") is rejected: it is not a stated version.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

from app.modules.sbom.vulnerabilities.versions.base import InvalidVersion, check_text

_PATTERN = re.compile(r"^[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")
_SEGMENT = re.compile(r"[0-9]+|[a-zA-Z]+")


def _canonical(segments: list[int | str]) -> tuple[int | str, ...]:
    first_string = next((i for i, s in enumerate(segments) if isinstance(s, str)), len(segments))
    numeric, strings = segments[:first_string], segments[first_string:]

    def strip(part: list[int | str]) -> list[int | str]:
        while part and part[-1] == 0:
            part = part[:-1]
        return part

    return tuple(strip(numeric) + strip(strings))


@total_ordering
@dataclass(frozen=True, eq=False)
class GemVersion:
    segments: tuple[int | str, ...]

    def _cmp(self, other: "GemVersion") -> int:
        a, b = self.segments, other.segments
        for i in range(max(len(a), len(b))):
            x = a[i] if i < len(a) else 0
            y = b[i] if i < len(b) else 0
            if x == y:
                continue
            if isinstance(x, str) and not isinstance(y, str):
                return -1
            if not isinstance(x, str) and isinstance(y, str):
                return 1
            return -1 if x < y else 1                       # both numbers or both strings
        return 0

    def __eq__(self, other: object) -> bool:
        return isinstance(other, GemVersion) and self._cmp(other) == 0

    def __hash__(self) -> int:
        return hash(self.segments)

    def __lt__(self, other: "GemVersion") -> bool:
        if not isinstance(other, GemVersion):
            return NotImplemented
        return self._cmp(other) < 0


@dataclass(frozen=True)
class _GemScheme:
    name: str = "rubygems"

    def parse(self, text: str) -> GemVersion:
        value = check_text(text, self.name)
        if not _PATTERN.match(value):
            raise InvalidVersion("rubygems: not a Gem::Version string")
        value = value.replace("-", ".pre.")
        segments: list[int | str] = [int(s) if s.isdigit() else s for s in _SEGMENT.findall(value)]
        return GemVersion(_canonical(segments))


RUBYGEMS = _GemScheme()
