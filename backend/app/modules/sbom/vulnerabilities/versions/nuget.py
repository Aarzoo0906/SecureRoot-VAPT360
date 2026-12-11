"""NuGet versions: the ordering of NuGet.Versioning (NuGetVersion / VersionComparer.Default).

* One to four numeric parts (Major[.Minor[.Patch[.Revision]]]); missing parts are 0, so
  1.0 == 1.0.0 == 1.0.0.0. Numeric parts are compared as integers (NuGet normalises "1.01" to 1.1).
* Optional pre-release after "-": dot-separated labels. A release sorts after its pre-releases; labels are
  compared pairwise, numeric labels numerically and before alphanumeric ones, alphanumeric labels
  CASE-INSENSITIVELY (NuGet's rule, unlike SemVer); fewer labels sort first when all shared labels agree.
* Build metadata after "+" is ignored for ordering.
Anything else (a leading "v", five parts, empty labels, wildcards, floating ranges) is rejected.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

from app.modules.sbom.vulnerabilities.versions.base import InvalidVersion, check_text

_PATTERN = re.compile(
    r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")
_MAX_PART_DIGITS = 9                     # NuGet parts are Int32


@total_ordering
@dataclass(frozen=True, eq=False)
class NuGetVersion:
    release: tuple[int, int, int, int]
    prerelease: tuple[int | str, ...]           # alphanumeric labels stored case-folded

    def __eq__(self, other: object) -> bool:
        return isinstance(other, NuGetVersion) and (self.release, self.prerelease) == (other.release, other.prerelease)

    def __hash__(self) -> int:
        return hash((self.release, self.prerelease))

    def __lt__(self, other: "NuGetVersion") -> bool:
        if not isinstance(other, NuGetVersion):
            return NotImplemented
        if self.release != other.release:
            return self.release < other.release
        if self.prerelease == other.prerelease:
            return False
        if not self.prerelease:
            return False
        if not other.prerelease:
            return True
        for a, b in zip(self.prerelease, other.prerelease):
            if a == b:
                continue
            if isinstance(a, int) and isinstance(b, int):
                return a < b
            if isinstance(a, int):
                return True
            if isinstance(b, int):
                return False
            return a < b
        return len(self.prerelease) < len(other.prerelease)


@dataclass(frozen=True)
class _NuGetScheme:
    name: str = "nuget"

    def parse(self, text: str) -> NuGetVersion:
        value = check_text(text, self.name)
        match = _PATTERN.match(value)
        if match is None:
            raise InvalidVersion("nuget: not a NuGet version")
        parts = [match.group(i) for i in range(1, 5)]
        if any(p is not None and len(p.lstrip("0")) > _MAX_PART_DIGITS for p in parts):
            raise InvalidVersion("nuget: version part out of range")
        release = tuple(int(p) if p is not None else 0 for p in parts)
        pre = match.group(5)
        labels = tuple(int(p) if p.isdigit() else p.casefold() for p in pre.split(".")) if pre else ()
        return NuGetVersion(release, labels)  # type: ignore[arg-type]


NUGET = _NuGetScheme()
