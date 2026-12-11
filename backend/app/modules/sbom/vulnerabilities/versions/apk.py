"""Alpine package versions: the ordering of apk-tools (src/version.c). Phase 3.

Format: `number(.number)*[letter](_suffix[number])*[~hash][-r<revision>]`, e.g. "3.0.12-r1", "1.36.1_p20230101-r0".
* The first number compares numerically. A later number compares numerically unless either side starts with "0", in
  which case both compare as strings (apk's "fractional" rule: 1.01 < 1.1).
* A shorter number list is older when the shared numbers are equal (1.0 < 1.0.1).
* An optional single lowercase letter follows (no letter < "a" < ... < "z").
* Suffixes order: _alpha < _beta < _pre < _rc < (no suffix) < _cvs < _svn < _git < _hg < _p, each with an optional
  number; lists compare pairwise, a missing suffix counting as "no suffix".
* "~<hex>" (commit hash) is ignored for ordering; "-r<n>" is the package revision (missing = 0).
Used for the OSV ecosystem "Alpine:v<major>.<minor>" (ECOSYSTEM ranges).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

from app.modules.sbom.vulnerabilities.versions.base import InvalidVersion, check_text

_SUFFIXES = {"alpha": 0, "beta": 1, "pre": 2, "rc": 3, "cvs": 5, "svn": 6, "git": 7, "hg": 8, "p": 9}
_NO_SUFFIX = (4, 0)
_PATTERN = re.compile(r"^(?P<nums>[0-9]+(?:\.[0-9]+)*)(?P<letter>[a-z])?"
                      r"(?P<suffixes>(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*)"
                      r"(?:~[0-9a-f]+)?(?:-r(?P<rev>[0-9]+))?$")
_SUFFIX = re.compile(r"_(alpha|beta|pre|rc|cvs|svn|git|hg|p)([0-9]*)")


def _cmp_numbers(a: tuple[str, ...], b: tuple[str, ...]) -> int:
    for k in range(min(len(a), len(b))):
        x, y = a[k], b[k]
        if k > 0 and (x.startswith("0") or y.startswith("0")):
            c = (x > y) - (x < y)
        else:
            c = (int(x) > int(y)) - (int(x) < int(y))
        if c:
            return c
    return (len(a) > len(b)) - (len(a) < len(b))


@total_ordering
@dataclass(frozen=True, eq=False)
class ApkVersion:
    numbers: tuple[str, ...]
    letter: str
    suffixes: tuple[tuple[int, int], ...]
    revision: int

    def _cmp(self, other: "ApkVersion") -> int:
        c = _cmp_numbers(self.numbers, other.numbers)
        if c:
            return c
        if self.letter != other.letter:
            return -1 if self.letter < other.letter else 1
        for k in range(max(len(self.suffixes), len(other.suffixes))):
            x = self.suffixes[k] if k < len(self.suffixes) else _NO_SUFFIX
            y = other.suffixes[k] if k < len(other.suffixes) else _NO_SUFFIX
            if x != y:
                return -1 if x < y else 1
        return (self.revision > other.revision) - (self.revision < other.revision)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ApkVersion) and self._cmp(other) == 0

    def __hash__(self) -> int:
        return hash(self.revision)

    def __lt__(self, other: "ApkVersion") -> bool:
        if not isinstance(other, ApkVersion):
            return NotImplemented
        return self._cmp(other) < 0


@dataclass(frozen=True)
class _ApkScheme:
    name: str = "apk"

    def parse(self, text: str) -> ApkVersion:
        value = check_text(text, self.name)
        m = _PATTERN.match(value)
        if not m:
            raise InvalidVersion("apk: not an Alpine package version")
        numbers = tuple(m.group("nums").split("."))
        if any(len(n) > 18 for n in numbers):
            raise InvalidVersion("apk: number too long")
        suffixes = tuple((_SUFFIXES[s], int(n) if n else 0) for s, n in _SUFFIX.findall(m.group("suffixes") or ""))
        return ApkVersion(numbers, m.group("letter") or "", suffixes, int(m.group("rev") or 0))


APK = _ApkScheme()
