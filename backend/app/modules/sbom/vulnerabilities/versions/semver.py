"""SemVer 2.0.0 (semver.org) precedence.

* major.minor.patch are required, without leading zeros.
* Pre-release identifiers: numeric identifiers compare numerically and sort
  before alphanumeric ones; alphanumeric identifiers compare in ASCII order
  (as the SemVer specification defines); a version with a pre-release sorts
  before the same version without one.
* Build metadata is ignored for precedence (1.0.0+a == 1.0.0+b).

`NPM` accepts what node-semver accepts in strict mode: one leading "v" or
"=". `SEMVER` (OSV "SEMVER" ranges) accepts one leading "v". Partial
versions ("1.2"), ranges and wildcards ("1.x", "*") are rejected: they are
not versions.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

from app.modules.sbom.vulnerabilities.versions.base import InvalidVersion, check_text

_SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


@total_ordering
@dataclass(frozen=True, eq=False)
class SemVer:
    major: int
    minor: int
    patch: int
    prerelease: tuple[int | str, ...]
    build: tuple[str, ...]

    def _key(self) -> tuple:
        return (self.major, self.minor, self.patch)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._key() == other._key() and self.prerelease == other.prerelease

    def __hash__(self) -> int:
        return hash((self._key(), self.prerelease))

    def __lt__(self, other: "SemVer") -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        if self._key() != other._key():
            return self._key() < other._key()
        if self.prerelease == other.prerelease:
            return False
        if not self.prerelease:          # release > pre-release
            return False
        if not other.prerelease:
            return True
        for a, b in zip(self.prerelease, other.prerelease):
            if a == b:
                continue
            if isinstance(a, int) and isinstance(b, int):
                return a < b
            if isinstance(a, int):        # numeric < alphanumeric
                return True
            if isinstance(b, int):
                return False
            return a < b                  # ASCII order of identifiers (SemVer 11.4.2)
        return len(self.prerelease) < len(other.prerelease)


def parse_semver(text: str, *, prefixes: str = "v", scheme: str = "semver") -> SemVer:
    value = check_text(text, scheme)
    if value[0] in prefixes:
        value = value[1:]
    match = _SEMVER.match(value)
    if match is None:
        raise InvalidVersion(f"{scheme}: not a SemVer 2.0 version")
    pre = match.group(4)
    prerelease = tuple(int(p) if p.isdigit() else p for p in pre.split(".")) if pre else ()
    build = tuple(match.group(5).split(".")) if match.group(5) else ()
    return SemVer(int(match.group(1)), int(match.group(2)), int(match.group(3)), prerelease, build)


@dataclass(frozen=True)
class _SemVerScheme:
    name: str
    prefixes: str

    def parse(self, text: str) -> SemVer:
        return parse_semver(text, prefixes=self.prefixes, scheme=self.name)


NPM = _SemVerScheme("npm-semver", "v=")
SEMVER = _SemVerScheme("semver", "v")
# crates.io (Cargo): strict SemVer 2.0 as the `semver` crate parses it; no "v" prefix is accepted.
CARGO = _SemVerScheme("cargo-semver", "")
