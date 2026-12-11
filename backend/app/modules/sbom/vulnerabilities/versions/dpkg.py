"""Debian package versions: the ordering of dpkg (lib/dpkg/version.c, Debian Policy 5.6.12). Phase 3.

* `[epoch:]upstream_version[-debian_revision]`: the epoch is an unsigned integer (default 0); the revision is
  everything after the LAST hyphen (absent -> empty, which compares equal to "0").
* Each part is compared with `verrevcmp`: alternate a non-digit run (compared character by character with the
  weight "~" < end-of-part < letters < everything else) and a digit run (compared numerically).
* Allowed characters (Policy): upstream alphanumerics and ". + ~ -" (hyphen only when a revision exists); revision
  alphanumerics and ". + ~". Upstream should start with a digit; dpkg only warns, so a leading letter is accepted.
Used for the OSV ecosystems "Debian:*" and "Ubuntu:*" (ECOSYSTEM ranges).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

from app.modules.sbom.vulnerabilities.versions.base import InvalidVersion, check_text

_EPOCH = re.compile(r"^[0-9]+$")
_UPSTREAM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~-]*$")
_UPSTREAM_NO_HYPHEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~]*$")
_REVISION = re.compile(r"^[A-Za-z0-9.+~]+$")


def _order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isascii() and c.isalpha():
        return ord(c)
    return ord(c) + 256


def verrevcmp(a: str, b: str) -> int:
    """dpkg's comparison of one version part; -1, 0 or 1."""
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) else 0
            bc = _order(b[j]) if j < len(b) else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = (a[i] > b[j]) - (a[i] < b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


@total_ordering
@dataclass(frozen=True, eq=False)
class DebianVersion:
    epoch: int
    upstream: str
    revision: str

    def _cmp(self, other: "DebianVersion") -> int:
        if self.epoch != other.epoch:
            return -1 if self.epoch < other.epoch else 1
        return verrevcmp(self.upstream, other.upstream) or verrevcmp(self.revision, other.revision)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, DebianVersion) and self._cmp(other) == 0

    def __hash__(self) -> int:  # equal versions may differ textually ("1.0" vs "0:1.0"); hash the epoch only
        return hash(self.epoch)

    def __lt__(self, other: "DebianVersion") -> bool:
        if not isinstance(other, DebianVersion):
            return NotImplemented
        return self._cmp(other) < 0


@dataclass(frozen=True)
class _DpkgScheme:
    name: str = "dpkg"

    def parse(self, text: str) -> DebianVersion:
        value = check_text(text, self.name)
        epoch = 0
        if ":" in value:
            epoch_text, _, value = value.partition(":")
            if not _EPOCH.match(epoch_text) or len(epoch_text) > 9:
                raise InvalidVersion("dpkg: epoch must be an unsigned integer")
            epoch = int(epoch_text)
        if "-" in value:
            upstream, _, revision = value.rpartition("-")
            if not revision or not _REVISION.match(revision) or not _UPSTREAM.match(upstream or "-"):
                raise InvalidVersion("dpkg: invalid upstream version or revision")
        else:
            upstream, revision = value, ""
            if not _UPSTREAM_NO_HYPHEN.match(upstream):
                raise InvalidVersion("dpkg: invalid upstream version")
        if not upstream:
            raise InvalidVersion("dpkg: empty upstream version")
        return DebianVersion(epoch, upstream, revision)


DPKG = _DpkgScheme()
