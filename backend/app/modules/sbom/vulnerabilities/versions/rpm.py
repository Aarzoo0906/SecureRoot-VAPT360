"""RPM package versions: the ordering of rpm's `rpmvercmp` (rpmio/rpmvercmp.c, rpm >= 4.15). Phase 3.

* `[epoch:]version[-release]`: the epoch is an unsigned integer (default 0); the release is everything after the
  LAST hyphen. A missing release sorts before any release (total order for ranges; rpm itself skips the release
  comparison when one side has none, which only matters for dependency resolution, not for advisories).
* `rpmvercmp`: separators (anything but ASCII alphanumerics, "~" and "^") are skipped; "~" sorts before everything,
  including the end; "^" sorts after the end but before anything else; then a numeric segment (leading zeros ignored,
  longer is greater) or an alphabetic segment (byte order) is compared; a numeric segment is newer than an alphabetic
  one; when all compared segments are equal, the string with characters left is newer.
Used for the OSV ecosystems "Rocky Linux:*" and "AlmaLinux:*" (ECOSYSTEM ranges).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

from app.modules.sbom.vulnerabilities.versions.base import InvalidVersion, check_text

_EPOCH = re.compile(r"^[0-9]+$")
_PART = re.compile(r"^[A-Za-z0-9._+~^]+$")


def _alnum(c: str) -> bool:
    return c.isascii() and c.isalnum()


def rpmvercmp(a: str, b: str) -> int:
    """rpm's comparison of a version or release string; -1, 0 or 1."""
    if a == b:
        return 0
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not _alnum(a[i]) and a[i] not in "~^":
            i += 1
        while j < len(b) and not _alnum(b[j]) and b[j] not in "~^":
            j += 1
        a_tilde, b_tilde = i < len(a) and a[i] == "~", j < len(b) and b[j] == "~"
        if a_tilde or b_tilde:
            if not a_tilde:
                return 1
            if not b_tilde:
                return -1
            i += 1
            j += 1
            continue
        a_caret, b_caret = i < len(a) and a[i] == "^", j < len(b) and b[j] == "^"
        if a_caret or b_caret:
            if i >= len(a):
                return -1
            if j >= len(b):
                return 1
            if not a_caret:
                return 1
            if not b_caret:
                return -1
            i += 1
            j += 1
            continue
        if i >= len(a) or j >= len(b):
            break
        si, sj = i, j
        if a[i].isdigit():
            while i < len(a) and a[i].isdigit():
                i += 1
            while j < len(b) and b[j].isdigit():
                j += 1
            numeric = True
        else:
            while i < len(a) and a[i].isascii() and a[i].isalpha():
                i += 1
            while j < len(b) and b[j].isascii() and b[j].isalpha():
                j += 1
            numeric = False
        seg_a, seg_b = a[si:i], b[sj:j]
        if not seg_b:                                    # segments of different types
            return 1 if numeric else -1
        if numeric:
            seg_a, seg_b = seg_a.lstrip("0"), seg_b.lstrip("0")
            if len(seg_a) != len(seg_b):
                return 1 if len(seg_a) > len(seg_b) else -1
        if seg_a != seg_b:
            return 1 if seg_a > seg_b else -1
    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


@total_ordering
@dataclass(frozen=True, eq=False)
class RpmVersion:
    epoch: int
    version: str
    release: str | None

    def _cmp(self, other: "RpmVersion") -> int:
        if self.epoch != other.epoch:
            return -1 if self.epoch < other.epoch else 1
        c = rpmvercmp(self.version, other.version)
        if c:
            return c
        if self.release is None or other.release is None:
            return (self.release is not None) - (other.release is not None)
        return rpmvercmp(self.release, other.release)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, RpmVersion) and self._cmp(other) == 0

    def __hash__(self) -> int:
        return hash(self.epoch)

    def __lt__(self, other: "RpmVersion") -> bool:
        if not isinstance(other, RpmVersion):
            return NotImplemented
        return self._cmp(other) < 0


@dataclass(frozen=True)
class _RpmScheme:
    name: str = "rpm"

    def parse(self, text: str) -> RpmVersion:
        value = check_text(text, self.name)
        epoch = 0
        if ":" in value:
            epoch_text, _, value = value.partition(":")
            if not _EPOCH.match(epoch_text) or len(epoch_text) > 9:
                raise InvalidVersion("rpm: epoch must be an unsigned integer")
            epoch = int(epoch_text)
        version, sep, release = value.rpartition("-")
        if not sep:
            version, release = value, None
        if not version or not _PART.match(version) or (release is not None and (not release or not _PART.match(release))):
            raise InvalidVersion("rpm: invalid version or release")
        if not any(_alnum(c) for c in version):
            raise InvalidVersion("rpm: version has no alphanumeric character")
        return RpmVersion(epoch, version, release)


RPM = _RpmScheme()
