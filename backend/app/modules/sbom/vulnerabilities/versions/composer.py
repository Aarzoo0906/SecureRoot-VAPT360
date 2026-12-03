"""Composer (Packagist) versions: Composer's VersionParser::normalize() followed by its version_compare order.

Accepted (case-insensitive, an optional leading "v"):
  1 to 4 numeric parts, then an optional stability modifier and an optional "dev" suffix, exactly as
  Composer's modifier pattern  [._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?\\d+)*)?)?([.-]?dev)?
  Build metadata after "+" is stripped, as Composer does.
Normalised: numeric parts padded to four (1.2 == 1.2.0.0); a = alpha, b = beta, rc = RC, p/pl = patch.
Order: dev < alpha < beta < RC < stable < patch for the same numbers; the modifier's own numbers next
(RC1 < RC2; "RC" < "RC1"); a "-dev" suffix sorts before the same version without it.
Rejected: branch names ("dev-main", "1.x-dev"), date versions with more than four parts, wildcards and
constraints - they are not concrete versions, so a match on them is never CONFIRMED.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

from app.modules.sbom.vulnerabilities.versions.base import InvalidVersion, check_text

_PATTERN = re.compile(
    r"^v?(\d{1,9})(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?"
    r"(?:[._-]?(?:(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d+)*))?)?"
    r"([.-]?dev)?$", re.IGNORECASE)
_STABILITY = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "stable": 4, "patch": 5, "pl": 5, "p": 5}
_STABLE = 4


@total_ordering
@dataclass(frozen=True)
class ComposerVersion:
    key: tuple

    def __lt__(self, other: "ComposerVersion") -> bool:
        if not isinstance(other, ComposerVersion):
            return NotImplemented
        return self.key < other.key


@dataclass(frozen=True)
class _ComposerScheme:
    name: str = "composer"

    def parse(self, text: str) -> ComposerVersion:
        value = check_text(text, self.name)
        value = value.split("+", 1)[0] if "+" in value else value
        match = _PATTERN.match(value)
        if match is None:
            raise InvalidVersion("composer: not a concrete Composer version")
        numbers = tuple(int(match.group(i)) if match.group(i) is not None else 0 for i in range(1, 5))
        modifier, modifier_numbers, dev = match.group(5), match.group(6) or "", match.group(7)
        if modifier is None and modifier_numbers:
            raise InvalidVersion("composer: stray modifier number")
        rank = _STABILITY[modifier.lower()] if modifier else (_STABILITY["dev"] if dev else _STABLE)
        mod_nums = tuple(int(n) for n in re.findall(r"\d+", modifier_numbers))
        # A bare "-dev" IS the dev stability; a "-dev" after another modifier sorts just before that modifier.
        dev_order = 0 if (dev and modifier) else 1
        return ComposerVersion((numbers, rank, mod_nums, dev_order))


COMPOSER = _ComposerScheme()
