"""Maven version ordering: the Maven 3 `ComparableVersion` algorithm.

The version is lower-cased and split into items at "." and "-" and at every
transition between digits and letters. "-" (and a digit/letter transition)
opens a nested list. Items are integers, qualifier strings or lists; trailing
"null" items (0, "", "final", "ga", "release") are removed from each list.

Qualifier order: alpha < beta < milestone < rc (= cr) < snapshot
< "" (= ga = final = release) < sp < any other qualifier (those compare
alphabetically). "a1", "b1", "m1" mean alpha-1, beta-1, milestone-1.

Only letters, digits, "." and "-" are accepted. Characters that Maven
versions handle inconsistently across releases ("_", "+", "~", ...) are
rejected rather than guessed, so such versions never yield a confirmed match.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

from app.modules.sbom.vulnerabilities.versions.base import InvalidVersion, check_text

_ALLOWED = re.compile(r"^[0-9A-Za-z.\-]+$")
_QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"]
_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_RELEASE_INDEX = str(_QUALIFIERS.index(""))


def _comparable_qualifier(q: str) -> str:
    return str(_QUALIFIERS.index(q)) if q in _QUALIFIERS else f"{len(_QUALIFIERS)}-{q}"


class _Int:
    __slots__ = ("value",)

    def __init__(self, value: int) -> None:
        self.value = value

    def is_null(self) -> bool:
        return self.value == 0

    def compare(self, other) -> int:
        if other is None:
            return 0 if self.value == 0 else 1
        if isinstance(other, _Int):
            return (self.value > other.value) - (self.value < other.value)
        return 1                          # int > string, int > list


class _Str:
    __slots__ = ("value",)

    def __init__(self, value: str, followed_by_digit: bool) -> None:
        if followed_by_digit and len(value) == 1:
            value = {"a": "alpha", "b": "beta", "m": "milestone"}.get(value, value)
        self.value = _ALIASES.get(value, value)

    def is_null(self) -> bool:
        return _comparable_qualifier(self.value) == _RELEASE_INDEX

    def compare(self, other) -> int:
        mine = _comparable_qualifier(self.value)
        if other is None:
            return (mine > _RELEASE_INDEX) - (mine < _RELEASE_INDEX)
        if isinstance(other, _Int):
            return -1
        if isinstance(other, _Str):
            theirs = _comparable_qualifier(other.value)
            return (mine > theirs) - (mine < theirs)
        return -1                         # string < list


class _List(list):
    def is_null(self) -> bool:
        return len(self) == 0

    def normalize(self) -> None:
        for i in range(len(self) - 1, -1, -1):
            item = self[i]
            if item.is_null():
                del self[i]
            elif not isinstance(item, _List):
                break

    def compare(self, other) -> int:
        if other is None:
            return 0 if not self else self[0].compare(None)
        if isinstance(other, _Int):
            return -1
        if isinstance(other, _Str):
            return 1
        for i in range(max(len(self), len(other))):
            left = self[i] if i < len(self) else None
            right = other[i] if i < len(other) else None
            if left is None:
                result = 0 if right is None else -right.compare(None)
            else:
                result = left.compare(right)
            if result:
                return result
        return 0


def _item(is_digit: bool, text: str):
    return _Int(int(text)) if is_digit else _Str(text, False)


def _parse_items(version: str) -> _List:
    items = _List()
    current = items
    stack = [current]
    is_digit = False
    start = 0
    for i, c in enumerate(version):
        if c == ".":
            current.append(_Int(0) if i == start else _item(is_digit, version[start:i]))
            start = i + 1
        elif c == "-":
            current.append(_Int(0) if i == start else _item(is_digit, version[start:i]))
            start = i + 1
            nested = _List()
            current.append(nested)
            current = nested
            stack.append(current)
        elif c.isdigit():
            if not is_digit and i > start:
                current.append(_Str(version[start:i], True))
                start = i
                nested = _List()
                current.append(nested)
                current = nested
                stack.append(current)
            is_digit = True
        else:
            if is_digit and i > start:
                current.append(_item(True, version[start:i]))
                start = i
                nested = _List()
                current.append(nested)
                current = nested
                stack.append(current)
            is_digit = False
    if len(version) > start:
        current.append(_item(is_digit, version[start:]))
    while stack:
        stack.pop().normalize()
    return items


@total_ordering
@dataclass(frozen=True, eq=False)
class MavenVersion:
    original: str
    items: _List

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MavenVersion):
            return NotImplemented
        return self.items.compare(other.items) == 0

    def __hash__(self) -> int:
        return hash(self.canonical())

    def __lt__(self, other: "MavenVersion") -> bool:
        if not isinstance(other, MavenVersion):
            return NotImplemented
        return self.items.compare(other.items) < 0

    def canonical(self) -> str:
        def render(lst: _List) -> str:
            out = []
            for idx, it in enumerate(lst):
                sep = ("-" if isinstance(it, _List) else ".") if idx else ""
                out.append(sep + (render(it) if isinstance(it, _List) else str(it.value)))
            return "".join(out)
        return render(self.items)


@dataclass(frozen=True)
class _MavenScheme:
    name: str = "maven"

    def parse(self, text: str) -> MavenVersion:
        value = check_text(text, self.name)
        if not _ALLOWED.match(value) or not any(c.isalnum() for c in value):
            raise InvalidVersion("maven: only letters, digits, '.' and '-' are supported")
        return MavenVersion(value, _parse_items(value.lower()))


MAVEN = _MavenScheme()
