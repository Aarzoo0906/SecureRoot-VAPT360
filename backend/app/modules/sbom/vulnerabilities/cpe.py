"""CPE names (NISTIR 7695 naming, NISTIR 7696 name matching, simplified).

* CPE 2.3 formatted strings: "cpe:2.3:" + 11 attributes separated by
  unescaped ":" (part, vendor, product, version, update, edition, language,
  sw_edition, target_sw, target_hw, other). "\\" escapes the next character.
  A lone "*" is ANY, a lone "-" is NA (not applicable). An unescaped "*" or
  "?" inside a value is a wildcard PATTERN.
* CPE 2.2 URIs ("cpe:/a:vendor:product:version:update:edition:language")
  are converted through the defined URI mapping: percent-decoding, an empty
  component is ANY, "-" is NA, a packed edition ("~ed~swed~tsw~thw~oth")
  is unpacked, and "%01"/"%02" (wildcards) become PATTERN.

Matching (`compare_attribute`) is case-insensitive and three-valued:
MATCH, MISMATCH or UNDETERMINED. Wildcard PATTERNs are never expanded:
they are UNDETERMINED, as is a criteria value compared with an unspecified
(ANY) component value. Nothing here derives a CPE from a component name.
"""
from __future__ import annotations

import enum
import re
from dataclasses import dataclass, field
from urllib.parse import unquote_to_bytes

MAX_CPE_LENGTH = 1000                       # = sbom_components.cpe
ATTRIBUTES = ("part", "vendor", "product", "version", "update", "edition", "language",
              "sw_edition", "target_sw", "target_hw", "other")
_PLAIN = re.compile(r"^[A-Za-z0-9._\-]$")
_URI = re.compile(r"^cpe:/", re.I)


class CpeError(ValueError):
    """Not a CPE name this parser accepts."""


class Kind(str, enum.Enum):
    ANY = "any"
    NA = "na"
    VALUE = "value"
    PATTERN = "pattern"


@dataclass(frozen=True)
class AttrValue:
    kind: Kind
    value: str = ""                 # unescaped text for VALUE; the raw pattern for PATTERN

    def folded(self) -> str:
        return self.value.casefold()

    def __str__(self) -> str:
        return {Kind.ANY: "*", Kind.NA: "-"}.get(self.kind, self.value)


ANY = AttrValue(Kind.ANY)
NA = AttrValue(Kind.NA)


@dataclass(frozen=True)
class Cpe:
    part: AttrValue
    vendor: AttrValue
    product: AttrValue
    version: AttrValue
    update: AttrValue
    edition: AttrValue
    language: AttrValue
    sw_edition: AttrValue
    target_sw: AttrValue
    target_hw: AttrValue
    other: AttrValue
    original: str = field(compare=False)
    binding: str = field(compare=False, default="2.3")

    def attr(self, name: str) -> AttrValue:
        return getattr(self, name)

    def as_dict(self) -> dict[str, str]:
        return {a: str(self.attr(a)) for a in ATTRIBUTES}


def _fs_value(raw: str, position: str) -> AttrValue:
    if raw == "*":
        return ANY
    if raw == "-":
        return NA
    if raw == "":
        raise CpeError(f"empty {position}")
    out, pattern, i = [], False, 0
    while i < len(raw):
        c = raw[i]
        if c == "\\":
            if i + 1 >= len(raw):
                raise CpeError(f"dangling escape in {position}")
            out.append(raw[i + 1])
            i += 2
            continue
        if c in "*?":
            pattern = True
            out.append(c)
        elif not _PLAIN.match(c):
            raise CpeError(f"unescaped {c!r} in {position}")
        else:
            out.append(c)
        i += 1
    text = "".join(out)
    return AttrValue(Kind.PATTERN, raw) if pattern else AttrValue(Kind.VALUE, text)


def _split_fs(text: str) -> list[str]:
    parts, current, escaped = [], [], False
    for c in text:
        if escaped:
            current.append(c)
            escaped = False
        elif c == "\\":
            current.append(c)
            escaped = True
        elif c == ":":
            parts.append("".join(current))
            current = []
        else:
            current.append(c)
    parts.append("".join(current))
    return parts


def parse_cpe23(text: str) -> Cpe:
    fields = _split_fs(text)
    if len(fields) != 13 or fields[0].lower() != "cpe" or fields[1] != "2.3":
        raise CpeError("a CPE 2.3 formatted string has 'cpe:2.3:' and 11 attributes")
    values = [_fs_value(f, ATTRIBUTES[i]) for i, f in enumerate(fields[2:])]
    _check_part(values[0])
    return Cpe(*values, original=text, binding="2.3")


def _uri_value(raw: str, position: str) -> AttrValue:
    if raw == "":
        return ANY
    if raw == "-":
        return NA
    if "%01" in raw.lower() or "%02" in raw.lower():
        return AttrValue(Kind.PATTERN, raw)
    try:
        text = unquote_to_bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        raise CpeError(f"{position} is not valid UTF-8") from None
    if not text or any(ord(c) < 0x21 or ord(c) == 0x7F for c in text):
        raise CpeError(f"invalid characters in {position}")
    return AttrValue(Kind.VALUE, text)


def parse_cpe22(text: str) -> Cpe:
    """CPE 2.2 URI -> the same structure (URI binding of NISTIR 7695 section 6.1)."""
    body = text[5:]
    comps = body.split(":")
    if not comps or len(comps) > 7 or comps[0] == "":
        raise CpeError("a CPE 2.2 URI has 1 to 7 components after 'cpe:/' and a part")
    comps += [""] * (7 - len(comps))
    part, vendor, product, version, update, edition, language = comps
    values = {"part": _uri_value(part, "part"), "vendor": _uri_value(vendor, "vendor"),
              "product": _uri_value(product, "product"), "version": _uri_value(version, "version"),
              "update": _uri_value(update, "update"), "language": _uri_value(language, "language")}
    if edition.startswith("~"):
        packed = edition[1:].split("~")
        if len(packed) != 5:
            raise CpeError("a packed edition has five '~'-separated fields")
        for name, raw in zip(("edition", "sw_edition", "target_sw", "target_hw", "other"), packed):
            values[name] = _uri_value(raw, name)
    else:
        values["edition"] = _uri_value(edition, "edition")
        for name in ("sw_edition", "target_sw", "target_hw", "other"):
            values[name] = ANY
    _check_part(values["part"])
    return Cpe(**{a: values[a] for a in ATTRIBUTES}, original=text, binding="2.2")


def _check_part(part: AttrValue) -> None:
    if part.kind is Kind.VALUE and part.folded() not in ("a", "o", "h"):
        raise CpeError("part must be a, o or h")
    if part.kind in (Kind.NA, Kind.PATTERN):
        raise CpeError("part must be a, o, h or ANY")


def parse_cpe(text: object) -> Cpe:
    if not isinstance(text, str):
        raise CpeError("not a string")
    value = text.strip()
    if not value or len(value) > MAX_CPE_LENGTH or any(c.isspace() for c in value):
        raise CpeError("empty, too long or contains whitespace")
    if value.lower().startswith("cpe:2.3:"):
        return parse_cpe23(value)
    if _URI.match(value):
        return parse_cpe22(value)
    raise CpeError("neither a CPE 2.3 formatted string nor a CPE 2.2 URI")


def lenient_identity(text: object) -> tuple[str, str, str] | None:
    """RW-16: (part, vendor, product), folded, of a CPE 2.3 formatted string that parse_cpe REFUSES (e.g. wrong field
    count or an invalid later attribute), when those three leading attributes are literal and valid on their own.
    Only identifies; it never evaluates a version. Anything else -> None."""
    if not isinstance(text, str):
        return None
    value = text.strip()
    if not value or len(value) > MAX_CPE_LENGTH or any(c.isspace() for c in value) or not value.lower().startswith("cpe:2.3:"):
        return None
    fields = _split_fs(value)
    if len(fields) < 5:
        return None
    try:
        part, vendor, product = (_fs_value(fields[2 + i], ATTRIBUTES[i]) for i in range(3))
        _check_part(part)
    except CpeError:
        return None
    if any(v.kind is not Kind.VALUE for v in (part, vendor, product)):
        return None
    return part.folded(), vendor.folded(), product.folded()


class Comparison(str, enum.Enum):
    MATCH = "match"
    MISMATCH = "mismatch"
    UNDETERMINED = "undetermined"


def compare_attribute(criteria: AttrValue, component: AttrValue) -> Comparison:
    """Does the component's value satisfy the criteria's value for one attribute?"""
    if criteria.kind is Kind.ANY:
        return Comparison.MATCH
    if criteria.kind is Kind.PATTERN or component.kind is Kind.PATTERN:
        return Comparison.UNDETERMINED          # wildcard patterns are not expanded
    if criteria.kind is Kind.NA:
        if component.kind is Kind.NA:
            return Comparison.MATCH
        return Comparison.UNDETERMINED if component.kind is Kind.ANY else Comparison.MISMATCH
    # criteria is a literal value
    if component.kind is Kind.VALUE:
        return Comparison.MATCH if component.folded() == criteria.folded() else Comparison.MISMATCH
    if component.kind is Kind.NA:
        return Comparison.MISMATCH
    return Comparison.UNDETERMINED              # component unspecified (ANY)
