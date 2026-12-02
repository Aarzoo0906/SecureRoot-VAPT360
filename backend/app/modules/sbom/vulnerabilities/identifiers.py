"""Vulnerability identifiers, aliases and the canonical id (checkpoint 2A.2).

Records are never merged on text. Cross-source correlation uses validated
identifiers only:

* a CVE record's canonical id is its own CVE id;
* another record's canonical id is a CVE only when it lists exactly ONE
  valid CVE alias (several CVE aliases are candidates, not an identity; the
  same rule as app.scanners.identity.weakness_identity);
* otherwise the record keeps its own source id.
"""
from __future__ import annotations

import re

_PATTERNS = (
    ("cve", re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)),
    ("ghsa", re.compile(r"^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$", re.I)),
    ("pysec", re.compile(r"^PYSEC-\d{4}-\d+$", re.I)),
    ("go", re.compile(r"^GO-\d{4}-\d{4,}$", re.I)),
    ("rustsec", re.compile(r"^RUSTSEC-\d{4}-\d{4,}$", re.I)),
    ("osv", re.compile(r"^OSV-\d{4}-\d+$", re.I)),
)
_KNOWN_PREFIXES = frozenset({"cve", "ghsa", "pysec", "go", "rustsec", "osv"})
_OTHER = re.compile(r"^[A-Za-z][A-Za-z0-9]{1,15}-[A-Za-z0-9._:-]{1,80}$")
MAX_ALIASES = 50


def normalise_identifier(text: object) -> tuple[str, str] | None:
    """(identifier, type) or None when the text is not a vulnerability identifier."""
    if not isinstance(text, str):
        return None
    value = text.strip()
    if not value or len(value) > 100:
        return None
    for kind, pattern in _PATTERNS:
        if pattern.match(value):
            if kind == "ghsa":
                return "GHSA" + value[4:].lower(), kind
            return value.upper(), kind
    # A known prefix with the wrong shape ("CVE-21-1", "GHSA-1111-2222-3333") is malformed, not "other".
    if value.partition("-")[0].lower() in _KNOWN_PREFIXES:
        return None
    if _OTHER.match(value):
        prefix, _, rest = value.partition("-")
        return f"{prefix.upper()}-{rest}", "other"
    return None


def normalise_aliases(source_id: str, aliases: list[object] | tuple[object, ...]) -> list[tuple[str, str]]:
    """Valid, de-duplicated aliases in first-seen order, without the record's own id; at most MAX_ALIASES."""
    own = normalise_identifier(source_id)
    seen = {own[0]} if own else set()
    out: list[tuple[str, str]] = []
    for raw in aliases:
        item = normalise_identifier(raw)
        if item is None or item[0] in seen:
            continue
        seen.add(item[0])
        out.append(item)
        if len(out) >= MAX_ALIASES:
            break
    return out


def canonical_id(source_id: str, aliases: list[tuple[str, str]]) -> str:
    own = normalise_identifier(source_id)
    if own is None:
        raise ValueError("source id is not a vulnerability identifier")
    if own[1] == "cve":
        return own[0]
    cves = [a for a, kind in aliases if kind == "cve"]
    return cves[0] if len(cves) == 1 else own[0]
