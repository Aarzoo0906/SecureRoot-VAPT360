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


# ---------------------------------------------------------------- stable identity (P1-6 C)
#
# Analyst VEX decisions (vex_decisions), finding links (sbom_finding_links) and matches are keyed by a record's
# canonical id. canonical_id() is a pure function of the CURRENT alias set, so a re-import that changes the aliases
# could move the key (one CVE alias -> a second CVE appears -> the record falls back to its own id) and detach the
# analyst's work. Two rules keep the key stable without a schema change:
#
# 1. stable_canonical_id (import time): an already assigned CVE key is kept while the record still names that CVE
#    (as its own id or an alias). It is replaced only when the record no longer names it (the source removed or
#    replaced the alias - the old key no longer describes this record), or by the documented upgrade from the
#    record's OWN id to its single CVE (the CVE-first rule VEX statement correlation uses). The own id never
#    changes, so a key equal to it stays resolvable through rule 2.
# 2. resolve_key (lookup time): a stored key that is no longer any record's canonical id is resolved to the current
#    canonical id through explicit identifiers only - first a record whose OWN source id is the key, then records
#    naming it as an alias - and only when that yields exactly ONE canonical id. Nothing is merged on similarity and
#    an ambiguous key stays unresolved (None): the caller keeps showing it under its stored id.


def stable_canonical_id(source_id: str, aliases: list[tuple[str, str]], previous: str | None) -> str:
    """The canonical id to store for a re-imported record, given the one stored before (None for a new record)."""
    fresh = canonical_id(source_id, aliases)
    if not previous or previous == fresh:
        return fresh
    own = normalise_identifier(source_id)
    prev = normalise_identifier(previous)
    if own is None or prev is None:
        return fresh
    named = {own[0]} | {a for a, _ in aliases}
    if prev[1] == "cve" and prev[0] in named:
        return prev[0]                        # still names that CVE: never move an assigned CVE key
    return fresh


def resolve_key(key: str, records: list[tuple[str, str, tuple[str, ...] | list[str]]]) -> str | None:
    """The current canonical id for a stored decision/link key, or None when it cannot be resolved unambiguously.

    `records`: (source_id, canonical_id, aliases) of ACTIVE catalogue records (any superset of those naming `key`)."""
    ident = normalise_identifier(key)
    if ident is None:
        return None
    k = ident[0]
    canon = [(normalise_identifier(sid), c, [normalise_identifier(a) for a in aliases]) for sid, c, aliases in records]
    if any(c == k for _, c, _ in canon):
        return k                                 # still a current canonical id: nothing to resolve
    by_own = {c for sid, c, _ in canon if sid is not None and sid[0] == k}
    if len(by_own) == 1:
        return next(iter(by_own))
    if by_own:
        return None
    by_alias = {c for _, c, al in canon if any(a is not None and a[0] == k for a in al)}
    return next(iter(by_alias)) if len(by_alias) == 1 else None
