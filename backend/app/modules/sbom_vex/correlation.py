"""Exact identity correlation of VEX products with SBOM component versions (Phase 2B). Pure.

A statement is correlated only by structured identity, never by display name:

* PURL: type, namespace, name and version must be equal (case rules of the PURL spec: pypi names are
  PEP 503-normalised, github / bitbucket / composer are case-insensitive; everything else exact). A
  versionless PURL is NOT correlated ("product_version_unspecified"): it would silently cover every
  version. Statement qualifiers must all be present on the component; if several component identities
  still remain (e.g. the same version built for different qualifiers) the statement is "ambiguous" and
  applied to none of them.
* CPE (only when no PURL decided the case): part, vendor, product and a concrete version must be equal;
  other attributes must be equal unless the statement leaves them as ANY. A CPE without a concrete
  vendor/product/version is "cpe_not_specific" and not correlated.

The inventory is the project's own active components only, so a statement can never correlate with a
component of another project or organisation.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.modules.sbom.vulnerabilities.cpe import CpeError, Kind, parse_cpe
from app.modules.sbom.vulnerabilities.purl import PurlError, normalise_name, parse_purl

_CASE_INSENSITIVE = frozenset({"github", "bitbucket", "composer"})
_CPE_OTHER = ("update", "edition", "language", "sw_edition", "target_sw", "target_hw", "other")


@dataclass(frozen=True)
class InventoryRow:
    identity_key: str
    purl: str | None
    cpe: str | None


@dataclass(frozen=True)
class Correlation:
    status: str                         # resolved | unresolved | ambiguous | not_in_project
    reason: str | None
    identity_keys: tuple[str, ...]
    method: str | None                  # purl | cpe


def purl_core(text: str) -> tuple[tuple[str, str, str, str | None], dict[str, str]] | None:
    """((type, namespace, name, version), qualifiers) with the spec's case rules, or None if not a PURL."""
    try:
        p = parse_purl(text)
    except PurlError:
        return None
    t = p.type.lower()
    ns, name = "/".join(p.namespace), p.name
    if t == "pypi":
        name = normalise_name("PyPI", name)
    if t in _CASE_INSENSITIVE:
        ns, name = ns.lower(), name.lower()
    return (t, ns, name, p.version), dict(p.qualifiers)


def cpe_key(text: str) -> tuple[tuple[str, str, str, str], dict[str, str]] | None:
    """((part, vendor, product, version), other attributes) when vendor, product and version are concrete."""
    try:
        c = parse_cpe(text)
    except CpeError:
        return None
    main = (c.part, c.vendor, c.product, c.version)
    if any(a.kind is not Kind.VALUE for a in main):
        return None
    others = {a: (c.attr(a).kind.value + ":" + c.attr(a).folded()) for a in _CPE_OTHER}
    return tuple(a.folded() for a in main), others          # type: ignore[return-value]


class Inventory:
    """The project's active component identities, indexed once per correlation run (no per-statement queries)."""

    def __init__(self, rows: list[InventoryRow]) -> None:
        self.by_purl: dict[tuple, list[tuple[str, dict[str, str]]]] = {}
        self.by_cpe: dict[tuple, list[tuple[str, dict[str, str]]]] = {}
        for row in rows:
            if row.purl:
                core = purl_core(row.purl)
                if core:
                    self.by_purl.setdefault(core[0], []).append((row.identity_key, core[1]))
            if row.cpe:
                key = cpe_key(row.cpe)
                if key:
                    self.by_cpe.setdefault(key[0], []).append((row.identity_key, key[1]))

    def correlate(self, purl: str | None, cpe: str | None, product_issue: str | None = None) -> Correlation:
        if product_issue:
            return Correlation("unresolved", product_issue, (), None)
        purl_result = self._purl(purl) if purl else None
        if purl_result is not None and purl_result.status != "not_in_project":
            return purl_result
        cpe_result = self._cpe(cpe) if cpe else None
        if cpe_result is not None and cpe_result.status != "not_in_project":
            return cpe_result
        if purl_result is not None or cpe_result is not None:
            return Correlation("not_in_project", "component_not_in_project", (), None)
        return Correlation("unresolved", "no_product_identifier", (), None)

    def _purl(self, text: str) -> Correlation:
        core = purl_core(text)
        if core is None:
            return Correlation("unresolved", "invalid_product_identifier", (), None)
        (key, qualifiers) = core
        if key[3] is None:
            return Correlation("unresolved", "product_version_unspecified", (), None)
        hits = [(ik, q) for ik, q in self.by_purl.get(key, []) if all(q.get(k) == v for k, v in qualifiers.items())]
        keys = tuple(sorted({ik for ik, _ in hits}))
        if not keys:
            return Correlation("not_in_project", "component_not_in_project", (), "purl")
        if len(keys) > 1:
            return Correlation("ambiguous", "multiple_component_identities", keys, "purl")
        return Correlation("resolved", None, keys, "purl")

    def _cpe(self, text: str) -> Correlation:
        key = cpe_key(text)
        if key is None:
            return Correlation("unresolved", "cpe_not_specific", (), None)
        main, others = key
        hits = [ik for ik, o in self.by_cpe.get(main, [])
                if all(v.startswith("any:") or o.get(a) == v for a, v in others.items())]
        keys = tuple(sorted(set(hits)))
        if not keys:
            return Correlation("not_in_project", "component_not_in_project", (), "cpe")
        if len(keys) > 1:
            return Correlation("ambiguous", "multiple_component_identities", keys, "cpe")
        return Correlation("resolved", None, keys, "cpe")


def resolve_vulnerability(vulnerability_id: str, aliases: list[str], catalogue: dict[str, str]) -> tuple[str, str]:
    """(canonical id, resolution) using the Phase 2A rule: one CVE among the statement's identifiers and the
    catalogue's canonical ids wins; several CVEs are "ambiguous"; without a CVE the catalogue's canonical id
    (if exactly one) is used, else the stated id ("not_in_catalogue"). `catalogue` maps an identifier
    (record id or alias) to the record's canonical id."""
    ids = [vulnerability_id, *aliases]
    from_catalogue = {catalogue[i] for i in ids if i in catalogue}
    cves = {i for i in [*ids, *from_catalogue] if i.startswith("CVE-")}
    if len(cves) == 1:
        return next(iter(cves)), ("catalogue" if from_catalogue else "identifier")
    if len(cves) > 1:
        return vulnerability_id, "ambiguous"
    if len(from_catalogue) == 1:
        return next(iter(from_catalogue)), "catalogue"
    if len(from_catalogue) > 1:
        return vulnerability_id, "ambiguous"
    return vulnerability_id, "not_in_catalogue"
