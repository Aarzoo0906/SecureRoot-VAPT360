"""Component identification and per-record matching (checkpoint 2A.2).

`identify_component` reads one inventory component (purl, CPE, version) once.
`match_osv` / `match_nvd` compare it with one source record and return a
MatchResult, or None when the record does not concern the component at all
(different package, no usable identifier of that kind, or a withdrawn /
rejected record).

Rules (see classification.py):
* OSV matches on (ecosystem, normalised name) from the purl only; CONFIRMED
  needs a supported ecosystem comparator.
* NVD matches on the component's own CPE (part, vendor, product): every NVD
  result is at most PROBABLE, because the SBOM's CPE is unverified. NVD
  configurations are evaluated node by node and never flattened; a
  configuration with more than one node, an AND operator or a negation needs
  conditions an SBOM cannot show, and says so in the reasons.
* Name similarity is never used. No CPE is derived from a name.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.modules.sbom.vulnerabilities.classification import PROBABLE_WHEN_UNDETERMINED, MatchClass, Reason
from app.modules.sbom.vulnerabilities.cpe import Comparison, Cpe, CpeError, Kind, compare_attribute, parse_cpe
from app.modules.sbom.vulnerabilities.evidence import build_evidence
from app.modules.sbom.vulnerabilities.identifiers import canonical_id, normalise_aliases
from app.modules.sbom.vulnerabilities.purl import (
    IdentityError, PackageIdentity, PackageURL, PurlError, normalise_name, package_identity, parse_purl,
)
from app.modules.sbom.vulnerabilities.ranges import (
    NvdBounds, OsvAffected, Outcome, Status, evaluate_nvd_bounds, evaluate_osv_affected, numeric_dotted,
)
from app.modules.sbom.vulnerabilities.versions import InvalidVersion, scheme_for_ecosystem

WILDCARD_VERSIONS = frozenset({"*", "-", "x", "latest", "unknown", "noassertion", "none", "n/a"})
_IDENTITY_ATTRIBUTES = ("part", "vendor", "product")
_OTHER_ATTRIBUTES = ("update", "edition", "language", "sw_edition", "target_sw", "target_hw", "other")


# ---------------------------------------------------------------- inputs

@dataclass(frozen=True)
class ComponentInput:
    identity_key: str
    purl: str | None = None
    cpe: str | None = None
    version: str | None = None


@dataclass(frozen=True)
class OsvRecord:
    id: str
    affected: tuple[OsvAffected, ...]
    aliases: tuple[str, ...] = ()
    withdrawn: bool = False


@dataclass(frozen=True)
class NvdCpeMatch:
    vulnerable: bool
    criteria: str
    bounds: NvdBounds = NvdBounds()
    match_criteria_id: str | None = None


@dataclass(frozen=True)
class NvdNode:
    cpe_matches: tuple[NvdCpeMatch, ...]
    operator: str = "OR"
    negate: bool = False


@dataclass(frozen=True)
class NvdConfiguration:
    nodes: tuple[NvdNode, ...]
    operator: str | None = None
    negate: bool = False

    def is_simple(self) -> bool:
        """One OR node, nothing negated: one matching vulnerable CPE suffices."""
        return ((self.operator or "OR").upper() == "OR" and not self.negate and len(self.nodes) == 1
                and self.nodes[0].operator.upper() == "OR" and not self.nodes[0].negate)


@dataclass(frozen=True)
class NvdRecord:
    id: str
    configurations: tuple[NvdConfiguration, ...]
    rejected: bool = False


# ---------------------------------------------------------------- identification

@dataclass
class Identification:
    component: ComponentInput
    purl: PackageURL | None = None
    package: PackageIdentity | None = None
    cpe: Cpe | None = None
    cpe_usable: bool = False
    version: str | None = None            # for purl-based matching
    version_source: str | None = None
    version_conflict: bool = False
    reasons: list[Reason] = field(default_factory=list)

    @property
    def identified(self) -> bool:
        return self.package is not None or self.cpe_usable


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None


def _same_version(package: PackageIdentity | None, a: str, b: str) -> bool:
    if a == b:
        return True
    scheme = scheme_for_ecosystem(package.ecosystem) if package else None
    if scheme is None:
        return False
    try:
        return scheme.parse(a) == scheme.parse(b)
    except InvalidVersion:
        return False


def identify_component(component: ComponentInput) -> Identification:
    ident = Identification(component)
    purl_text, cpe_text = _clean(component.purl), _clean(component.cpe)
    if purl_text is None and cpe_text is None:
        ident.reasons.append(Reason.NO_PACKAGE_IDENTIFIER)
    if purl_text is not None:
        try:
            ident.purl = parse_purl(purl_text)
            ident.package = package_identity(ident.purl)
        except PurlError:
            ident.reasons.append(Reason.INVALID_PURL)
        except IdentityError as exc:
            ident.reasons.append(Reason(exc.code))
    if cpe_text is not None:
        try:
            ident.cpe = parse_cpe(cpe_text)
            ident.cpe_usable = all(ident.cpe.attr(a).kind is Kind.VALUE for a in _IDENTITY_ATTRIBUTES)
            if not ident.cpe_usable:
                ident.reasons.append(Reason.CPE_IDENTITY_UNSPECIFIED)
        except CpeError:
            ident.reasons.append(Reason.INVALID_CPE)

    purl_version = ident.purl.version if ident.purl else None
    if ident.purl is not None and ident.purl.type == "rpm" and purl_version and ":" not in purl_version:
        # Phase 3: an RPM purl carries the epoch as a qualifier; the comparator needs "epoch:version-release".
        epoch = (ident.purl.qualifier("epoch") or "").strip()
        if epoch.isdigit() and epoch != "0":
            purl_version = f"{epoch}:{purl_version}"
    field_version = _clean(component.version)
    if purl_version and field_version and not _same_version(ident.package, purl_version, field_version):
        ident.version_conflict = True
        ident.reasons.append(Reason.VERSION_CONFLICT)
    elif purl_version or field_version:
        ident.version = purl_version or field_version
        ident.version_source = "purl" if purl_version else "component"
        if ident.version.lower() in WILDCARD_VERSIONS:
            ident.reasons.append(Reason.WILDCARD_VERSION)
            ident.version = None
    elif ident.package is not None:
        ident.reasons.append(Reason.MISSING_VERSION)
    return ident


# ---------------------------------------------------------------- results

@dataclass(frozen=True)
class MatchResult:
    match_class: MatchClass
    reasons: tuple[Reason, ...]
    source: str
    source_id: str
    canonical_id: str
    evidence: dict[str, Any]


def _component_dict(ident: Identification) -> dict[str, Any]:
    c = ident.component
    return {"identity_key": c.identity_key, "purl": c.purl, "cpe": c.cpe, "version": c.version}


def _result(ident: Identification, *, source: str, source_id: str, canonical: str, cls: MatchClass, reasons: list[Reason],
            identifier_used: str | None, matched_identity: dict[str, str] | None, evaluated_version: str | None,
            version_source: str | None, outcome: Outcome | None, notes: list[str] | None = None,
            matched: dict[str, Any] | None = None) -> MatchResult:
    reasons = list(dict.fromkeys(reasons))
    evidence = build_evidence(
        source=source, source_id=source_id, canonical_id=canonical, component=_component_dict(ident),
        identifier_used=identifier_used, matched_identity=matched_identity, evaluated_version=evaluated_version,
        version_source=version_source, comparator=outcome.comparator if outcome else None,
        matched=matched if matched is not None else (outcome.matched if outcome else None),
        fixed_in=outcome.fixed_in if outcome else None, fixed_versions=outcome.fixed_versions if outcome else [],
        match_class=cls.value, reasons=[r.value for r in reasons], notes=notes)
    return MatchResult(cls, tuple(reasons), source, source_id, canonical, evidence)


def _canonical(record_id: str, aliases: tuple[str, ...]) -> str:
    return canonical_id(record_id, normalise_aliases(record_id, aliases))


# ---------------------------------------------------------------- OSV

def match_osv(ident: Identification, record: OsvRecord) -> MatchResult | None:
    pkg = ident.package
    if record.withdrawn or pkg is None:
        return None
    names = {pkg.name, *pkg.alt_names}           # Phase 3: distribution advisories name the source package
    entries = [a for a in record.affected
               if a.ecosystem == pkg.ecosystem and normalise_name(a.ecosystem, a.name) in names]
    if not entries:
        return None
    canonical = _canonical(record.id, record.aliases)
    common = dict(source="osv", source_id=record.id, canonical=canonical, identifier_used="purl",
                  matched_identity={"ecosystem": pkg.ecosystem, "name": pkg.name}, version_source=ident.version_source)

    if ident.version_conflict:
        return _result(ident, cls=MatchClass.INSUFFICIENT_INFORMATION, reasons=[Reason.VERSION_CONFLICT],
                       evaluated_version=None, outcome=None, **common)
    if ident.version is None:
        why = Reason.WILDCARD_VERSION if Reason.WILDCARD_VERSION in ident.reasons else Reason.MISSING_VERSION
        return _result(ident, cls=MatchClass.INSUFFICIENT_INFORMATION, reasons=[why], evaluated_version=None,
                       outcome=None, **common)

    outcomes = [evaluate_osv_affected(ident.version, a) for a in entries]
    hit = next((o for o in outcomes if o.status is Status.AFFECTED), None)
    if hit is not None:
        if hit.reliable and pkg.comparable:
            return _result(ident, cls=MatchClass.CONFIRMED, reasons=hit.reasons, evaluated_version=ident.version,
                           outcome=hit, **common)
        extra = [Reason.LIST_ONLY_ECOSYSTEM] if not hit.reliable else [Reason.UNSUPPORTED_ECOSYSTEM_SEMANTICS]
        return _result(ident, cls=MatchClass.PROBABLE, reasons=hit.reasons + extra, evaluated_version=ident.version,
                       outcome=hit, **common)
    undetermined = [o for o in outcomes if o.status is Status.UNDETERMINED]
    if undetermined:
        reasons = [r for o in undetermined for r in o.reasons]
        cls = MatchClass.PROBABLE if PROBABLE_WHEN_UNDETERMINED.intersection(reasons) else MatchClass.INSUFFICIENT_INFORMATION
        return _result(ident, cls=cls, reasons=reasons, evaluated_version=ident.version, outcome=undetermined[0], **common)
    return _result(ident, cls=MatchClass.NO_MATCH, reasons=[Reason.VERSION_OUTSIDE_RANGES],
                   evaluated_version=ident.version, outcome=outcomes[0], **common)


# ---------------------------------------------------------------- NVD

@dataclass
class _Candidate:
    status: Status
    reasons: list[Reason]
    outcome: Outcome
    matched: dict[str, Any]


def _evaluate_cpe_match(cpe: Cpe, crit: Cpe, m: NvdCpeMatch) -> tuple[Status, list[Reason], Outcome]:
    reasons: list[Reason] = []
    for a in _OTHER_ATTRIBUTES:
        cmp = compare_attribute(crit.attr(a), cpe.attr(a))
        if cmp is Comparison.MISMATCH:
            return Status.NOT_AFFECTED, [Reason.CPE_ATTRIBUTE_MISMATCH], Outcome(Status.NOT_AFFECTED, [Reason.CPE_ATTRIBUTE_MISMATCH])
        if cmp is Comparison.UNDETERMINED:
            pattern = Kind.PATTERN in (crit.attr(a).kind, cpe.attr(a).kind)
            reasons.append(Reason.CPE_WILDCARD_PATTERN_NOT_SUPPORTED if pattern else Reason.CPE_ATTRIBUTE_UNSPECIFIED)

    mine, theirs = cpe.version, crit.version
    if mine.kind is not Kind.VALUE:
        why = Reason.CPE_WILDCARD_PATTERN_NOT_SUPPORTED if mine.kind is Kind.PATTERN else Reason.CPE_VERSION_UNSPECIFIED
        return Status.UNDETERMINED, reasons + [why], Outcome(Status.UNDETERMINED, [why])
    if theirs.kind is Kind.PATTERN:
        return Status.UNDETERMINED, reasons + [Reason.CPE_WILDCARD_PATTERN_NOT_SUPPORTED], Outcome(Status.UNDETERMINED, [])
    if theirs.kind is Kind.NA:
        return Status.NOT_AFFECTED, [Reason.CPE_ATTRIBUTE_MISMATCH], Outcome(Status.NOT_AFFECTED, [])
    if theirs.kind is Kind.VALUE:
        if m.bounds:
            return Status.UNDETERMINED, reasons + [Reason.NVD_MATCH_CRITERIA_UNSUPPORTED], Outcome(Status.UNDETERMINED, [])
        a, b = numeric_dotted(mine.value), numeric_dotted(theirs.value)
        if a is not None and b is not None:
            if a == b:
                return Status.AFFECTED, reasons + [Reason.CPE_EXACT_VERSION_MATCH], Outcome(Status.AFFECTED, [], "numeric-dotted")
            return Status.NOT_AFFECTED, [Reason.VERSION_OUTSIDE_NVD_BOUNDS], Outcome(Status.NOT_AFFECTED, [], "numeric-dotted")
        if mine.folded() == theirs.folded():
            return Status.AFFECTED, reasons + [Reason.CPE_EXACT_VERSION_MATCH], Outcome(Status.AFFECTED, [], "exact-string")
        return Status.UNDETERMINED, reasons + [Reason.CPE_VERSION_NOT_COMPARABLE], Outcome(Status.UNDETERMINED, [])
    # criteria version ANY: the bounds decide; no bounds means every version
    if not m.bounds:
        return Status.AFFECTED, reasons + [Reason.VERSION_WITHIN_NVD_BOUNDS], Outcome(Status.AFFECTED, [], None)
    outcome = evaluate_nvd_bounds(mine.value, m.bounds)
    return outcome.status, (reasons + outcome.reasons) if outcome.status is not Status.NOT_AFFECTED else outcome.reasons, outcome


def match_nvd(ident: Identification, record: NvdRecord) -> MatchResult | None:
    if record.rejected or not ident.cpe_usable or ident.cpe is None:
        return None
    cpe = ident.cpe
    candidates: list[_Candidate] = []
    for index, config in enumerate(record.configurations):
        simple = config.is_simple()
        negated = config.negate or any(n.negate for n in config.nodes)
        for node in config.nodes:
            for m in node.cpe_matches:
                if not m.vulnerable:
                    continue                       # platform conditions; they make the configuration non-simple
                try:
                    crit = parse_cpe(m.criteria)
                except CpeError:
                    continue
                if any(compare_attribute(crit.attr(a), cpe.attr(a)) is not Comparison.MATCH for a in _IDENTITY_ATTRIBUTES):
                    continue
                status, reasons, outcome = _evaluate_cpe_match(cpe, crit, m)
                if not simple:
                    reasons = reasons + [Reason.NVD_CONFIGURATION_REQUIRES_ADDITIONAL_CONDITIONS]
                if negated:
                    reasons = reasons + [Reason.NVD_NEGATED_CONFIGURATION]
                    if status is Status.NOT_AFFECTED:
                        status = Status.UNDETERMINED     # a negation can turn "outside" into "affected"
                matched = {"kind": "cpe_match", "criteria": m.criteria, "match_criteria_id": m.match_criteria_id,
                           "bounds": m.bounds.present(), "configuration_index": index,
                           "configuration": {"operator": (config.operator or "OR").upper(), "negate": config.negate,
                                             "nodes": [{"operator": n.operator.upper(), "negate": n.negate,
                                                        "cpe_matches": len(n.cpe_matches)} for n in config.nodes][:20],
                                             "simple": simple}}
                candidates.append(_Candidate(status, reasons, outcome, matched))
    if not candidates:
        return None

    canonical = _canonical(record.id, ())
    identity = {"part": str(cpe.part), "vendor": str(cpe.vendor), "product": str(cpe.product)}
    field_version = _clean(ident.component.version)
    conflict = False
    if field_version and cpe.version.kind is Kind.VALUE and field_version.casefold() != cpe.version.folded():
        a, b = numeric_dotted(field_version), numeric_dotted(cpe.version.value)
        conflict = not (a is not None and a == b)
    common = dict(source="nvd", source_id=record.id, canonical=canonical, identifier_used="cpe", matched_identity=identity,
                  evaluated_version=str(cpe.version) if cpe.version.kind is Kind.VALUE else None, version_source="cpe")
    base = [Reason.CPE_SOURCE_UNVERIFIED] + ([Reason.VERSION_CONFLICT_WITH_CPE] if conflict else [])

    def pick(status: Status) -> _Candidate | None:
        return next((c for c in candidates if c.status is status), None)

    notes = []
    chosen = pick(Status.AFFECTED)
    if chosen is not None:
        if "versionEndExcluding" in chosen.matched["bounds"]:
            notes.append("versionEndExcluding is an upper bound of the affected range, not a version the source states as fixed")
        return _result(ident, cls=MatchClass.PROBABLE, reasons=base + chosen.reasons, outcome=chosen.outcome,
                       matched=chosen.matched, notes=notes, **common)
    chosen = pick(Status.UNDETERMINED)
    if chosen is not None:
        insufficient = Reason.CPE_VERSION_UNSPECIFIED in chosen.reasons or Reason.CPE_WILDCARD_PATTERN_NOT_SUPPORTED in chosen.reasons
        cls = MatchClass.INSUFFICIENT_INFORMATION if insufficient else MatchClass.PROBABLE
        return _result(ident, cls=cls, reasons=base + chosen.reasons, outcome=chosen.outcome, matched=chosen.matched, **common)
    chosen = candidates[0]
    cls = MatchClass.INSUFFICIENT_INFORMATION if conflict else MatchClass.NO_MATCH
    return _result(ident, cls=cls, reasons=base + chosen.reasons, outcome=chosen.outcome, matched=chosen.matched, **common)
