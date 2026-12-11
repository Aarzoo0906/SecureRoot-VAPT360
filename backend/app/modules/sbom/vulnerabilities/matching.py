"""Component identification and per-record matching (checkpoint 2A.2).

`identify_component` reads one inventory component (purl, CPE, version) once.
`match_osv` / `match_nvd` compare it with one source record and return a
MatchResult, or None when the record does not concern the component at all
(different package, no usable identifier of that kind, or a withdrawn /
rejected record).

Rules (see classification.py):
* OSV matches on (ecosystem, normalised name) from the purl only; CONFIRMED
  needs a supported ecosystem comparator.
* Debian/Ubuntu (deb) advisories name SOURCE packages and state SOURCE versions. An advisory entry naming the
  package's source package is evaluated at the source version Syft states in the `upstream` qualifier (the binary
  version when no source version is stated, as dpkg omits it only when equal); an entry naming the binary package
  is evaluated at the binary version. A stated source version that is not a valid Debian version is never
  replaced or guessed: such an entry is INSUFFICIENT_INFORMATION (`source_metadata_invalid`).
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
from app.modules.sbom.vulnerabilities.cpe import (
    Comparison, Cpe, CpeError, Kind, compare_attribute, lenient_identity, parse_cpe,
)
from app.modules.sbom.vulnerabilities.evidence import build_evidence
from app.modules.sbom.vulnerabilities.identifiers import canonical_id, normalise_aliases
from app.modules.sbom.vulnerabilities.purl import (
    IdentityError, PackageIdentity, PackageURL, PurlError, comparison_key, deb_source, normalise_name, package_identity,
    parse_purl,
)
from app.modules.sbom.vulnerabilities.ranges import (
    NvdBounds, OsvAffected, OsvRange, Outcome, Status, evaluate_nvd_bounds, evaluate_osv_affected, numeric_dotted,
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
    # deb only (Phase 3 correction): the source package and the version its advisories are evaluated at
    source_name: str | None = None
    source_version: str | None = None
    source_problem: bool = False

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
    if ident.package is not None and ident.purl is not None and ident.purl.type == "deb":
        _identify_deb_source(ident)
    if ident.package is not None and ident.purl is not None and ident.purl.type == "rpm":
        _identify_rpm_source(ident)
    return ident


def _identify_rpm_source(ident: Identification) -> None:
    """Source RPM name and evaluation version of an rpm package (D-06, never invented).

    Syft states the source RPM file in `upstream` ("openssl-3.0.7-25.el9_3.src.rpm"). Its version-release is the
    source's; the epoch is not in the file name, and every subpackage of a spec shares the spec's epoch, so the
    binary's `epoch` qualifier is applied. No `upstream` means the source is unknown (not assumed): only entries
    naming the binary match then. A file name that does not parse as name-version-release is reported, not guessed.
    """
    assert ident.purl is not None and ident.package is not None
    upstream = (ident.purl.qualifier("upstream") or "").strip()
    if not upstream:
        return
    base = upstream[:-len(".src.rpm")] if upstream.endswith(".src.rpm") else upstream
    pieces = base.rsplit("-", 2)
    if len(pieces) != 3 or not all(pieces):
        ident.source_problem = True
        ident.reasons.append(Reason.SOURCE_METADATA_INVALID)
        return
    name, version, release = pieces
    epoch = (ident.purl.qualifier("epoch") or "").strip()
    stated = f"{epoch}:{version}-{release}" if epoch.isdigit() and epoch != "0" else f"{version}-{release}"
    scheme = scheme_for_ecosystem(ident.package.ecosystem)
    try:
        if scheme is None:
            raise InvalidVersion("no comparator")
        scheme.parse(stated)
    except InvalidVersion:
        ident.source_problem = True
        ident.reasons.append(Reason.SOURCE_METADATA_INVALID)
        return
    ident.source_name, ident.source_version = name, stated


def _identify_deb_source(ident: Identification) -> None:
    """Source package name and evaluation version of a deb package (never invented)."""
    assert ident.purl is not None and ident.package is not None
    name, stated, malformed = deb_source(ident.purl)
    if ident.purl.qualifier("upstream") is None:
        ident.source_name, ident.source_version = ident.package.name, ident.version   # source = binary
        return
    ident.source_name = name
    if malformed:
        ident.source_problem = True
    elif stated is None:
        ident.source_version = ident.version          # dpkg states a source version only when it differs
    else:
        scheme = scheme_for_ecosystem(ident.package.ecosystem)
        try:
            if scheme is None:
                raise InvalidVersion("no comparator")
            scheme.parse(stated)
            ident.source_version = stated
        except InvalidVersion:
            ident.source_problem = True
    if ident.source_problem:
        ident.reasons.append(Reason.SOURCE_METADATA_INVALID)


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
    # Phase 3: distribution advisories name the source package. P1-6 B: both sides in the ecosystem's comparison
    # form (NuGet / Packagist case-insensitive; every other ecosystem exact or PEP 503).
    names = {comparison_key(pkg.ecosystem, n) for n in (pkg.name, *pkg.alt_names)}
    entries = [a for a in record.affected
               if a.ecosystem == pkg.ecosystem and comparison_key(a.ecosystem, a.name) in names]
    entries = [a for a in entries if not _other_rpm_variant(ident, a)]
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

    evaluated: list[tuple[str | None, Outcome, list[str]]] = []
    epoch_repaired: set[int] = set()
    for entry in entries:
        version, notes = _version_for_entry(ident, normalise_name(entry.ecosystem, entry.name))
        if version is not None:
            repaired, note = _repair_truncated_rocky_epochs(ident, entry, version)
            if repaired is not None:
                entry, notes = repaired, [*notes, note]
                epoch_repaired.add(len(evaluated))
        outcome = (evaluate_osv_affected(version, entry) if version is not None
                   else Outcome(Status.UNDETERMINED, [Reason.SOURCE_METADATA_INVALID]))
        evaluated.append((version, outcome, notes))
    hit_index = next((i for i, e in enumerate(evaluated) if e[1].status is Status.AFFECTED), None)
    hit = evaluated[hit_index] if hit_index is not None else None
    if hit is not None:
        version, outcome, notes = hit
        if hit_index in epoch_repaired:
            # the feed's stated epoch was not usable as written: never CONFIRMED on a repaired bound
            return _result(ident, cls=MatchClass.PROBABLE, reasons=[*outcome.reasons, Reason.SOURCE_EPOCH_UNRELIABLE],
                           evaluated_version=version, outcome=outcome, notes=notes, **common)
        if outcome.reliable and pkg.comparable:
            return _result(ident, cls=MatchClass.CONFIRMED, reasons=outcome.reasons, evaluated_version=version,
                           outcome=outcome, notes=notes, **common)
        extra = [Reason.LIST_ONLY_ECOSYSTEM] if not outcome.reliable else [Reason.UNSUPPORTED_ECOSYSTEM_SEMANTICS]
        return _result(ident, cls=MatchClass.PROBABLE, reasons=outcome.reasons + extra, evaluated_version=version,
                       outcome=outcome, notes=notes, **common)
    undetermined = [e for e in evaluated if e[1].status is Status.UNDETERMINED]
    if undetermined:
        reasons = [r for e in undetermined for r in e[1].reasons]
        cls = MatchClass.PROBABLE if PROBABLE_WHEN_UNDETERMINED.intersection(reasons) else MatchClass.INSUFFICIENT_INFORMATION
        version, outcome, notes = undetermined[0]
        return _result(ident, cls=cls, reasons=reasons, evaluated_version=version, outcome=outcome, notes=notes, **common)
    version, outcome, notes = evaluated[0]
    return _result(ident, cls=MatchClass.NO_MATCH, reasons=[Reason.VERSION_OUTSIDE_RANGES],
                   evaluated_version=version, outcome=outcome, notes=notes, **common)


def _version_for_entry(ident: Identification, entry_name: str) -> tuple[str | None, list[str]]:
    """The version an OSV `affected` entry is evaluated at, with an evidence note when it is not the binary's.

    Only deb and rpm packages differ: an entry naming the source package uses the source version (None when the stated
    source version is unusable); any other entry uses the package's own version, exactly as before.
    """
    if ident.purl is None or ident.purl.type not in ("deb", "rpm") or ident.package is None:
        return ident.version, []
    binary = f"{ident.package.name} {ident.version}"
    if ident.source_problem and entry_name != ident.package.name:
        return None, [f"source package metadata (purl upstream qualifier) is not usable; binary {binary} was not "
                      "substituted for the source version"]
    if ident.source_name is None or entry_name != ident.source_name:
        return ident.version, []
    if ident.source_problem:
        return None, [f"source package metadata (purl upstream qualifier) is not usable; binary {binary} was not "
                      "substituted for the source version"]
    if ident.source_version != ident.version:
        return ident.source_version, [f"evaluated at source package {ident.source_name} {ident.source_version} "
                                      f"(binary {binary})"]
    return ident.version, []


# Release markers of Rocky Linux SIG variant builds. The Rocky OSV feed publishes the SIG/Cloud kernel advisories
# (RXSA-*, entry purl distro=rocky-linux-<n>-sig-cloud) in the plain "Rocky Linux:<n>" ecosystem; their fixed
# releases carry ".cloud." (e.g. 5.14.0-687.61.1.el9_8.cloud.1.0). They do not apply to the standard build (D-06).
_ROCKY_VARIANT_MARKERS = (".cloud.",)


def _fixed_versions(entry: OsvAffected) -> list[str]:
    return [v for r in entry.ranges for kind, v in r.events if kind == "fixed"]


def _other_rpm_variant(ident: Identification, entry: OsvAffected) -> bool:
    """True when a Rocky Linux entry belongs to a SIG variant build the component is not (all its fixes say so)."""
    if ident.purl is None or ident.purl.type != "rpm" or not entry.ecosystem.startswith("Rocky Linux:"):
        return False
    fixed = _fixed_versions(entry)
    own = ident.version or ""
    return any(all(m in v for v in fixed) and m not in own for m in _ROCKY_VARIANT_MARKERS) if fixed else False


def _repair_truncated_rocky_epochs(ident: Identification, entry: OsvAffected,
                                   version: str) -> tuple[OsvAffected | None, str]:
    """The Rocky Linux OSV feed states epochs >= 10 as their last digit (bind 32 -> "2:", tcpdump 14 -> "4:"; the
    AlmaLinux feed states the same builds correctly; D-06, 2026-12-07). A component with epoch E >= 10 would then be
    compared with a bound E orders below, a silent false negative. Bounds whose stated epoch is exactly E % 10 are
    evaluated at epoch E instead; the caller never reports such a match as CONFIRMED. Returns (None, "") otherwise."""
    if ident.purl is None or ident.purl.type != "rpm" or not entry.ecosystem.startswith("Rocky Linux:"):
        return None, ""
    scheme = scheme_for_ecosystem(entry.ecosystem)
    try:
        own_epoch = scheme.parse(version).epoch if scheme else 0
    except InvalidVersion:
        return None, ""
    if own_epoch < 10:
        return None, ""
    changed: list[str] = []
    ranges = []
    for r in entry.ranges:
        events = []
        for kind, v in r.events:
            head, sep, rest = v.partition(":")
            if sep and head.isdigit() and int(head) == own_epoch % 10 and int(head) != own_epoch:
                events.append((kind, f"{own_epoch}:{rest}"))
                changed.append(v)
            else:
                events.append((kind, v))
        ranges.append(OsvRange(r.type, tuple(events), r.repo))
    if not changed:
        return None, ""
    note = (f"Rocky Linux advisory states epoch {changed[0].partition(':')[0]} ({', '.join(changed[:3])}) for a "
            f"package with epoch {own_epoch}; the Rocky feed truncates epochs of 10 and above, so the bound was "
            f"evaluated at epoch {own_epoch} and the result is not confirmed")
    return OsvAffected(entry.ecosystem, entry.name, tuple(ranges), entry.versions, entry.versions_truncated), note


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
                    # RW-16: the criteria cannot be evaluated; if its literal part/vendor/product are this component's,
                    # report insufficient information instead of silently skipping the source statement
                    identity = lenient_identity(m.criteria)
                    if identity is None or any(cpe.attr(a).kind is not Kind.VALUE or cpe.attr(a).folded() != v
                                               for a, v in zip(_IDENTITY_ATTRIBUTES, identity)):
                        continue
                    status, reasons = Status.UNDETERMINED, [Reason.NVD_MATCH_CRITERIA_UNPARSEABLE]
                    outcome = Outcome(Status.UNDETERMINED, [Reason.NVD_MATCH_CRITERIA_UNPARSEABLE])
                else:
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
        insufficient = any(r in chosen.reasons for r in (Reason.CPE_VERSION_UNSPECIFIED, Reason.CPE_WILDCARD_PATTERN_NOT_SUPPORTED,
                                                         Reason.NVD_MATCH_CRITERIA_UNPARSEABLE))
        cls = MatchClass.INSUFFICIENT_INFORMATION if insufficient else MatchClass.PROBABLE
        return _result(ident, cls=cls, reasons=base + chosen.reasons, outcome=chosen.outcome, matched=chosen.matched, **common)
    chosen = candidates[0]
    cls = MatchClass.INSUFFICIENT_INFORMATION if conflict else MatchClass.NO_MATCH
    return _result(ident, cls=cls, reasons=base + chosen.reasons, outcome=chosen.outcome, matched=chosen.matched, **common)
