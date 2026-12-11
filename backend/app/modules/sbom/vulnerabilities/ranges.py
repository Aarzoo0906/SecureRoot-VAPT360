"""Range evaluation for OSV events and NVD version bounds (checkpoint 2A.2).

Every evaluation answers AFFECTED, NOT_AFFECTED or UNDETERMINED, never a guess.

OSV (ossf.github.io/osv-schema, "Evaluation"):
* SEMVER ranges use SemVer 2.0; ECOSYSTEM ranges use the ecosystem's own
  comparator (none -> UNDETERMINED); GIT ranges are commit ranges and are
  never evaluated as versions; any other type is UNDETERMINED.
* Events are sorted by version and applied in order: `introduced`
  (inclusive; "0" means from the beginning) sets affected, `fixed`
  (exclusive) clears it at or above the fix, `last_affected` (inclusive)
  clears it above that version. A `limit` event is an exclusive upper bound:
  versions at or above it are not affected by that range; `limit: "*"` is
  infinity (no bound), as the OSV schema (1.9.3) defines.
* `versions` is an explicit list: membership means affected.
* Fixed versions are only ever taken from `fixed` events.

NVD (CVE API 2.0 cpeMatch): versionStartIncluding/Excluding and
versionEndIncluding/Excluding are applied exactly. NVD bounds are vendor
version strings with no declared ordering, so they are compared only when the
component version and every bound are purely numeric dotted ("1.2.10");
anything else is UNDETERMINED. An exclusive end bound is never reported as a
fixed version.
"""
from __future__ import annotations

import enum
import re
from dataclasses import dataclass, field
from typing import Any

from app.modules.sbom.vulnerabilities.classification import Reason
from app.modules.sbom.vulnerabilities.versions import SEMVER, InvalidVersion, VersionScheme, scheme_for_ecosystem

MAX_EVENTS = 1000
EVENT_KINDS = ("introduced", "fixed", "last_affected", "limit")
_NUMERIC_DOTTED = re.compile(r"^\d{1,9}(?:\.\d{1,9}){0,9}$")


class Status(str, enum.Enum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    UNDETERMINED = "undetermined"


@dataclass(frozen=True)
class OsvRange:
    type: str
    events: tuple[tuple[str, str], ...]            # (kind, version) as the source states them
    repo: str | None = None


@dataclass(frozen=True)
class OsvAffected:
    ecosystem: str
    name: str
    ranges: tuple[OsvRange, ...] = ()
    versions: tuple[str, ...] = ()
    versions_truncated: bool = False


@dataclass
class Outcome:
    status: Status
    reasons: list[Reason] = field(default_factory=list)
    comparator: str | None = None
    matched: dict[str, Any] | None = None          # what matched: a range or an explicit version
    fixed_in: str | None = None                    # the first fix above the evaluated version, if the source states one
    fixed_versions: list[str] = field(default_factory=list)
    reliable: bool = True                          # False: matched without an ecosystem comparator


# RW-16: the importer stores a malformed OSV range under this type instead of rejecting the whole record. It never
# yields AFFECTED or NOT_AFFECTED: the entry is UNDETERMINED (insufficient information) unless another range or the
# explicit version list of the same entry gives AFFECTED.
MALFORMED_RANGE_TYPE = "MALFORMED"


def _scheme_for_range(range_type: str, ecosystem: str) -> tuple[VersionScheme | None, Reason | None]:
    t = (range_type or "").upper()
    if t == "SEMVER":
        return SEMVER, None
    if t == "ECOSYSTEM":
        scheme = scheme_for_ecosystem(ecosystem)
        return (scheme, None) if scheme else (None, Reason.UNSUPPORTED_ECOSYSTEM_SEMANTICS)
    if t == "GIT":
        return None, Reason.GIT_RANGE_NOT_EVALUATED
    if t == MALFORMED_RANGE_TYPE:
        return None, Reason.SOURCE_RANGE_MALFORMED
    return None, Reason.UNSUPPORTED_RANGE_TYPE


_ZERO = object()


def evaluate_osv_range(version: str, ecosystem: str, rng: OsvRange) -> Outcome:
    scheme, reason = _scheme_for_range(rng.type, ecosystem)
    if scheme is None:
        return Outcome(Status.UNDETERMINED, [reason])
    if not rng.events or len(rng.events) > MAX_EVENTS or any(k not in EVENT_KINDS for k, _ in rng.events):
        return Outcome(Status.UNDETERMINED, [Reason.RANGE_BOUND_UNPARSEABLE], scheme.name)
    try:
        current = scheme.parse(version)
    except InvalidVersion:
        return Outcome(Status.UNDETERMINED, [Reason.UNPARSEABLE_VERSION], scheme.name)
    parsed: list[tuple[str, str, Any]] = []
    try:
        for kind, raw in rng.events:
            if kind == "limit" and raw == "*":
                continue                  # OSV schema 1.9.3: limit "*" is infinity, i.e. no upper limit
            if kind == "introduced" and raw == "0":
                parsed.append((kind, raw, _ZERO))
            else:
                parsed.append((kind, raw, scheme.parse(raw)))
    except InvalidVersion:
        return Outcome(Status.UNDETERMINED, [Reason.RANGE_BOUND_UNPARSEABLE], scheme.name)

    limits = [p for k, _, p in parsed if k == "limit"]
    events = [e for e in parsed if e[0] != "limit"]
    # Sort by version: "introduced: 0" first; a stable sort keeps equal versions in source order.
    zero = [e for e in events if e[2] is _ZERO]
    rest = sorted((e for e in events if e[2] is not _ZERO), key=_SortKey)
    ordered = zero + rest

    affected, opened = False, None
    for kind, raw, value in ordered:
        if kind == "introduced" and (value is _ZERO or current >= value):
            affected, opened = True, raw
        elif kind == "fixed" and current >= value:
            affected = False
        elif kind == "last_affected" and current > value:
            affected = False
    if affected and any(current >= limit for limit in limits):
        affected = False

    fixed_versions = [raw for kind, raw, _ in ordered if kind == "fixed"]
    detail = {"kind": "range", "range_type": rng.type.upper(), "events": [{k: v} for k, v, _ in ordered][:50]}
    if not affected:
        return Outcome(Status.NOT_AFFECTED, [Reason.VERSION_OUTSIDE_RANGES], scheme.name, detail,
                       fixed_versions=fixed_versions)
    fixed_in = next((raw for kind, raw, value in ordered if kind == "fixed" and value > current), None)
    detail["introduced"] = opened
    upper = next((({kind: raw}) for kind, raw, value in ordered
                  if kind in ("fixed", "last_affected") and value is not _ZERO and value >= current), None)
    detail["upper_bound"] = upper
    return Outcome(Status.AFFECTED, [Reason.VERSION_IN_RANGE], scheme.name, detail, fixed_in, fixed_versions)


class _SortKey:
    """Sort events by their parsed version (comparators define only < / ==)."""
    __slots__ = ("v",)

    def __init__(self, event: tuple[str, str, Any]) -> None:
        self.v = event[2]

    def __lt__(self, other: "_SortKey") -> bool:
        return self.v < other.v


def evaluate_osv_affected(version: str, affected: OsvAffected) -> Outcome:
    """All ranges and the explicit list of one `affected` entry."""
    scheme = scheme_for_ecosystem(affected.ecosystem)
    outcomes = [evaluate_osv_range(version, affected.ecosystem, r) for r in affected.ranges]

    listed = None
    version_unparseable = False
    if version in affected.versions:
        listed = version
    elif scheme is not None:
        try:
            current = scheme.parse(version)
        except InvalidVersion:
            current = None
            version_unparseable = True   # MATCH-1: a list miss proves nothing when the component version cannot be compared
        if current is not None:
            for item in affected.versions:
                try:
                    if scheme.parse(item) == current:
                        listed = item
                        break
                except InvalidVersion:
                    continue

    hits = [o for o in outcomes if o.status is Status.AFFECTED]
    if hits:
        return hits[0]
    if listed is not None:
        fixed = sorted({f for o in outcomes for f in o.fixed_versions})
        return Outcome(Status.AFFECTED, [Reason.VERSION_IN_EXPLICIT_LIST] + ([] if scheme else [Reason.LIST_ONLY_ECOSYSTEM]),
                       scheme.name if scheme else None, {"kind": "explicit_version", "version": listed},
                       fixed_versions=fixed, reliable=scheme is not None)

    reasons: list[Reason] = [r for o in outcomes if o.status is Status.UNDETERMINED for r in o.reasons]
    if affected.versions_truncated:
        reasons.append(Reason.VERSIONS_LIST_TRUNCATED)
    if not affected.ranges and not affected.versions:
        reasons.append(Reason.NO_APPLICABILITY_DATA)
    if scheme is None and affected.versions and not affected.ranges:
        reasons.append(Reason.UNSUPPORTED_ECOSYSTEM_SEMANTICS)   # a list miss proves nothing without a comparator
    if version_unparseable and affected.versions:
        reasons.append(Reason.UNPARSEABLE_VERSION)               # never NOT_AFFECTED from an uncomparable list miss
    if reasons:
        return Outcome(Status.UNDETERMINED, list(dict.fromkeys(reasons)), scheme.name if scheme else None)
    return Outcome(Status.NOT_AFFECTED, [Reason.VERSION_OUTSIDE_RANGES], scheme.name if scheme else None,
                   fixed_versions=sorted({f for o in outcomes for f in o.fixed_versions}))


# ---------------------------------------------------------------- NVD bounds

@dataclass(frozen=True)
class NvdBounds:
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None

    def present(self) -> dict[str, str]:
        return {k: v for k, v in (("versionStartIncluding", self.start_including), ("versionStartExcluding", self.start_excluding),
                                  ("versionEndIncluding", self.end_including), ("versionEndExcluding", self.end_excluding)) if v}

    def __bool__(self) -> bool:
        return bool(self.present())


def numeric_dotted(text: str) -> tuple[int, ...] | None:
    """(1, 2, 10) for "1.2.10", trailing zeros dropped so 1.0 == 1.0.0; None otherwise."""
    if not isinstance(text, str) or not _NUMERIC_DOTTED.match(text.strip()):
        return None
    parts = [int(p) for p in text.strip().split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def evaluate_nvd_bounds(version: str, bounds: NvdBounds) -> Outcome:
    present = bounds.present()
    current = numeric_dotted(version)
    parsed = {k: numeric_dotted(v) for k, v in present.items()}
    detail = {"kind": "nvd_bounds", "bounds": present}
    if current is None or any(v is None for v in parsed.values()):
        return Outcome(Status.UNDETERMINED, [Reason.CPE_VERSION_NOT_COMPARABLE], None, detail)
    ok = True
    if "versionStartIncluding" in parsed:
        ok &= current >= parsed["versionStartIncluding"]
    if "versionStartExcluding" in parsed:
        ok &= current > parsed["versionStartExcluding"]
    if "versionEndIncluding" in parsed:
        ok &= current <= parsed["versionEndIncluding"]
    if "versionEndExcluding" in parsed:
        ok &= current < parsed["versionEndExcluding"]
    if ok:
        return Outcome(Status.AFFECTED, [Reason.VERSION_WITHIN_NVD_BOUNDS], "numeric-dotted", detail)
    return Outcome(Status.NOT_AFFECTED, [Reason.VERSION_OUTSIDE_NVD_BOUNDS], "numeric-dotted", detail)
