"""Contextual risk model for SBOM vulnerabilities (Phase 2 completion, workstream A). Pure and deterministic.

Unit: one (vulnerability, component) pair in one project, in the context of the asset(s) its SBOM documents are
linked to. The vulnerability list shows the highest-risk pair of each vulnerability.

The inputs are kept SEPARATE and are all returned with the result, so nothing is hidden behind one number:
  source severity (the highest CVSS base score a source supplied), calculated CVSS (from the stored vector when
  no source score exists), exploitation intelligence (CISA KEV listing, FIRST EPSS probability - only from
  imported files), asset criticality and exposure (analyst-managed asset fields), match confidence (Phase 2A
  match class) and the effective VEX status (ONLY an analyst decision; imported VEX statements never count).

Score (0-100, integer), computed in this order:
  1. Base B = CVSS x 10, using the source score when any source supplied one, otherwise the calculated score.
  2. Exploitation E = +25 when the CVE is in the KEV catalogue (not removed); otherwise +15 when EPSS >= 0.5,
     +8 when EPSS >= 0.1, else 0.
  3. Context multipliers: criticality critical 1.25 / high 1.10 / medium 1.00 / low 0.80;
     exposure internet_facing 1.20 / internal 0.90 / isolated 0.70. A component can sit in several SBOM documents
     (assets): the WORST known value counts. When any of them is unknown (no asset linked, or the field not set)
     the input is reported unknown and its multiplier is max(1.00, worst known): an unknown never lowers the risk
     (unknown is not treated as safe).
  4. Score = clamp(round_half_up((B + E) x criticality x exposure), 0, 100), in exact decimal arithmetic (the SQL
     mirror uses PostgreSQL numeric, so both round identically).
Level: >= 85 critical, >= 65 high, >= 40 medium, otherwise low; a KEV listing raises the level to at least high.
Special levels (no score):
  * not_affected / fixed - an analyst decision (the effective VEX status) says so. Imported statements never do.
  * undetermined - no CVSS score of any kind and no KEV listing (missing data is never scored as 0).
    With a KEV listing but no CVSS the level is "high" (the floor) and still no score.
Precision: the numeric score is reported ONLY when severity, criticality and exposure are all known ("complete");
otherwise the level is reported as provisional, the score is withheld and the unknown inputs are listed.
Match confidence does not change the score; it is reported as the certainty of the result and used as the
tie-break when ranking (confirmed before probable before insufficient information).

`sort_value` is the internal, always-defined ranking key used by the API (the SQL mirror in
repository.risk_sql computes the same value; tests prove parity). It is never shown as a score.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal

CRITICALITY_FACTOR = {"critical": Decimal("1.25"), "high": Decimal("1.10"), "medium": Decimal("1.00"), "low": Decimal("0.80")}
EXPOSURE_FACTOR = {"internet_facing": Decimal("1.20"), "internal": Decimal("0.90"), "isolated": Decimal("0.70")}
ONE = Decimal("1.00")
KEV_POINTS = 25
EPSS_HIGH, EPSS_HIGH_POINTS = 0.5, 15
EPSS_ELEVATED, EPSS_ELEVATED_POINTS = 0.1, 8
LEVEL_THRESHOLDS = (("critical", 85), ("high", 65), ("medium", 40))
LEVELS = ("critical", "high", "medium", "low", "undetermined", "not_affected", "fixed")
# Ranking order of levels (lower = earlier in a "highest risk first" list).
LEVEL_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "undetermined": 4, "fixed": 5, "not_affected": 6}
MATCH_ORDER = {"confirmed": 0, "probable": 1, "insufficient_information": 2}
SUPPRESSING_VEX = ("not_affected", "fixed")


@dataclass(frozen=True)
class RiskInputs:
    source_score: float | None = None           # highest source-supplied CVSS base score
    calculated_score: float | None = None       # highest score calculated from a stored vector
    kev_listed: bool = False
    kev_data_available: bool = False            # any KEV catalogue imported at all
    epss: float | None = None
    epss_data_available: bool = False
    criticality: str | None = None              # None = unknown (for at least one of the component's assets)
    exposure: str | None = None                 # None = unknown
    criticality_known_worst: str | None = None  # worst known value when `criticality` is unknown (partial context)
    exposure_known_worst: str | None = None
    match_class: str | None = None
    effective_vex_status: str | None = None     # analyst decision only (effective_source == "analyst")
    vex_review_state: str | None = None         # for the explanation only (stale, conflicting, awaiting_review, ...)


@dataclass
class RiskResult:
    level: str
    score: int | None                           # only when complete
    complete: bool
    provisional: bool
    sort_value: int                             # internal ranking key (higher = riskier); never displayed
    severity_score: float | None
    severity_origin: str | None                 # source | calculated | None
    exploit: str                                # kev | epss_high | epss_elevated | none_known | no_data
    certainty: str | None                       # the match class
    unknowns: list[str] = field(default_factory=list)
    factors: list[str] = field(default_factory=list)
    explanation: str = ""


def factor(table: dict[str, Decimal], value: str | None, known_worst: str | None) -> Decimal:
    """The multiplier of a known value; for an unknown one max(1.00, worst known) - never below neutral."""
    if value is not None:
        return table[value]
    if known_worst is not None:
        return max(ONE, table[known_worst])
    return ONE


def raw_score(severity: float | None, points: int, crit: Decimal, expo: Decimal) -> int:
    value = ((Decimal(str(severity if severity is not None else 0)) * 10 + points) * crit * expo)
    return max(0, min(100, int(value.quantize(Decimal("1"), rounding=ROUND_HALF_UP))))


def effective_severity(source_score: float | None, calculated_score: float | None) -> tuple[float | None, str | None]:
    if source_score is not None:
        return source_score, "source"
    if calculated_score is not None:
        return calculated_score, "calculated"
    return None, None


def exploit_points(kev_listed: bool, epss: float | None) -> tuple[int, str | None]:
    if kev_listed:
        return KEV_POINTS, "kev"
    if epss is not None and epss >= EPSS_HIGH:
        return EPSS_HIGH_POINTS, "epss_high"
    if epss is not None and epss >= EPSS_ELEVATED:
        return EPSS_ELEVATED_POINTS, "epss_elevated"
    return 0, None


def level_for(score: int, kev_listed: bool) -> str:
    level = next((name for name, threshold in LEVEL_THRESHOLDS if score >= threshold), "low")
    if kev_listed and LEVEL_ORDER[level] > LEVEL_ORDER["high"]:
        level = "high"
    return level


def assess(i: RiskInputs) -> RiskResult:
    severity, origin = effective_severity(i.source_score, i.calculated_score)
    points, exploit = exploit_points(i.kev_listed, i.epss)
    if exploit is None:
        exploit = "none_known" if (i.kev_data_available or i.epss_data_available) else "no_data"
    crit = factor(CRITICALITY_FACTOR, i.criticality, i.criticality_known_worst)
    expo = factor(EXPOSURE_FACTOR, i.exposure, i.exposure_known_worst)
    unknowns = [name for name, value in (("severity", severity), ("asset_criticality", i.criticality),
                                         ("asset_exposure", i.exposure)) if value is None]
    if not (i.kev_data_available or i.epss_data_available):
        unknowns.append("exploitation_data")
    raw = raw_score(severity, points, crit, expo)
    factors: list[str] = []

    if i.effective_vex_status in SUPPRESSING_VEX:
        level = i.effective_vex_status
        result = RiskResult(level=level, score=None, complete=False, provisional=False, sort_value=-1,
                            severity_score=severity, severity_origin=origin, exploit=exploit, certainty=i.match_class,
                            unknowns=unknowns)
        factors.append(f"analyst decision: {level.replace('_', ' ')}")
        result.factors = factors
        result.explanation = _explain(result, i, crit, expo, points)
        return result

    if severity is None:
        level = "high" if i.kev_listed else "undetermined"
        # Sort just after the scored rows of the same level: KEV without CVSS ranks with "high".
        sort_value = points if i.kev_listed else 0
        result = RiskResult(level=level, score=None, complete=False, provisional=True, sort_value=sort_value,
                            severity_score=None, severity_origin=None, exploit=exploit, certainty=i.match_class,
                            unknowns=unknowns)
    else:
        complete = i.criticality is not None and i.exposure is not None
        level = level_for(raw, i.kev_listed)
        result = RiskResult(level=level, score=raw if complete else None, complete=complete, provisional=not complete,
                            sort_value=raw, severity_score=severity, severity_origin=origin, exploit=exploit,
                            certainty=i.match_class, unknowns=unknowns)
    result.factors = factors
    result.explanation = _explain(result, i, crit, expo, points)
    return result


def _explain(r: RiskResult, i: RiskInputs, crit: Decimal, expo: Decimal, points: int) -> str:
    parts: list[str] = []
    if r.level in SUPPRESSING_VEX:
        parts.append(f"An analyst decided this component is {r.level.replace('_', ' ')} for this vulnerability; "
                     "it is not ranked as an open risk (the decision can be reopened).")
    if r.severity_score is None:
        parts.append("No CVSS score is available from any source or vector, so no score is calculated "
                     "(missing data is not treated as low).")
    else:
        origin = "supplied by a source" if r.severity_origin == "source" else "calculated from the CVSS vector"
        parts.append(f"CVSS {r.severity_score:.1f} ({origin}).")
    if r.exploit == "kev":
        parts.append("Listed in the CISA Known Exploited Vulnerabilities catalogue (+25; level at least high).")
    elif r.exploit in ("epss_high", "epss_elevated"):
        parts.append(f"EPSS probability {i.epss:.3f} (+{points}).")
    elif r.exploit == "none_known":
        parts.append("No exploitation evidence in the imported KEV/EPSS data (absence of evidence is not safety).")
    else:
        parts.append("No KEV or EPSS data has been imported, so exploitation is unknown.")
    if i.criticality:
        parts.append(f"Asset criticality {i.criticality} (x{crit:.2f}).")
    elif i.criticality_known_worst:
        parts.append(f"Asset criticality partly unknown (worst known {i.criticality_known_worst}; x{crit:.2f}, not lowered).")
    else:
        parts.append("Asset criticality unknown (not lowered).")
    if i.exposure:
        parts.append(f"Asset exposure {i.exposure.replace('_', ' ')} (x{expo:.2f}).")
    elif i.exposure_known_worst:
        parts.append(f"Asset exposure partly unknown (worst known {i.exposure_known_worst.replace('_', ' ')}; "
                     f"x{expo:.2f}, not lowered).")
    else:
        parts.append("Asset exposure unknown (not lowered).")
    if i.match_class and i.match_class != "confirmed":
        parts.append(f"Match confidence: {i.match_class.replace('_', ' ')} - the component may not be affected; "
                     "the risk applies only if the match is right.")
    if i.vex_review_state in ("stale", "conflicting", "awaiting_review", "reopened"):
        parts.append(f"VEX review state: {i.vex_review_state.replace('_', ' ')} (imported statements are advisory "
                     "and do not change the risk).")
    elif i.effective_vex_status in ("affected", "under_investigation"):
        parts.append(f"Analyst decision: {i.effective_vex_status.replace('_', ' ')}.")
    if r.level not in SUPPRESSING_VEX:
        if r.complete:
            parts.append(f"Contextual risk {r.score}/100: {r.level}.")
        elif r.severity_score is not None:
            parts.append(f"Contextual risk level {r.level} (provisional: "
                         f"{', '.join(u.replace('_', ' ') for u in r.unknowns if u != 'exploitation_data')} unknown; "
                         "no score is shown).")
        else:
            parts.append(f"Contextual risk level {r.level}.")
    return " ".join(parts)


def rank_key(r: RiskResult, canonical_id: str) -> tuple:
    """Deterministic 'highest risk first' ordering: level, then the internal value, then match certainty, then id."""
    return (LEVEL_ORDER[r.level], -r.sort_value, MATCH_ORDER.get(r.certainty or "", 3), canonical_id)
