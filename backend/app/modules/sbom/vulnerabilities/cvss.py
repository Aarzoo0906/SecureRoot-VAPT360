"""CVSS base-score calculation from a vector string (Phase 2 completion, workstream B).

Pure and database-free. Used when a source supplies a CVSS vector but no base score (OSV stores vectors
only), so a record is not shown as "unscored" when its own vector defines the score. The calculated score
is always kept apart from a source-supplied one (`vuln_severities.calculated_base_score` vs `base_score`);
nothing here ever overrides what a source stated.

Supported: CVSS v2.0, v3.0 and v3.1 base scores, computed exactly as the FIRST specifications define them
(v3.1 uses the specification's floating-point-safe Roundup; v3.0 the simple round-up to one decimal; v2 rounds
to one decimal). CVSS v4.0 is NOT calculated: its base score comes from the specification's MacroVector
lookup tables, which this module does not carry. A v4.0 vector without a source score stays unscored with the
reason `cvss_v4_calculation_unsupported`; the vector itself is kept and shown.

Validation is strict: the version prefix must agree with the stated version, every base metric must be
present exactly once with an allowed value, optional temporal/environmental metrics must be known keys with
allowed values (they are validated but do not change the BASE score), and nothing else may appear. Any
violation returns a result with no score and a fixed reason code; a malformed vector is never treated as 0.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

MAX_VECTOR_LENGTH = 300


@dataclass(frozen=True)
class CvssResult:
    version: str | None
    score: float | None                 # None when not calculable
    reason: str | None = None           # fixed code when score is None

    @property
    def calculated(self) -> bool:
        return self.score is not None


# ---------------------------------------------------------------- v3.x
_V3_BASE: dict[str, dict[str, float | str]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": "N", "L": "L", "H": "H"},          # value depends on Scope
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": "U", "C": "C"},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_V3_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_V3_OPTIONAL: dict[str, frozenset[str]] = {
    "E": frozenset("XUPFH"), "RL": frozenset("XOTWU"), "RC": frozenset("XURC"),
    "CR": frozenset("XLMH"), "IR": frozenset("XLMH"), "AR": frozenset("XLMH"),
    "MAV": frozenset("XNALP"), "MAC": frozenset("XLH"), "MPR": frozenset("XNLH"), "MUI": frozenset("XNR"),
    "MS": frozenset("XUC"), "MC": frozenset("XNLH"), "MI": frozenset("XNLH"), "MA": frozenset("XNLH"),
}

# ---------------------------------------------------------------- v2
_V2_BASE: dict[str, dict[str, float]] = {
    "AV": {"L": 0.395, "A": 0.646, "N": 1.0},
    "AC": {"H": 0.35, "M": 0.61, "L": 0.71},
    "Au": {"M": 0.45, "S": 0.56, "N": 0.704},
    "C": {"N": 0.0, "P": 0.275, "C": 0.660},
    "I": {"N": 0.0, "P": 0.275, "C": 0.660},
    "A": {"N": 0.0, "P": 0.275, "C": 0.660},
}
_V2_OPTIONAL: dict[str, frozenset[str]] = {
    "E": frozenset({"U", "POC", "F", "H", "ND"}), "RL": frozenset({"OF", "TF", "W", "U", "ND"}),
    "RC": frozenset({"UC", "UR", "C", "ND"}), "CDP": frozenset({"N", "L", "LM", "MH", "H", "ND"}),
    "TD": frozenset({"N", "L", "M", "H", "ND"}), "CR": frozenset({"L", "M", "H", "ND"}),
    "IR": frozenset({"L", "M", "H", "ND"}), "AR": frozenset({"L", "M", "H", "ND"}),
}


def _pairs(body: str) -> dict[str, str] | None:
    """'K:V/K:V' -> dict, or None on syntax error or a duplicate key."""
    out: dict[str, str] = {}
    for part in body.split("/"):
        key, sep, value = part.partition(":")
        if not sep or not key or not value or key in out:
            return None
        out[key] = value
    return out


def _roundup_31(value: float) -> float:
    """CVSS v3.1 Roundup (specification appendix A): smallest one-decimal number >= value, float-safe."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _roundup_30(value: float) -> float:
    return math.ceil(value * 10) / 10.0


def _v3(version: str, metrics: dict[str, str]) -> CvssResult:
    for key in metrics:
        if key not in _V3_BASE and key not in _V3_OPTIONAL:
            return CvssResult(version, None, "cvss_unknown_metric")
    for key, allowed in _V3_BASE.items():
        if key not in metrics:
            return CvssResult(version, None, "cvss_missing_base_metric")
        if metrics[key] not in allowed:
            return CvssResult(version, None, "cvss_invalid_metric_value")
    for key, allowed in _V3_OPTIONAL.items():
        if key in metrics and metrics[key] not in allowed:
            return CvssResult(version, None, "cvss_invalid_metric_value")
    scope = metrics["S"]
    av, ac, ui = (float(_V3_BASE[k][metrics[k]]) for k in ("AV", "AC", "UI"))
    pr = _V3_PR[scope][metrics["PR"]]
    c, i, a = (float(_V3_BASE[k][metrics[k]]) for k in ("C", "I", "A"))
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = 8.22 * av * ac * pr * ui
    roundup = _roundup_31 if version == "3.1" else _roundup_30
    if impact <= 0:
        return CvssResult(version, 0.0)
    if scope == "U":
        return CvssResult(version, roundup(min(impact + exploitability, 10)))
    return CvssResult(version, roundup(min(1.08 * (impact + exploitability), 10)))


def _round1(value: float) -> float:
    """Round half up to one decimal (CVSS v2 'round_to_1_decimal'), without float drift on .x5 values."""
    return math.floor(value * 10 + 0.5 + 1e-9) / 10.0


def _v2(metrics: dict[str, str]) -> CvssResult:
    for key in metrics:
        if key not in _V2_BASE and key not in _V2_OPTIONAL:
            return CvssResult("2.0", None, "cvss_unknown_metric")
    for key, allowed in _V2_BASE.items():
        if key not in metrics:
            return CvssResult("2.0", None, "cvss_missing_base_metric")
        if metrics[key] not in allowed:
            return CvssResult("2.0", None, "cvss_invalid_metric_value")
    for key, allowed in _V2_OPTIONAL.items():
        if key in metrics and metrics[key] not in allowed:
            return CvssResult("2.0", None, "cvss_invalid_metric_value")
    av, ac, au, c, i, a = (_V2_BASE[k][metrics[k]] for k in ("AV", "AC", "Au", "C", "I", "A"))
    impact = 10.41 * (1 - (1 - c) * (1 - i) * (1 - a))
    exploitability = 20 * av * ac * au
    f = 0.0 if impact == 0 else 1.176
    return CvssResult("2.0", max(0.0, _round1(((0.6 * impact) + (0.4 * exploitability) - 1.5) * f)))


def calculate(vector: str | None, stated_version: str | None = None) -> CvssResult:
    """Base score of `vector`. `stated_version` (as the catalogue stored it) must agree with the vector."""
    if not isinstance(vector, str) or not vector.strip():
        return CvssResult(stated_version, None, "cvss_vector_missing")
    vector = vector.strip()
    if len(vector) > MAX_VECTOR_LENGTH:
        return CvssResult(stated_version, None, "cvss_vector_too_long")
    if vector.startswith("CVSS:"):
        prefix, _, body = vector.partition("/")
        version = prefix[5:]
        if version not in ("3.0", "3.1", "4.0"):
            return CvssResult(stated_version, None, "cvss_unsupported_version")
        if stated_version is not None and stated_version != version:
            return CvssResult(stated_version, None, "cvss_version_mismatch")
        if version == "4.0":
            return CvssResult("4.0", None, "cvss_v4_calculation_unsupported")
        metrics = _pairs(body) if body else None
        if metrics is None:
            return CvssResult(version, None, "cvss_vector_malformed")
        return _v3(version, metrics)
    # CVSS v2 has no prefix; NVD sometimes wraps it in parentheses.
    if stated_version not in (None, "2.0"):
        return CvssResult(stated_version, None, "cvss_version_mismatch")
    body = vector[1:-1] if vector.startswith("(") and vector.endswith(")") else vector
    metrics = _pairs(body)
    if metrics is None:
        return CvssResult("2.0", None, "cvss_vector_malformed")
    return _v2(metrics)


def severity_band(score: float | None) -> str:
    """Qualitative band of a 0.0-10.0 score; the same half-open bands as the vulnerability list filter
    (0.0 grouped with low). 'unscored' when there is no score."""
    if score is None:
        return "unscored"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"
