"""Phase 2 completion, workstream A: contextual risk model (pure, `pytest --noconftest`)."""
from __future__ import annotations

import itertools

import pytest

from app.modules.sbom_vulnerabilities.risk import (
    CRITICALITY_FACTOR, EXPOSURE_FACTOR, LEVEL_ORDER, RiskInputs, assess, rank_key, raw_score,
)

FULL = dict(criticality="medium", exposure="internal", kev_data_available=True, epss_data_available=True, match_class="confirmed")


def test_complete_inputs_give_a_score_and_level():
    r = assess(RiskInputs(source_score=9.8, criticality="critical", exposure="internet_facing", kev_listed=True,
                          kev_data_available=True, match_class="confirmed"))
    assert (r.level, r.score, r.complete, r.provisional, r.unknowns) == ("critical", 100, True, False, [])


@pytest.mark.parametrize("severity, expected", [(8.5, "critical"), (8.4, "high"), (6.5, "high"), (6.4, "medium"),
                                                (4.0, "medium"), (3.9, "low"), (0.0, "low")])
def test_level_boundaries_with_neutral_context(severity, expected):
    r = assess(RiskInputs(source_score=severity, criticality="medium", exposure="internet_facing",
                          kev_data_available=True, epss_data_available=True, match_class="confirmed"))
    # x1.00 x1.20 shifts the score; recompute the expectation from the documented formula to test the thresholds
    score = raw_score(severity, 0, CRITICALITY_FACTOR["medium"], EXPOSURE_FACTOR["internet_facing"])
    level = "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 40 else "low"
    assert (r.score, r.level) == (score, level)
    neutral = assess(RiskInputs(source_score=severity, criticality="medium", exposure=None))
    assert neutral.sort_value == round(severity * 10)
    assert neutral.level == expected


def test_half_up_rounding_is_exact_decimal():
    # 5.5 x 10 x 0.90 = 49.5 exactly -> 50 (float arithmetic would give 49.49999...)
    assert raw_score(5.5, 0, CRITICALITY_FACTOR["medium"], EXPOSURE_FACTOR["internal"]) == 50
    assert raw_score(9.9, 25, CRITICALITY_FACTOR["critical"], EXPOSURE_FACTOR["internet_facing"]) == 100     # clamped


def test_missing_severity_is_undetermined_never_zero_or_low():
    r = assess(RiskInputs(**FULL))
    assert (r.level, r.score, r.severity_score) == ("undetermined", None, None) and "severity" in r.unknowns
    assert "not treated as low" in r.explanation


def test_kev_without_severity_is_high_without_a_score():
    r = assess(RiskInputs(kev_listed=True, kev_data_available=True))
    assert (r.level, r.score, r.exploit) == ("high", None, "kev")


def test_kev_raises_a_low_score_to_high():
    r = assess(RiskInputs(source_score=2.0, criticality="low", exposure="isolated", kev_listed=True, kev_data_available=True))
    assert r.score == raw_score(2.0, 25, CRITICALITY_FACTOR["low"], EXPOSURE_FACTOR["isolated"]) and r.level == "high"


@pytest.mark.parametrize("epss, points, exploit", [(0.5, 15, "epss_high"), (0.99, 15, "epss_high"), (0.1, 8, "epss_elevated"),
                                                   (0.0999, 0, "none_known"), (None, 0, "none_known")])
def test_epss_thresholds(epss, points, exploit):
    r = assess(RiskInputs(source_score=5.0, epss=epss, **FULL))
    assert r.exploit == exploit and r.score == raw_score(5.0, points, CRITICALITY_FACTOR["medium"], EXPOSURE_FACTOR["internal"])


def test_no_exploit_data_imported_is_reported_unknown_not_safe():
    r = assess(RiskInputs(source_score=5.0, criticality="medium", exposure="internal"))
    assert r.exploit == "no_data" and "exploitation_data" in r.unknowns and "exploitation is unknown" in r.explanation


@pytest.mark.parametrize("severity", [1.0, 4.5, 7.3, 9.8])
def test_unknown_context_never_lowers_the_risk(severity):
    unknown = assess(RiskInputs(source_score=severity))
    for crit, expo in itertools.product(CRITICALITY_FACTOR, EXPOSURE_FACTOR):
        known = assess(RiskInputs(source_score=severity, criticality=crit, exposure=expo))
        if CRITICALITY_FACTOR[crit] >= 1 and EXPOSURE_FACTOR[expo] >= 1:
            assert known.sort_value >= unknown.sort_value
    assert unknown.score is None and unknown.provisional and {"asset_criticality", "asset_exposure"} <= set(unknown.unknowns)


def test_partial_context_uses_the_worst_known_but_never_below_neutral():
    partial_low = assess(RiskInputs(source_score=6.0, criticality_known_worst="low", exposure_known_worst="isolated"))
    neutral = assess(RiskInputs(source_score=6.0))
    assert partial_low.sort_value == neutral.sort_value == 60                       # low/isolated known elsewhere: not lowered
    partial_high = assess(RiskInputs(source_score=6.0, criticality_known_worst="critical", exposure_known_worst="internet_facing"))
    assert partial_high.sort_value == raw_score(6.0, 0, CRITICALITY_FACTOR["critical"], EXPOSURE_FACTOR["internet_facing"])
    assert partial_high.score is None and "partly unknown" in partial_high.explanation


def test_source_score_takes_precedence_over_calculated_and_origin_is_reported():
    assert assess(RiskInputs(source_score=5.0, calculated_score=9.0)).severity_origin == "source"
    r = assess(RiskInputs(calculated_score=7.5))
    assert (r.severity_score, r.severity_origin) == (7.5, "calculated") and "calculated from the CVSS vector" in r.explanation


@pytest.mark.parametrize("status", ["not_affected", "fixed"])
def test_only_an_analyst_decision_suppresses(status):
    r = assess(RiskInputs(source_score=9.8, effective_vex_status=status, **FULL))
    assert (r.level, r.score, r.sort_value) == (status, None, -1) and "analyst decided" in r.explanation


@pytest.mark.parametrize("status", ["affected", "under_investigation", None])
def test_other_decisions_and_imported_statements_do_not_change_the_risk(status):
    base = assess(RiskInputs(source_score=7.0, **FULL))
    r = assess(RiskInputs(source_score=7.0, effective_vex_status=status, vex_review_state="awaiting_review", **FULL))
    assert (r.level, r.score) == (base.level, base.score)


def test_match_confidence_is_reported_and_used_only_as_tie_break():
    confirmed = assess(RiskInputs(source_score=7.0, **FULL))
    probable = assess(RiskInputs(source_score=7.0, **(FULL | {"match_class": "probable"})))
    assert confirmed.score == probable.score and probable.certainty == "probable" and "may not be affected" in probable.explanation
    assert rank_key(confirmed, "CVE-2") < rank_key(probable, "CVE-1")


def test_ranking_is_deterministic_and_total():
    results = [(assess(RiskInputs(source_score=s, kev_listed=k, kev_data_available=True, criticality=c, exposure="internal",
                                  match_class=m)), f"CVE-2099-{i:04d}")
               for i, (s, k, c, m) in enumerate(itertools.product([None, 3.0, 7.0, 9.8], [False, True], ["low", "critical"],
                                                                 ["confirmed", "insufficient_information"]))]
    first = sorted(results, key=lambda x: rank_key(*x))
    assert first == sorted(reversed(results), key=lambda x: rank_key(*x))
    levels = [LEVEL_ORDER[r.level] for r, _ in first]
    assert levels == sorted(levels)


def test_invalid_context_values_are_rejected():
    with pytest.raises(KeyError):
        assess(RiskInputs(source_score=5.0, criticality="extreme"))
