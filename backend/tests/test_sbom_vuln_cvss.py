"""Phase 2 completion, workstream B: CVSS base-score calculation from vectors (pure, `pytest --noconftest`).

Expected scores are the values published by the FIRST calculators / NVD for these exact vectors.
"""
from __future__ import annotations

import pytest

from app.modules.sbom.vulnerabilities.cvss import calculate, severity_band


@pytest.mark.parametrize("vector, score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C", 9.8),      # temporal metrics ignored for BASE
])
def test_v3_base_scores(vector, score):
    result = calculate(vector)
    assert result.score == score and result.reason is None and result.version == vector[5:8]


@pytest.mark.parametrize("vector, score", [
    ("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5), ("AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0), ("AV:N/AC:M/Au:N/C:N/I:P/A:N", 4.3),
    ("(AV:L/AC:L/Au:N/C:C/I:C/A:C)", 7.2), ("AV:N/AC:L/Au:N/C:N/I:N/A:N", 0.0), ("AV:N/AC:L/Au:N/C:P/I:N/A:N/E:POC", 5.0),
])
def test_v2_base_scores(vector, score):
    result = calculate(vector, "2.0")
    assert (result.version, result.score, result.reason) == ("2.0", score, None)


def test_v31_roundup_is_float_safe():
    # The v3.1 Roundup exists because naive ceil() turns 4.000000000000001 into 4.1.
    from app.modules.sbom.vulnerabilities.cvss import _roundup_31
    assert _roundup_31(4.000000000000001) == 4.0
    assert _roundup_31(4.02) == 4.1


@pytest.mark.parametrize("vector, stated, reason", [
    (None, None, "cvss_vector_missing"), ("", None, "cvss_vector_missing"), ("   ", "3.1", "cvss_vector_missing"),
    ("CVSS:3.1/AV:N/AC:L", None, "cvss_missing_base_metric"),
    ("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", None, "cvss_invalid_metric_value"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:1", None, "cvss_unknown_metric"),
    ("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", None, "cvss_vector_malformed"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:Q", None, "cvss_invalid_metric_value"),
    ("CVSS:3.1/", None, "cvss_vector_malformed"), ("CVSS:3.1/AV", None, "cvss_vector_malformed"),
    ("CVSS:5.0/AV:N", None, "cvss_unsupported_version"),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.1", "cvss_version_mismatch"),
    ("AV:N/AC:L/Au:N/C:P/I:P/A:P", "3.1", "cvss_version_mismatch"),
    ("AV:N/AC:L/Au:X/C:P/I:P/A:P", "2.0", "cvss_invalid_metric_value"),
    ("garbage", None, "cvss_vector_malformed"),
    ("CVSS:3.1/" + "AV:N/" * 80, None, "cvss_vector_too_long"),
])
def test_invalid_vectors_never_score_and_never_zero(vector, stated, reason):
    result = calculate(vector, stated)
    assert result.score is None and result.reason == reason and not result.calculated


def test_v4_is_recognised_but_not_calculated():
    result = calculate("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "4.0")
    assert (result.version, result.score, result.reason) == ("4.0", None, "cvss_v4_calculation_unsupported")


@pytest.mark.parametrize("score, band", [(None, "unscored"), (0.0, "low"), (3.9, "low"), (4.0, "medium"), (6.9, "medium"),
                                         (7.0, "high"), (8.9, "high"), (9.0, "critical"), (10.0, "critical")])
def test_severity_band_matches_the_list_filter(score, band):
    from app.modules.sbom_vulnerabilities.repository import severity_band as list_band
    assert severity_band(score) == band == list_band(score)
