"""OSV range events and NVD version bounds (checkpoint 2A.2). Database-free: run with --noconftest."""
from __future__ import annotations

import pytest

from app.modules.sbom.vulnerabilities.classification import Reason
from app.modules.sbom.vulnerabilities.ranges import (
    NvdBounds, OsvAffected, OsvRange, Status, evaluate_nvd_bounds, evaluate_osv_affected, evaluate_osv_range, numeric_dotted,
)
from app.modules.sbom.vulnerabilities.versions import InvalidVersion, scheme_for_ecosystem

A, N, U = Status.AFFECTED, Status.NOT_AFFECTED, Status.UNDETERMINED


def semver(*events):
    return OsvRange("SEMVER", tuple(events))


def eco(*events):
    return OsvRange("ECOSYSTEM", tuple(events))


# ---------------------------------------------------------------- OSV events and boundaries

@pytest.mark.parametrize("version,expected", [
    ("0.9.9", N), ("1.0.0", A), ("1.4.9", A), ("1.5.0-rc.1", A), ("1.5.0", N), ("2.0.0", N)])
def test_introduced_is_inclusive_and_fixed_is_exclusive(version, expected):
    r = semver(("introduced", "1.0.0"), ("fixed", "1.5.0"))
    assert evaluate_osv_range(version, "npm", r).status is expected


@pytest.mark.parametrize("version,expected", [("0.0.1", A), ("1.0.0-alpha", A), ("2.3.4", A), ("2.3.5", N)])
def test_introduced_zero_means_from_the_beginning(version, expected):
    assert evaluate_osv_range(version, "npm", semver(("introduced", "0"), ("fixed", "2.3.5"))).status is expected


@pytest.mark.parametrize("version,expected", [("1.0.0", A), ("1.3.0", A), ("1.3.1", N)])
def test_last_affected_is_inclusive(version, expected):
    out = evaluate_osv_range(version, "npm", semver(("introduced", "1.0.0"), ("last_affected", "1.3.0")))
    assert out.status is expected
    assert out.fixed_in is None                                   # last_affected never invents a fix


@pytest.mark.parametrize("version,expected", [("1.9.9", A), ("2.0.0", N), ("3.0.0", N)])
def test_limit_is_an_exclusive_upper_bound(version, expected):
    assert evaluate_osv_range(version, "npm", semver(("introduced", "1.0.0"), ("limit", "2.0.0"))).status is expected


@pytest.mark.parametrize("version,expected", [("0.9.0", N), ("1.0.0", A), ("99.0.0", A)])
def test_limit_star_is_infinity_per_osv_schema(version, expected):
    # Regression (2A.3): "limit": "*" was treated as an unparseable bound (PROBABLE) instead of "no limit".
    out = evaluate_osv_range(version, "npm", semver(("introduced", "1.0.0"), ("limit", "*")))
    assert out.status is expected


@pytest.mark.parametrize("version,expected", [("1.2.0", A), ("1.7.0", N), ("2.1.0", A), ("2.5.0", N), ("3.0.0", A)])
def test_several_intervals_and_unsorted_source_events(version, expected):
    r = semver(("fixed", "2.5.0"), ("introduced", "3.0.0"), ("introduced", "1.0.0"), ("introduced", "2.0.0"), ("fixed", "1.5.0"))
    assert evaluate_osv_range(version, "npm", r).status is expected


def test_fixed_in_is_the_fix_closing_the_interval_and_fixed_versions_come_only_from_fixed_events():
    r = semver(("introduced", "1.0.0"), ("fixed", "1.5.0"), ("introduced", "2.0.0"), ("fixed", "2.5.0"))
    out = evaluate_osv_range("2.1.0", "npm", r)
    assert out.status is A and out.fixed_in == "2.5.0" and out.fixed_versions == ["1.5.0", "2.5.0"]
    assert out.matched["introduced"] == "2.0.0" and out.matched["upper_bound"] == {"fixed": "2.5.0"}
    assert evaluate_osv_range("3.0.0", "npm", r).fixed_in is None


def test_ecosystem_ranges_use_the_ecosystem_comparator():
    pypi = eco(("introduced", "0"), ("fixed", "2.0rc1"))
    assert evaluate_osv_range("2.0b3", "PyPI", pypi).status is A                  # PEP 440 pre-release order
    assert evaluate_osv_range("2.0", "PyPI", pypi).status is N
    assert evaluate_osv_range("1!0.1", "PyPI", pypi).status is N                  # epoch 1 > every epoch-0 version
    maven = eco(("introduced", "2.0-beta9"), ("fixed", "2.15.0"))
    assert evaluate_osv_range("2.14.1", "Maven", maven).status is A
    assert evaluate_osv_range("2.15.0.Final", "Maven", maven).status is N
    assert evaluate_osv_range("2.0-alpha1", "Maven", maven).status is N
    assert evaluate_osv_range("2.0-rc1", "Maven", maven).comparator == "maven"


def test_go_semver_ranges_handle_v_prefixes_and_pseudo_versions():
    r = semver(("introduced", "0"), ("fixed", "1.8.1"))
    assert evaluate_osv_range("v1.8.0", "Go", r).status is A
    assert evaluate_osv_range("v0.0.0-20191109021931-daa7c04131f5", "Go", r).status is A
    assert evaluate_osv_range("v1.8.1", "Go", r).status is N


def test_git_ranges_are_never_evaluated_as_versions():
    out = evaluate_osv_range("1.2.3", "npm", OsvRange("GIT", (("introduced", "0"), ("fixed", "abc123")), "https://example.com/r.git"))
    assert out.status is U and out.reasons == [Reason.GIT_RANGE_NOT_EVALUATED]


@pytest.mark.parametrize("range_type", ["RANGE", "semver2", "", "DEBIAN"])
def test_unsupported_range_types_are_undetermined(range_type):
    out = evaluate_osv_range("1.0.0", "npm", OsvRange(range_type, (("introduced", "0"),)))
    assert out.status is U and out.reasons == [Reason.UNSUPPORTED_RANGE_TYPE]


def test_ecosystem_ranges_without_a_comparator_are_undetermined():
    out = evaluate_osv_range("1.0.0", "Hex", eco(("introduced", "0"), ("fixed", "1.0.1")))
    assert out.status is U and out.reasons == [Reason.UNSUPPORTED_ECOSYSTEM_SEMANTICS]


@pytest.mark.parametrize("events", [(("introduced", "0"), ("fixed", "not.a.version")), (("introduced", "1.x"),),
                                    (("fixd", "1.0.0"),), ()])
def test_unparseable_or_malformed_events_are_undetermined(events):
    out = evaluate_osv_range("1.0.0", "npm", OsvRange("SEMVER", events))
    assert out.status is U and out.reasons == [Reason.RANGE_BOUND_UNPARSEABLE]


def test_unparseable_component_version_is_undetermined_not_lexically_compared():
    out = evaluate_osv_range("1:2.3-1ubuntu1", "npm", semver(("introduced", "0"), ("fixed", "9.0.0")))
    assert out.status is U and out.reasons == [Reason.UNPARSEABLE_VERSION]


# ---------------------------------------------------------------- whole affected entries

def test_explicit_versions_list_matches_exactly_or_by_comparator_equality():
    entry = OsvAffected("PyPI", "demo", versions=("1.0", "1.0.1"))
    out = evaluate_osv_affected("1.0.0", entry)                                   # PEP 440: 1.0.0 == 1.0
    assert out.status is A and out.reasons == [Reason.VERSION_IN_EXPLICIT_LIST] and out.matched["version"] == "1.0"
    assert out.reliable
    assert evaluate_osv_affected("1.1", entry).status is N


def test_explicit_list_in_an_ecosystem_without_comparator_is_not_reliable():
    entry = OsvAffected("Hex", "phoenix", versions=("7.0.4",))
    hit = evaluate_osv_affected("7.0.4", entry)
    assert hit.status is A and not hit.reliable and Reason.LIST_ONLY_ECOSYSTEM in hit.reasons
    miss = evaluate_osv_affected("7.0.5", entry)
    assert miss.status is U and Reason.UNSUPPORTED_ECOSYSTEM_SEMANTICS in miss.reasons


def test_truncated_version_list_leaves_a_miss_undetermined():
    entry = OsvAffected("npm", "demo", versions=("1.0.0",), versions_truncated=True)
    assert evaluate_osv_affected("1.0.0", entry).status is A
    out = evaluate_osv_affected("1.0.1", entry)
    assert out.status is U and out.reasons == [Reason.VERSIONS_LIST_TRUNCATED]


def test_entry_without_ranges_or_versions_has_no_applicability_data():
    out = evaluate_osv_affected("1.0.0", OsvAffected("npm", "demo"))
    assert out.status is U and out.reasons == [Reason.NO_APPLICABILITY_DATA]


# ---------------------------------------------------------------- MATCH-1 (2026-12-09): uncomparable list misses

def _unparseable(ecosystem, value):
    """Guard: the test value really is refused by the ecosystem's comparator (no accidental pass)."""
    with pytest.raises(InvalidVersion):
        scheme_for_ecosystem(ecosystem).parse(value)
    return value


def test_match1_unparseable_component_against_a_versions_only_entry_is_undetermined_not_not_affected():
    version = _unparseable("PyPI", "1.0.x")
    out = evaluate_osv_affected(version, OsvAffected("PyPI", "demo", versions=("1.0",)))
    assert out.status is U and out.reasons == [Reason.UNPARSEABLE_VERSION]


def test_match1_exact_string_in_the_list_still_matches_even_when_unparseable():
    version = _unparseable("PyPI", "1.0.x")
    out = evaluate_osv_affected(version, OsvAffected("PyPI", "demo", versions=("1.0.x", "2.0")))
    assert out.status is A and out.reasons == [Reason.VERSION_IN_EXPLICIT_LIST]


def test_match1_valid_versions_list_hit_and_miss_are_unchanged():
    entry = OsvAffected("PyPI", "demo", versions=("1.0", "1.0.1"))
    assert evaluate_osv_affected("1.0.1", entry).status is A
    miss = evaluate_osv_affected("1.2", entry)
    assert miss.status is N and miss.reasons == [Reason.VERSION_OUTSIDE_RANGES]


def test_match1_unparseable_component_with_empty_list_keeps_the_no_applicability_reason():
    version = _unparseable("PyPI", "1.0.x")
    out = evaluate_osv_affected(version, OsvAffected("PyPI", "demo"))
    assert out.status is U and out.reasons == [Reason.NO_APPLICABILITY_DATA]


def test_match1_unsupported_ecosystem_keeps_its_own_reason():
    out = evaluate_osv_affected("7.0.x", OsvAffected("Hex", "phoenix", versions=("7.0.4",)))
    assert out.status is U and out.reasons == [Reason.UNSUPPORTED_ECOSYSTEM_SEMANTICS]


def test_match1_unparseable_component_with_ranges_and_list_reports_the_reason_once():
    version = _unparseable("npm", "4.17.x")
    entry = OsvAffected("npm", "lodash", (semver(("introduced", "0"), ("fixed", "4.17.21")),), versions=("4.17.20",))
    out = evaluate_osv_affected(version, entry)
    assert out.status is U and out.reasons == [Reason.UNPARSEABLE_VERSION]


def test_match1_malformed_list_items_are_skipped_without_inventing_a_match():
    entry = OsvAffected("PyPI", "demo", versions=(_unparseable("PyPI", "not a version!"), "1.0"))
    assert evaluate_osv_affected("1.0.0", entry).status is A            # the parseable item still matches (1.0.0 == 1.0)
    assert evaluate_osv_affected("1.1", entry).status is N              # a parseable component is still comparable


@pytest.mark.parametrize("ecosystem,listed,hit,miss", [
    ("Debian:12", "1:2.38.1-5+deb12u3", "1:2.38.1-5+deb12u3", "1:2.38.1-5+deb12u4"),
    ("Rocky Linux:9", "3.2.2-6.el9_5", "3.2.2-6.el9_5", "3.2.2-7.el9_5"),
])
def test_match1_distribution_versions_lists_are_unchanged(ecosystem, listed, hit, miss):
    entry = OsvAffected(ecosystem, "pkg", versions=(listed,))
    assert evaluate_osv_affected(hit, entry).status is A
    assert evaluate_osv_affected(miss, entry).status is N


def test_match1_unparseable_debian_version_against_a_list_is_undetermined():
    version = _unparseable("Debian:12", ":1.0")
    out = evaluate_osv_affected(version, OsvAffected("Debian:12", "pkg", versions=("1.0-1",)))
    assert out.status is U and out.reasons == [Reason.UNPARSEABLE_VERSION]


def test_an_affecting_range_wins_over_an_undetermined_git_range():
    entry = OsvAffected("npm", "demo", (OsvRange("GIT", (("introduced", "0"),)), semver(("introduced", "0"), ("fixed", "2.0.0"))))
    assert evaluate_osv_affected("1.0.0", entry).status is A
    out = evaluate_osv_affected("2.0.0", entry)
    assert out.status is U and out.reasons == [Reason.GIT_RANGE_NOT_EVALUATED]   # the GIT range might still apply


# ---------------------------------------------------------------- NVD bounds

@pytest.mark.parametrize("version,bounds,expected", [
    ("2.0.1", NvdBounds(start_including="2.0.1", end_excluding="2.15.0"), A),
    ("2.0.0", NvdBounds(start_including="2.0.1", end_excluding="2.15.0"), N),
    ("2.15.0", NvdBounds(start_including="2.0.1", end_excluding="2.15.0"), N),
    ("2.14.99", NvdBounds(start_including="2.0.1", end_excluding="2.15.0"), A),
    ("1.0", NvdBounds(start_excluding="1.0"), N),
    ("1.0.1", NvdBounds(start_excluding="1.0"), A),
    ("3.1", NvdBounds(end_including="3.1.0"), A),                     # 3.1 == 3.1.0
    ("3.1.1", NvdBounds(end_including="3.1"), N),
    ("1.10", NvdBounds(end_excluding="1.9"), N),                       # numeric, never lexical
])
def test_nvd_bounds_apply_inclusive_and_exclusive_limits_numerically(version, bounds, expected):
    assert evaluate_nvd_bounds(version, bounds).status is expected


@pytest.mark.parametrize("version,bounds", [("2.14.1-rc1", NvdBounds(end_excluding="2.15.0")),
                                            ("2.14.1", NvdBounds(end_excluding="2.15.0-beta")),
                                            ("r2024a", NvdBounds(start_including="r2023b")), ("", NvdBounds(end_excluding="1"))])
def test_nvd_bounds_with_non_numeric_versions_are_not_compared(version, bounds):
    out = evaluate_nvd_bounds(version, bounds)
    assert out.status is U and out.reasons == [Reason.CPE_VERSION_NOT_COMPARABLE]


def test_numeric_dotted_only_accepts_plain_numbers():
    assert numeric_dotted("1.2.10") == (1, 2, 10) and numeric_dotted("1.0.0") == (1,) and numeric_dotted("0") == (0,)
    for bad in ("1.2a", "v1.2", "1..2", "1.2-1", "", " ", "1.2.3.4.5.6.7.8.9.10.11"):
        assert numeric_dotted(bad) is None
