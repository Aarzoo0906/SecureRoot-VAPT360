"""Phase 2 completion, workstream G: Cargo, RubyGems, NuGet and Composer comparators.

Pure and database-free (`pytest --noconftest`). Each scheme is checked for ordering, equality, pre-release and
build metadata, invalid input, ECOSYSTEM range boundaries (introduced inclusive, fixed exclusive,
last_affected inclusive) and false-positive regressions (never lexical comparison, never CONFIRMED on
something that is not a concrete version).
"""
from __future__ import annotations

import pytest

from app.modules.sbom.vulnerabilities.classification import MatchClass, Reason
from app.modules.sbom.vulnerabilities.matching import ComponentInput, identify_component, match_osv
from app.modules.sbom.vulnerabilities.ranges import OsvAffected, OsvRange, Status, evaluate_osv_range
from app.modules.sbom.vulnerabilities.versions import CARGO, COMPOSER, NUGET, RUBYGEMS, InvalidVersion
from app.modules.sbom.vulnerabilities.versions.base import compare


def ordered(scheme, *versions):
    for a, b in zip(versions, versions[1:]):
        assert compare(scheme, a, b) == -1, (a, b)
        assert compare(scheme, b, a) == 1, (b, a)


# ---------------------------------------------------------------- Cargo (SemVer 2.0, no prefix)

def test_cargo_semver_order_with_prereleases():
    ordered(CARGO, "0.9.9", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
            "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0")


def test_cargo_build_metadata_is_ignored():
    assert compare(CARGO, "1.0.0+build.1", "1.0.0+build.2") == 0


@pytest.mark.parametrize("bad", ["v1.0.0", "1.0", "1", "01.0.0", "1.0.0-", "*", "^1.0", "1.0.x", ""])
def test_cargo_rejects_non_versions(bad):
    with pytest.raises(InvalidVersion):
        CARGO.parse(bad)


# ---------------------------------------------------------------- RubyGems

def test_rubygems_order():
    ordered(RUBYGEMS, "0.9", "1.0.0.a", "1.0.0.b", "1.0.0.pre", "1.0.0.rc1", "1.0.0.rc2", "1.0.0", "1.0.1", "1.2", "1.10")


@pytest.mark.parametrize("a, b", [("1.0", "1.0.0"), ("1", "1.0.0.0"), ("1.0.a", "1.a"), ("1.2.3-alpha", "1.2.3.pre.alpha")])
def test_rubygems_equal_after_canonicalisation(a, b):
    assert compare(RUBYGEMS, a, b) == 0


def test_rubygems_prerelease_sorts_before_release_and_dash_is_pre():
    assert compare(RUBYGEMS, "2.0.0-beta", "2.0.0") == -1
    assert compare(RUBYGEMS, "2.0.0.beta", "2.0.0") == -1


@pytest.mark.parametrize("bad", ["", "a1.0", "1..0", "1.0 rc", ".1", "1.0-", "~> 1.0", ">= 1"])
def test_rubygems_rejects_invalid(bad):
    with pytest.raises(InvalidVersion):
        RUBYGEMS.parse(bad)


# ---------------------------------------------------------------- NuGet

def test_nuget_order_and_fourth_part():
    ordered(NUGET, "1.0.0-alpha", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-beta", "1.0.0", "1.0.0.1", "1.0.1", "2.0")


@pytest.mark.parametrize("a, b", [("1.0", "1.0.0.0"), ("1", "1.0.0"), ("1.01", "1.1"), ("1.0.0-ALPHA", "1.0.0-alpha"),
                                  ("1.0.0+meta", "1.0.0"), ("1.0.0-rc.1+x", "1.0.0-RC.1")])
def test_nuget_equalities(a, b):
    assert compare(NUGET, a, b) == 0


def test_nuget_numeric_labels_sort_before_alphanumeric():
    assert compare(NUGET, "1.0.0-1", "1.0.0-a") == -1


@pytest.mark.parametrize("bad", ["v1.0.0", "1.2.3.4.5", "1.0.0-", "1.0.*", "[1.0,2.0)", "1.0.0-a..b", "9999999999.0", ""])
def test_nuget_rejects_invalid(bad):
    with pytest.raises(InvalidVersion):
        NUGET.parse(bad)


# ---------------------------------------------------------------- Composer

def test_composer_stability_order():
    ordered(COMPOSER, "1.0.0-dev", "1.0.0-alpha1", "1.0.0-alpha2", "1.0.0-beta1-dev", "1.0.0-beta1", "1.0.0-RC",
            "1.0.0-RC1", "1.0.0-RC2", "1.0.0", "1.0.0-patch1", "1.0.1")


@pytest.mark.parametrize("a, b", [("v1.2", "1.2.0.0"), ("1.0.0-rc1", "1.0.0-RC1"), ("1.0.0-b2", "1.0.0-beta2"),
                                  ("1.0.0-a1", "1.0.0-alpha1"), ("1.0.0-pl1", "1.0.0-patch1"), ("1.0.0", "1.0.0-stable"),
                                  ("1.0.0+build", "1.0.0")])
def test_composer_normalisation(a, b):
    assert compare(COMPOSER, a, b) == 0


@pytest.mark.parametrize("bad", ["dev-main", "dev-feature/x", "1.x-dev", "1.0.*", "^1.0", "1.0.0.0.0", "1.0.0-gamma", ""])
def test_composer_rejects_branches_constraints_and_garbage(bad):
    with pytest.raises(InvalidVersion):
        COMPOSER.parse(bad)


# ---------------------------------------------------------------- ranges and boundaries (OSV ECOSYSTEM)

def eco(*events):
    return OsvRange("ECOSYSTEM", tuple(events))


@pytest.mark.parametrize("ecosystem, introduced, fixed, inside, at_fixed, before", [
    ("RubyGems", "6.0.0", "6.1.7.1", "6.1.7", "6.1.7.1", "5.2.8"),
    ("NuGet", "12.0.0", "13.0.1", "13.0.0", "13.0.1", "11.0.2"),
    ("Packagist", "10.0.0", "10.48.4", "10.48.3", "10.48.4", "9.52.16"),
    ("crates.io", "1.0.0", "1.0.5", "1.0.4", "1.0.5", "0.9.0"),
])
def test_ecosystem_range_boundaries(ecosystem, introduced, fixed, inside, at_fixed, before):
    rng = eco(("introduced", introduced), ("fixed", fixed))
    assert evaluate_osv_range(introduced, ecosystem, rng).status is Status.AFFECTED      # introduced inclusive
    assert evaluate_osv_range(inside, ecosystem, rng).status is Status.AFFECTED
    assert evaluate_osv_range(at_fixed, ecosystem, rng).status is Status.NOT_AFFECTED    # fixed exclusive
    assert evaluate_osv_range(before, ecosystem, rng).status is Status.NOT_AFFECTED


def test_last_affected_is_inclusive_for_new_ecosystems():
    rng = eco(("introduced", "0"), ("last_affected", "1.0.0"))
    assert evaluate_osv_range("1.0.0", "NuGet", rng).status is Status.AFFECTED
    assert evaluate_osv_range("1.0.0.1", "NuGet", rng).status is Status.NOT_AFFECTED


def test_prerelease_of_the_fixed_version_is_still_affected():
    rng = eco(("introduced", "0"), ("fixed", "2.0.0"))
    assert evaluate_osv_range("2.0.0.rc1", "RubyGems", rng).status is Status.AFFECTED
    assert evaluate_osv_range("2.0.0-RC1", "Packagist", rng).status is Status.AFFECTED
    assert evaluate_osv_range("2.0.0-beta", "NuGet", rng).status is Status.AFFECTED


# ---------------------------------------------------------------- false-positive regressions

def test_no_lexical_comparison_10_vs_9():
    rng = eco(("introduced", "0"), ("fixed", "1.9.0"))
    for eco_name in ("RubyGems", "NuGet", "Packagist"):
        assert evaluate_osv_range("1.10.0", eco_name, rng).status is Status.NOT_AFFECTED, eco_name


def test_unparseable_component_version_is_never_confirmed():
    rng = eco(("introduced", "0"), ("fixed", "2.0.0"))
    assert evaluate_osv_range("dev-main", "Packagist", rng).status is Status.UNDETERMINED
    assert evaluate_osv_range("1.x", "NuGet", rng).status is Status.UNDETERMINED


def _osv(ecosystem, name, ranges=(), versions=()):
    from app.modules.sbom.vulnerabilities.matching import OsvRecord
    return OsvRecord(id="GHSA-2345-6789-cfgh", aliases=("CVE-2099-0001",), withdrawn=False,
                     affected=(OsvAffected(ecosystem, name, ranges=tuple(ranges), versions=tuple(versions)),))


def _comp(purl):
    return identify_component(ComponentInput(identity_key="0" * 64, purl=purl))


def test_composer_branch_version_component_is_insufficient_not_confirmed():
    hit = match_osv(_comp("pkg:composer/acme/lib@dev-main"), _osv("Packagist", "acme/lib", ranges=[eco(("introduced", "0"), ("fixed", "2.0.0"))]))
    assert hit.match_class is not MatchClass.CONFIRMED
    assert Reason.UNPARSEABLE_VERSION in hit.reasons


def test_nuget_name_case_is_folded_as_nuget_defines_and_other_names_never_match():
    """P1-6 B: NuGet package IDs are case-insensitive, so a casing difference is the same package (the former
    documented limitation - a missed match - is fixed); a different name still never matches."""
    rng = [eco(("introduced", "0"), ("fixed", "13.0.1"))]
    hit = match_osv(_comp("pkg:nuget/newtonsoft.json@12.0.0"), _osv("NuGet", "Newtonsoft.Json", ranges=rng))
    assert hit is not None and hit.match_class is MatchClass.CONFIRMED
    assert match_osv(_comp("pkg:nuget/newtonsoft.json@13.0.1"), _osv("NuGet", "Newtonsoft.Json", ranges=rng)).match_class is MatchClass.NO_MATCH
    assert match_osv(_comp("pkg:nuget/newtonsoft.json.bson@12.0.0"), _osv("NuGet", "Newtonsoft.Json", ranges=rng)) is None
