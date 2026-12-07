"""Version comparators (checkpoint 2A.2). Database-free: run with --noconftest."""
from __future__ import annotations

import pytest

from app.modules.sbom.vulnerabilities.versions import GO, MAVEN, NPM, PYPI, SEMVER, InvalidVersion, scheme_for_ecosystem
from app.modules.sbom.vulnerabilities.versions.base import compare
from app.modules.sbom.vulnerabilities.versions.golang import is_pseudo_version


def ascending(scheme, versions):
    parsed = [scheme.parse(v) for v in versions]
    for a, b, x, y in zip(versions, versions[1:], parsed, parsed[1:]):
        assert x < y, f"{scheme.name}: expected {a} < {b}"
        assert not y < x and x != y


# ---------------------------------------------------------------- SemVer / npm

def test_semver_precedence_example_from_the_specification():
    ascending(NPM, ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
                    "1.0.0-rc.1", "1.0.0", "1.0.1", "1.1.0", "1.10.0", "2.0.0"])


def test_semver_numbers_are_numeric_never_lexical():
    assert NPM.parse("1.10.0") > NPM.parse("1.9.0")
    assert NPM.parse("10.0.0") > NPM.parse("9.99.99")
    assert NPM.parse("1.0.0-alpha.10") > NPM.parse("1.0.0-alpha.9")       # numeric identifiers
    assert NPM.parse("1.0.0-alpha.1") < NPM.parse("1.0.0-alpha.a")        # numeric < alphanumeric


def test_semver_build_metadata_is_ignored_for_precedence():
    assert NPM.parse("1.0.0+build.1") == NPM.parse("1.0.0+exp.sha.5114f85")
    assert compare(NPM, "1.0.0-rc.1+b1", "1.0.0-rc.1") == 0
    assert NPM.parse("1.0.0+meta").build == ("meta",)


def test_npm_accepts_a_single_v_or_equals_prefix_and_semver_only_v():
    assert NPM.parse("v1.2.3") == NPM.parse("=1.2.3") == NPM.parse("1.2.3")
    assert SEMVER.parse("v1.2.3") == SEMVER.parse("1.2.3")
    with pytest.raises(InvalidVersion):
        SEMVER.parse("=1.2.3")


@pytest.mark.parametrize("bad", ["", "1.2", "1", "1.x", "*", "^1.2.3", "01.2.3", "1.02.3", "1.2.3-01", "1.2.3 4", "vv1.2.3",
                                 "1.2.3-", "1.2.3+", "latest", "1:2.3-1", "1.2.3\x00", "x" * 201, None, 123])
def test_semver_rejects_non_versions(bad):
    with pytest.raises(InvalidVersion):
        NPM.parse(bad)


# ---------------------------------------------------------------- PyPI (PEP 440)

def test_pep440_ordering_with_pre_post_dev_and_local_releases():
    ascending(PYPI, ["1.0.dev0", "1.0a1", "1.0a2.dev1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0+local.1", "1.0.post1",
                     "1.0.1", "1.1", "1.10", "2.0"])


def test_pep440_epochs_override_release_numbers():
    assert PYPI.parse("1!1.0") > PYPI.parse("2024.1")
    assert PYPI.parse("0!2.0") == PYPI.parse("2.0")


def test_pep440_normalises_equivalent_spellings():
    assert PYPI.parse("1.0") == PYPI.parse("1.0.0")
    assert PYPI.parse("1.0RC1") == PYPI.parse("1.0rc1") == PYPI.parse("1.0-rc.1")
    assert PYPI.parse("v1.0") == PYPI.parse("1.0")


@pytest.mark.parametrize("bad", ["", "not-a-version", "1.0-ubuntu1:2", "1:2.3-1", "1.0 beta", "*", "1.0.*"])
def test_pep440_rejects_invalid_and_distribution_versions(bad):
    with pytest.raises(InvalidVersion):
        PYPI.parse(bad)


# ---------------------------------------------------------------- Maven

def test_maven_qualifier_order():
    ascending(MAVEN, ["1.0-alpha1", "1.0-beta1", "1.0-milestone1", "1.0-rc1", "1.0-SNAPSHOT", "1.0", "1.0-sp1",
                      "1.0-zzz", "1.0.1"])


def test_maven_aliases_and_trailing_nulls():
    assert MAVEN.parse("1.0") == MAVEN.parse("1.0.0") == MAVEN.parse("1") == MAVEN.parse("1-final")
    assert MAVEN.parse("1.0.0.Final") == MAVEN.parse("1.0.0.GA") == MAVEN.parse("1.0.0-release") == MAVEN.parse("1.0.0")
    assert MAVEN.parse("1.0-cr1") == MAVEN.parse("1.0-rc1")
    assert MAVEN.parse("1.0-a1") == MAVEN.parse("1.0-alpha-1")
    assert MAVEN.parse("1.0-b2") == MAVEN.parse("1.0-beta-2")
    assert MAVEN.parse("1.0-m3") == MAVEN.parse("1.0-milestone-3")


def test_maven_numbers_and_case():
    assert MAVEN.parse("1.10") > MAVEN.parse("1.9")
    assert MAVEN.parse("2.0.0-RC2") > MAVEN.parse("2.0.0-rc1")
    assert MAVEN.parse("1.0-ALPHA") == MAVEN.parse("1.0-alpha")
    assert MAVEN.parse("1.0.0.1") > MAVEN.parse("1.0.0")
    assert MAVEN.parse("2.17.1") > MAVEN.parse("2.15.0")


def test_maven_unknown_qualifiers_sort_after_known_ones_alphabetically():
    assert MAVEN.parse("1.0-sp") < MAVEN.parse("1.0-abc") < MAVEN.parse("1.0-xyz")


@pytest.mark.parametrize("bad", ["", "1.0_1", "1.0+build", "1.0~rc1", "1:2.3", "...", "-", "1.0 beta"])
def test_maven_rejects_characters_with_inconsistent_semantics(bad):
    with pytest.raises(InvalidVersion):
        MAVEN.parse(bad)


# ---------------------------------------------------------------- Go

def test_go_versions_accept_an_optional_v_and_order_pseudo_versions():
    assert GO.parse("v1.8.0") == GO.parse("1.8.0")
    ascending(GO, ["v0.0.0-20191109021931-daa7c04131f5", "v0.0.0-20200101000000-aaaaaaaaaaaa", "v0.1.0",
                   "v1.2.3", "v1.2.4-0.20191109021931-daa7c04131f5", "v1.2.4-pre", "v1.2.4"])


def test_go_pseudo_version_detection_and_incompatible_suffix():
    assert is_pseudo_version(GO.parse("v0.0.0-20191109021931-daa7c04131f5"))
    assert is_pseudo_version(GO.parse("v1.2.4-pre.0.20191109021931-daa7c04131f5"))
    assert not is_pseudo_version(GO.parse("v1.2.4-rc.1"))
    assert GO.parse("v2.0.0+incompatible") == GO.parse("v2.0.0")
    assert GO.parse("v2.1.0+incompatible") > GO.parse("v2.0.0")


@pytest.mark.parametrize("bad", ["v1", "v1.2", "latest", "master", "v1.2.3.4", ""])
def test_go_rejects_shorthand_and_branches(bad):
    with pytest.raises(InvalidVersion):
        GO.parse(bad)


# ---------------------------------------------------------------- registry

def test_only_the_eight_supported_ecosystems_have_comparators():
    supported = ("npm", "PyPI", "Maven", "Go", "crates.io", "RubyGems", "NuGet", "Packagist")
    assert {e: scheme_for_ecosystem(e).name for e in supported} == {
        "npm": "npm-semver", "PyPI": "pep440", "Maven": "maven", "Go": "go-semver", "crates.io": "cargo-semver",
        "RubyGems": "rubygems", "NuGet": "nuget", "Packagist": "composer"}
    # Phase 3: release-qualified distribution ecosystems ("Debian:12", ...) have comparators too
    # (test_container_distro_matching); a bare distribution name never does.
    for unsupported in ("Hex", "Pub", "Debian", "Alpine", "Red Hat:9", "pypi", "maven", "nuget", "crates", None, ""):
        assert scheme_for_ecosystem(unsupported) is None
