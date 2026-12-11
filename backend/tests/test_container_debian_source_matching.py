"""Phase 3 correction: Debian/Ubuntu advisories are evaluated at the SOURCE package version.

OSV Debian and Ubuntu advisories name source packages and state source versions. A binary package can carry a different
version from its source: an epoch only on the binary (bsdutils 1:2.38.1-5+deb12u3 from util-linux 2.38.1-5+deb12u3) or
a binNMU suffix (bash 5.2.15-2+b13 from bash 5.2.15-2). Comparing the binary version with a source advisory missed
real vulnerabilities (an epoch makes the binary sort above every source fix).

The purls below are verbatim from Syft 1.57.2 on docker.io/library/debian:12-slim (digest sha256:e67eeead...), as
imported in the 2026-12-07 browser acceptance: Syft writes `upstream=<source>@<version>` only when the source version
differs from the binary version, `upstream=<source>` when only the name differs, and nothing when both are equal.

Pure functions; no database rows are written.
"""
import pytest

from app.modules.sbom.vulnerabilities.classification import MatchClass, Reason
from app.modules.sbom.vulnerabilities.matching import ComponentInput, identify_component, match_osv
from app.modules.sbom.vulnerabilities.purl import deb_source, parse_purl
from app.modules.sbom.vulnerabilities.versions import DPKG
from app.modules.sbom.vulnerabilities.versions.base import compare
from app.modules.sbom_vulnerabilities.evaluation import ComponentRow, identities_for_lookup, osv_record

# ---- verbatim Syft 1.57.2 purls (debian:12-slim)
BSDUTILS = ("pkg:deb/debian/bsdutils@1%3A2.38.1-5%2Bdeb12u3?arch=amd64&distro=debian-12.15"
            "&upstream=util-linux%402.38.1-5%2Bdeb12u3")                          # epoch on the binary only
BASH = "pkg:deb/debian/bash@5.2.15-2%2Bb13?arch=amd64&distro=debian-12.15&upstream=bash%405.2.15-2"   # binNMU
LIBCAP2 = ("pkg:deb/debian/libcap2@1%3A2.66-4%2Bdeb12u3%2Bb1?arch=amd64&distro=debian-12.15"
           "&upstream=libcap2%401%3A2.66-4%2Bdeb12u3")                            # epoch on both, binNMU on the binary
LIBAPT = "pkg:deb/debian/libapt-pkg6.0@2.6.2?arch=amd64&distro=debian-12.15&upstream=apt"          # name only: same version
APT = "pkg:deb/debian/apt@2.6.2?arch=amd64&distro=debian-12.15"                                    # no upstream: source = binary
ZLIB = "pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1?arch=amd64&distro=debian-12.15&upstream=zlib"      # epoch, same version


def _record(ecosystem, name, events, rid="DSA-9999-1"):
    return osv_record(rid, ["CVE-2099-0001"], False, [{"ecosystem": ecosystem, "package_name_original": name,
                                                       "ranges": [{"type": "ECOSYSTEM", "events": events}], "versions": [],
                                                       "versions_truncated": False}])


def _fixed(ecosystem, name, fixed):
    return _record(ecosystem, name, [{"introduced": "0"}, {"fixed": fixed}])


def _match(purl, record, version=None):
    ident = identify_component(ComponentInput("a" * 64, purl=purl, cpe=None, version=version))
    return ident, match_osv(ident, record)


# ---------------------------------------------------------------- the defect, reproduced and corrected

def test_the_binary_epoch_used_to_hide_a_source_advisory():
    # The defect: the binary version (epoch 1) sorts above every epoch-0 source fix, so it was never "affected".
    assert compare(DPKG, "1:2.38.1-5+deb12u3", "2.38.1-5+deb12u4") == 1
    ident, m = _match(BSDUTILS, _fixed("Debian:12", "util-linux", "2.38.1-5+deb12u4"))
    assert m is not None and m.match_class is MatchClass.CONFIRMED
    assert m.evidence["evaluated_version"] == "2.38.1-5+deb12u3"              # the source version was compared
    assert ident.version == "1:2.38.1-5+deb12u3"                               # the binary identity is unchanged
    assert m.evidence["matched_identity"] == {"ecosystem": "Debian:12", "name": "bsdutils"}
    assert any("util-linux 2.38.1-5+deb12u3" in n and "bsdutils 1:2.38.1-5+deb12u3" in n for n in m.evidence["notes"])


@pytest.mark.parametrize("purl,ecosystem,source,events,expected,evaluated", [
    # source advisory, vulnerable range (fix above the source version)
    (BSDUTILS, "Debian:12", "util-linux", [{"introduced": "0"}, {"fixed": "2.38.1-5+deb12u4"}], MatchClass.CONFIRMED, "2.38.1-5+deb12u3"),
    # source advisory, open range (no fix yet)
    (BSDUTILS, "Debian:12", "util-linux", [{"introduced": "0"}], MatchClass.CONFIRMED, "2.38.1-5+deb12u3"),
    # source advisory, the package is fixed (fix equals the source version)
    (BSDUTILS, "Debian:12", "util-linux", [{"introduced": "0"}, {"fixed": "2.38.1-5+deb12u3"}], MatchClass.NO_MATCH, "2.38.1-5+deb12u3"),
    # source advisory, fixed long ago
    (BSDUTILS, "Debian:12", "util-linux", [{"introduced": "0"}, {"fixed": "2.38.1-1"}], MatchClass.NO_MATCH, "2.38.1-5+deb12u3"),
    # binNMU: the source version 5.2.15-2 is compared, not 5.2.15-2+b13
    (BASH, "Debian:12", "bash", [{"introduced": "0"}, {"fixed": "5.2.15-3"}], MatchClass.CONFIRMED, "5.2.15-2"),
    (BASH, "Debian:12", "bash", [{"introduced": "0"}, {"fixed": "5.2.15-2"}], MatchClass.NO_MATCH, "5.2.15-2"),
    # epoch on both binary and source: the source's own epoch is kept
    (LIBCAP2, "Debian:12", "libcap2", [{"introduced": "0"}, {"fixed": "1:2.66-4+deb12u4"}], MatchClass.CONFIRMED, "1:2.66-4+deb12u3"),
    (LIBCAP2, "Debian:12", "libcap2", [{"introduced": "0"}, {"fixed": "2.70-1"}], MatchClass.NO_MATCH, "1:2.66-4+deb12u3"),
])
def test_source_advisories_are_evaluated_at_the_stated_source_version(purl, ecosystem, source, events, expected, evaluated):
    _, m = _match(purl, _record(ecosystem, source, events))
    assert m is not None and m.match_class is expected
    assert m.evidence["evaluated_version"] == evaluated


@pytest.mark.parametrize("purl,source,fixed,expected,evaluated", [
    # `upstream=<name>` without a version: dpkg states a source version only when it differs -> the binary version
    (LIBAPT, "apt", "2.6.3", MatchClass.CONFIRMED, "2.6.2"),
    (LIBAPT, "apt", "2.6.2", MatchClass.NO_MATCH, "2.6.2"),
    (ZLIB, "zlib", "1:1.2.13.dfsg-2", MatchClass.CONFIRMED, "1:1.2.13.dfsg-1"),
    # no `upstream` at all: the source package is the binary package, same name and version
    (APT, "apt", "2.6.3", MatchClass.CONFIRMED, "2.6.2"),
    (APT, "apt", "2.6.1", MatchClass.NO_MATCH, "2.6.2"),
])
def test_without_a_stated_source_version_the_binary_version_is_the_source_version(purl, source, fixed, expected, evaluated):
    ident, m = _match(purl, _fixed("Debian:12", source, fixed))
    assert m.match_class is expected and m.evidence["evaluated_version"] == evaluated
    assert Reason.SOURCE_METADATA_INVALID not in ident.reasons and m.evidence["notes"] == []


@pytest.mark.parametrize("fixed,expected", [
    ("1:2.38.1-5+deb12u4", MatchClass.CONFIRMED),
    ("1:2.38.1-5+deb12u3", MatchClass.NO_MATCH),
    ("2.38.1-5+deb12u4", MatchClass.NO_MATCH),                   # epoch 0 < 1: binary advisories keep binary semantics
])
def test_an_advisory_naming_the_binary_package_still_uses_the_binary_version(fixed, expected):
    _, m = _match(BSDUTILS, _fixed("Debian:12", "bsdutils", fixed))
    assert m.match_class is expected and m.evidence["evaluated_version"] == "1:2.38.1-5+deb12u3"
    assert m.evidence["notes"] == []


def test_ubuntu_uses_the_same_source_version_rule():
    purl = "pkg:deb/ubuntu/bsdutils@1%3A2.37.2-4ubuntu3?arch=amd64&distro=ubuntu-22.04&upstream=util-linux%402.37.2-4ubuntu3"
    _, m = _match(purl, _fixed("Ubuntu:22.04:LTS", "util-linux", "2.37.2-4ubuntu3.4"))
    assert m.match_class is MatchClass.CONFIRMED and m.evidence["evaluated_version"] == "2.37.2-4ubuntu3"


def test_the_component_version_field_does_not_conflict_with_a_different_source_version():
    # Syft's CycloneDX `version` is the binary version; the source version must not be read as a version conflict.
    ident, m = _match(BSDUTILS, _fixed("Debian:12", "util-linux", "2.38.1-5+deb12u4"), version="1:2.38.1-5+deb12u3")
    assert not ident.version_conflict and m.match_class is MatchClass.CONFIRMED


# ---------------------------------------------------------------- missing, malformed and ambiguous source metadata

@pytest.mark.parametrize("upstream", [
    "util-linux%40",                 # "@" without a version
    "util-linux%40not%20a%20version",  # whitespace: not a Debian version
    "util-linux%40a%3A1.0",          # non-numeric epoch
    "util-linux%40-1",               # empty upstream version
    "util-linux%401.0%401",          # a second "@"
])
def test_an_unusable_stated_source_version_is_never_replaced_or_confirmed(upstream):
    purl = f"pkg:deb/debian/bsdutils@1%3A2.38.1-5%2Bdeb12u3?arch=amd64&distro=debian-12.15&upstream={upstream}"
    ident, m = _match(purl, _fixed("Debian:12", "util-linux", "2.38.1-5+deb12u4"))
    assert Reason.SOURCE_METADATA_INVALID in ident.reasons
    assert m is not None and m.match_class is MatchClass.INSUFFICIENT_INFORMATION
    assert Reason.SOURCE_METADATA_INVALID in m.reasons and m.evidence["evaluated_version"] is None
    # ... while an advisory naming the binary package is still evaluated normally at the binary version
    _, b = _match(purl, _fixed("Debian:12", "bsdutils", "1:2.38.1-5+deb12u4"))
    assert b.match_class is MatchClass.CONFIRMED and b.evidence["evaluated_version"] == "1:2.38.1-5+deb12u3"


def test_an_unusable_source_version_of_a_same_named_source_is_not_guessed_from_the_binary():
    purl = "pkg:deb/debian/bash@5.2.15-2%2Bb13?arch=amd64&distro=debian-12.15&upstream=bash%40%3F%3F"
    _, m = _match(purl, _fixed("Debian:12", "bash", "5.2.15-3"))
    assert m.match_class is MatchClass.INSUFFICIENT_INFORMATION and Reason.SOURCE_METADATA_INVALID in m.reasons


@pytest.mark.parametrize("upstream", ["%402.38.1-5", "bad%20name", "bad%20name%401.0"])
def test_an_unusable_source_name_links_no_source_advisory_and_says_why(upstream):
    purl = f"pkg:deb/debian/bsdutils@1%3A2.38.1-5%2Bdeb12u3?arch=amd64&distro=debian-12.15&upstream={upstream}"
    ident, m = _match(purl, _fixed("Debian:12", "util-linux", "2.38.1-5+deb12u4"))
    assert m is None and ident.package.alt_names == () and Reason.SOURCE_METADATA_INVALID in ident.reasons
    _, b = _match(purl, _fixed("Debian:12", "bsdutils", "1:2.38.1-5+deb12u4"))
    assert b.match_class is MatchClass.CONFIRMED


def test_a_missing_binary_version_is_insufficient_even_with_a_source_name():
    _, m = _match("pkg:deb/debian/libapt-pkg6.0?arch=amd64&distro=debian-12.15&upstream=apt", _fixed("Debian:12", "apt", "2.6.3"))
    assert m.match_class is MatchClass.INSUFFICIENT_INFORMATION and Reason.MISSING_VERSION in m.reasons


@pytest.mark.parametrize("purl,expected", [
    (BSDUTILS, ("util-linux", "2.38.1-5+deb12u3", False)),
    (LIBAPT, ("apt", None, False)),
    (APT, (None, None, False)),
    ("pkg:deb/debian/x@1?distro=debian-12&upstream=%401", (None, "1", True)),
    ("pkg:deb/debian/x@1?distro=debian-12&upstream=src%40", ("src", None, True)),
])
def test_deb_source_reports_what_syft_stated(purl, expected):
    assert deb_source(parse_purl(purl)) == expected


def test_candidate_lookup_still_asks_for_the_source_package_name():
    packages, _, idents = identities_for_lookup([ComponentRow("b" * 64, BSDUTILS, None, "1:2.38.1-5+deb12u3")])
    assert {("Debian:12", "bsdutils"), ("Debian:12", "util-linux")} <= packages
    ident = idents["b" * 64]
    assert (ident.source_name, ident.source_version) == ("util-linux", "2.38.1-5+deb12u3")


# ---------------------------------------------------------------- no regression in other ecosystems

@pytest.mark.parametrize("purl,ecosystem,name,fixed,expected,evaluated", [
    # Alpine: origin names carry no version; subpackages are evaluated at their own version as before
    ("pkg:apk/alpine/libcrypto3@3.1.4-r5?arch=x86_64&upstream=openssl&distro=alpine-3.19.1", "Alpine:v3.19", "openssl",
     "3.1.4-r6", MatchClass.CONFIRMED, "3.1.4-r5"),
    ("pkg:apk/alpine/alpine-baselayout@3.4.3-r2?arch=x86_64&distro=alpine-3.19.1", "Alpine:v3.19", "alpine-baselayout",
     "3.4.3-r2", MatchClass.NO_MATCH, "3.4.3-r2"),
    # Rocky/Alma: here the src.rpm version-release equals the binary's, so the result is as before; since D-06 the
    # source is recorded (epoch from the binary) and used only for entries naming the source with a different version
    ("pkg:rpm/rocky/openssl-libs@3.0.7-25.el9_3?arch=x86_64&epoch=1&upstream=openssl-3.0.7-25.el9_3.src.rpm&distro=rocky-9.3",
     "Rocky Linux:9", "openssl", "1:3.0.7-27.el9", MatchClass.CONFIRMED, "1:3.0.7-25.el9_3"),
    ("pkg:rpm/almalinux/openssl-libs@3.0.7-25.el9_3?arch=x86_64&epoch=1&upstream=openssl-3.0.7-25.el9_3.src.rpm&distro=almalinux-9.3",
     "AlmaLinux:9", "openssl", "1:3.0.7-25.el9_3", MatchClass.NO_MATCH, "1:3.0.7-25.el9_3"),
    ("pkg:rpm/rocky/alternatives@1.24-2.el9?arch=x86_64&upstream=chkconfig-1.24-2.el9.src.rpm&distro=rocky-9.6",
     "Rocky Linux:9", "chkconfig", "1.24-3.el9", MatchClass.CONFIRMED, "1.24-2.el9"),
    # language ecosystems: unchanged
    ("pkg:npm/lodash@4.17.20", "npm", "lodash", "4.17.21", MatchClass.CONFIRMED, "4.17.20"),
    ("pkg:pypi/Django@3.2.0", "PyPI", "django", "3.2.1", MatchClass.CONFIRMED, "3.2.0"),
    ("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "Maven", "org.apache.logging.log4j:log4j-core", "2.15.0",
     MatchClass.CONFIRMED, "2.14.1"),
    ("pkg:golang/golang.org/x/net@v0.17.0", "Go", "golang.org/x/net", "0.17.0", MatchClass.NO_MATCH, "v0.17.0"),
])
def test_other_ecosystems_are_evaluated_exactly_as_before(purl, ecosystem, name, fixed, expected, evaluated):
    ident, m = _match(purl, _fixed(ecosystem, name, fixed))
    assert m is not None and m.match_class is expected
    assert m.evidence["evaluated_version"] == evaluated and m.evidence["notes"] == []
    if purl.startswith("pkg:rpm/"):                     # D-06: recorded, equal to the binary version, so no note
        assert ident.source_name == name                 # the entry names the source RPM
        assert ident.source_version == ident.version and not ident.source_problem
    else:
        assert ident.source_name is None and ident.source_version is None and not ident.source_problem
