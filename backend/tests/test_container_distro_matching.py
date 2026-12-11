"""Phase 3: Debian (dpkg), RPM and Alpine (apk) version ordering, distribution purl identities and OSV matching.

Pure functions, no database. Expected orderings follow each package manager's documented algorithm (dpkg
verrevcmp, rpm rpmvercmp, apk-tools version comparison); purls use the forms Syft emits for image packages.
"""
import pytest

from app.modules.sbom.vulnerabilities.classification import MatchClass, Reason
from app.modules.sbom.vulnerabilities.matching import ComponentInput, identify_component, match_osv
from app.modules.sbom.vulnerabilities.purl import IdentityError, package_identity, parse_purl
from app.modules.sbom.vulnerabilities.versions import APK, DPKG, RPM, InvalidVersion, scheme_for_ecosystem
from app.modules.sbom.vulnerabilities.versions.base import compare
from app.modules.sbom_vulnerabilities.evaluation import identities_for_lookup, osv_record, ComponentRow

DEB_SSL = "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&upstream=openssl&distro=debian-12"
APK_SSL = "pkg:apk/alpine/libcrypto3@3.1.4-r5?arch=x86_64&upstream=openssl&distro=alpine-3.19.1"
RPM_SSL = ("pkg:rpm/rocky/openssl-libs@3.0.7-25.el9_3?arch=x86_64&epoch=1&upstream=openssl-3.0.7-25.el9_3.src.rpm"
           "&distro=rocky-9.3")
UBU_LIBC = "pkg:deb/ubuntu/libc6@2.35-0ubuntu3.4?arch=amd64&upstream=glibc&distro=ubuntu-22.04"


@pytest.mark.parametrize("a,b,expected", [
    ("1.0", "1.0-1", -1), ("1.0~rc1", "1.0", -1), ("1.0~", "1.0", -1), ("1:0.1", "2.0", 1), ("1.0+b1", "1.0", 1),
    ("2.30-1", "2.4-1", 1), ("1.0a", "1.0", 1), ("1.0", "0:1.0-0", 0), ("1.2.3-1", "1.2.3-1.1", -1),
    ("3.0.11-1~deb12u2", "3.0.11-1~deb12u1", 1), ("3.0.11-1~deb12u2", "3.0.11-1", -1), ("2:1.0", "1:9.9", 1),
    ("1.0-1ubuntu1", "1.0-1", 1), ("7.88.1-10+deb12u5", "7.88.1-10+deb12u12", -1),
])
def test_dpkg_ordering(a, b, expected):
    assert compare(DPKG, a, b) == expected and compare(DPKG, b, a) == -expected


@pytest.mark.parametrize("a,b,expected", [
    ("1.0", "1.0.1", -1), ("1.0~rc1", "1.0", -1), ("1.0^post1", "1.0", 1), ("1.0^post1", "1.0.1", -1),
    ("1.0a", "1.0", 1), ("10", "9", 1), ("1.0", "1.a", 1), ("1:1.0-1", "2.0-1", 1), ("2.02", "2.2", 0),
    ("3.0.7-25.el9_3", "3.0.7-24.el9", 1), ("1.1.1k-12.el8_9", "1.1.1k-9.el8_7", 1), ("1.0-1", "1.0", 1),
    ("2.9.13-6.el9_4", "2.9.13-6.el9_10", -1),
])
def test_rpm_ordering(a, b, expected):
    assert compare(RPM, a, b) == expected and compare(RPM, b, a) == -expected


@pytest.mark.parametrize("a,b,expected", [
    ("1.2.3-r1", "1.2.3-r0", 1), ("1.2.3_rc1", "1.2.3", -1), ("1.2.3_p1", "1.2.3", 1), ("1.01", "1.1", -1),
    ("1.2a", "1.2", 1), ("1.2.3", "1.2.3a", -1), ("3.1.4-r5", "3.1.4-r10", -1), ("1.0_alpha", "1.0_beta", -1),
    ("1.36.1-r15", "1.36.1-r2", 1), ("1.0", "1.0.0", -1), ("1.0_rc1", "1.0_p1", -1), ("1.0_git20230101", "1.0", 1),
])
def test_apk_ordering(a, b, expected):
    assert compare(APK, a, b) == expected and compare(APK, b, a) == -expected


@pytest.mark.parametrize("scheme,text", [
    (DPKG, ""), (DPKG, "1.0 1"), (DPKG, "a:1.0"), (DPKG, "1.0-"), (DPKG, "-1"), (RPM, "1.0-"), (RPM, "x:1.0"),
    (RPM, "..."), (APK, "1.0-r"), (APK, "v1.0"), (APK, "1.0_foo"), (APK, "1.0-1"), (DPKG, "1" * 201),
])
def test_invalid_versions_are_refused(scheme, text):
    with pytest.raises(InvalidVersion):
        scheme.parse(text)


@pytest.mark.parametrize("ecosystem,scheme", [
    ("Debian:12", "dpkg"), ("Ubuntu:22.04:LTS", "dpkg"), ("Alpine:v3.19", "apk"), ("Rocky Linux:9", "rpm"),
    ("AlmaLinux:8", "rpm"), ("Debian", None), ("Alpine", None), ("Red Hat:enterprise_linux:9", None), ("npm", "npm-semver"),
])
def test_scheme_needs_a_release_qualified_distribution_ecosystem(ecosystem, scheme):
    found = scheme_for_ecosystem(ecosystem)
    assert (found.name if found else None) == scheme


@pytest.mark.parametrize("purl,ecosystem,name,alts", [
    (DEB_SSL, "Debian:12", "libssl3", ("openssl",)),
    ("pkg:deb/debian/openssl@3.0.11-1~deb12u2?upstream=openssl&distro=debian-12.4", "Debian:12", "openssl", ()),
    ("pkg:deb/debian/libssl3@3.0.11-1?upstream=openssl%403.0.11-1&distro=debian-12", "Debian:12", "libssl3", ("openssl",)),
    (UBU_LIBC, "Ubuntu:22.04:LTS", "libc6", ("glibc",)),
    ("pkg:deb/ubuntu/bash@5.2-1?distro=ubuntu-23.10", "Ubuntu:23.10", "bash", ()),
    (APK_SSL, "Alpine:v3.19", "libcrypto3", ("openssl",)),
    (RPM_SSL, "Rocky Linux:9", "openssl-libs", ("openssl",)),
    ("pkg:rpm/almalinux/bash@5.1.8-6.el9?distro=almalinux-9.3", "AlmaLinux:9", "bash", ()),
])
def test_distribution_purls_map_to_release_qualified_identities(purl, ecosystem, name, alts):
    identity = package_identity(parse_purl(purl))
    assert (identity.ecosystem, identity.name, identity.alt_names, identity.comparable) == (ecosystem, name, alts, True)


@pytest.mark.parametrize("purl,code", [
    ("pkg:deb/debian/libssl3@3.0.11-1?upstream=openssl", "distribution_release_unknown"),
    ("pkg:deb/debian/libssl3@3.0.11-1?distro=ubuntu-22.04", "distribution_release_unknown"),   # wrong distro id
    ("pkg:apk/alpine/musl@1.2.4-r2?distro=alpine-3", "distribution_release_unknown"),
    ("pkg:rpm/redhat/openssl@3.0.7-25.el9?distro=rhel-9.3", "unsupported_distribution"),
    ("pkg:rpm/fedora/bash@5.2.15-1.fc38?distro=fedora-38", "unsupported_distribution"),
    ("pkg:apk/wolfi/glibc@2.38-r1?distro=wolfi-20230201", "unsupported_distribution"),
    ("pkg:deb/libssl3@3.0.11-1?distro=debian-12", "invalid_purl"),                           # no namespace
])
def test_unsupported_or_release_less_distribution_purls_form_no_identity(purl, code):
    with pytest.raises(IdentityError) as err:
        package_identity(parse_purl(purl))
    assert err.value.code == code


def _record(ecosystem, name, events, rid="DSA-0001-1"):
    return osv_record(rid, ["CVE-2099-0001"], False, [{"ecosystem": ecosystem, "package_name_original": name,
                                                       "ranges": [{"type": "ECOSYSTEM", "events": events}], "versions": [],
                                                       "versions_truncated": False}])


def _match(purl, record):
    ident = identify_component(ComponentInput("a" * 64, purl=purl, cpe=None, version=None))
    m = match_osv(ident, record)
    return ident, (m.match_class if m else None)


@pytest.mark.parametrize("purl,record,expected", [
    (DEB_SSL, _record("Debian:12", "openssl", [{"introduced": "0"}, {"fixed": "3.0.13-1~deb12u1"}]), MatchClass.CONFIRMED),
    (DEB_SSL, _record("Debian:12", "openssl", [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u2"}]), MatchClass.NO_MATCH),
    (DEB_SSL, _record("Debian:11", "openssl", [{"introduced": "0"}, {"fixed": "9"}]), None),              # other release
    (DEB_SSL, _record("Debian:12", "libssl3", [{"introduced": "0"}, {"fixed": "3.0.13-1"}]), MatchClass.CONFIRMED),  # binary name
    (APK_SSL, _record("Alpine:v3.19", "openssl", [{"introduced": "0"}, {"fixed": "3.1.4-r6"}]), MatchClass.CONFIRMED),
    (APK_SSL, _record("Alpine:v3.18", "openssl", [{"introduced": "0"}, {"fixed": "3.1.4-r6"}]), None),
    (RPM_SSL, _record("Rocky Linux:9", "openssl", [{"introduced": "0"}, {"fixed": "1:3.0.7-27.el9"}]), MatchClass.CONFIRMED),
    (RPM_SSL, _record("Rocky Linux:9", "openssl", [{"introduced": "0"}, {"fixed": "1:3.0.7-25.el9_3"}]), MatchClass.NO_MATCH),
    (RPM_SSL, _record("Rocky Linux:9", "openssl", [{"introduced": "0"}, {"fixed": "3.0.7-27.el9"}]), MatchClass.NO_MATCH),  # epoch 0 < 1
    (UBU_LIBC, _record("Ubuntu:22.04:LTS", "glibc", [{"introduced": "0"}, {"fixed": "2.35-0ubuntu3.5"}]), MatchClass.CONFIRMED),
    (DEB_SSL, _record("Debian:12", "openssl", [{"introduced": "0"}, {"fixed": "not a version!"}]), MatchClass.PROBABLE),  # bound unparseable
])
def test_distribution_packages_match_osv_advisories_by_release_and_source_name(purl, record, expected):
    _, cls = _match(purl, record)
    assert cls == expected


def test_a_release_less_package_is_never_matched_and_says_why():
    ident, cls = _match("pkg:deb/debian/libssl3@3.0.11-1?upstream=openssl",
                        _record("Debian:12", "openssl", [{"introduced": "0"}]))
    assert cls is None and ident.package is None and Reason.DISTRIBUTION_RELEASE_UNKNOWN in ident.reasons


def test_the_rpm_epoch_qualifier_is_part_of_the_evaluated_version():
    ident = identify_component(ComponentInput("a" * 64, purl=RPM_SSL, cpe=None, version="1:3.0.7-25.el9_3"))
    assert ident.version == "1:3.0.7-25.el9_3" and not ident.version_conflict


def test_candidate_lookup_includes_the_source_package_name():
    packages, _, idents = identities_for_lookup([ComponentRow("b" * 64, DEB_SSL, None, None),
                                                 ComponentRow("c" * 64, APK_SSL, None, None)])
    assert {("Debian:12", "libssl3"), ("Debian:12", "openssl"), ("Alpine:v3.19", "libcrypto3"),
            ("Alpine:v3.19", "openssl")} <= packages


# ---------------------------------------------------------------- OSV catalogue import of distribution advisories

def _distro_advisory(rid, ecosystem, name, fixed):
    return {"schema_version": "1.6.0", "id": rid, "modified": "2024-02-01T00:00:00Z", "aliases": ["CVE-2023-5678"],
            "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


@pytest.mark.parametrize("advisory,purl", [
    (_distro_advisory("DSA-5585-1", "Debian:12", "openssl", "3.0.13-1~deb12u1"), DEB_SSL),
    (_distro_advisory("ALPINE-CVE-2023-5678", "Alpine:v3.19", "openssl", "3.1.4-r6"), APK_SSL),
    (_distro_advisory("RLSA-2024:1234", "Rocky Linux:9", "openssl", "1:3.0.7-27.el9"), RPM_SSL),
    (_distro_advisory("UBUNTU-CVE-2023-5678", "Ubuntu:22.04:LTS", "glibc", "2.35-0ubuntu3.5"), UBU_LIBC),
])
def test_imported_distribution_advisories_keep_the_release_qualified_ecosystem_and_match(advisory, purl):
    from app.modules.sbom.catalogue.limits import ImportLimits
    from app.modules.sbom.catalogue.osv import parse_osv_record

    parsed = parse_osv_record(advisory, ImportLimits())
    (row,) = parsed.affected
    package = advisory["affected"][0]["package"]
    assert (row.ecosystem, row.package_name, row.package_name_original) == (package["ecosystem"], package["name"], package["name"])
    packages, _, _ = identities_for_lookup([ComponentRow("d" * 64, purl, None, None)])
    assert (row.ecosystem, row.package_name) in packages                        # the stored key is what the lookup asks for
    record = osv_record(parsed.source_id, ["CVE-2023-5678"], False,
                        [{"ecosystem": row.ecosystem, "package_name_original": row.package_name_original, "ranges": row.ranges,
                          "versions": row.versions, "versions_truncated": row.versions_truncated}])
    assert _match(purl, record)[1] is MatchClass.CONFIRMED
