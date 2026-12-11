"""Component identification, OSV/NVD matching, classification, aliases and evidence (checkpoint 2A.2).

Database-free: run with --noconftest. All records are synthetic.
"""
from __future__ import annotations

import ast
import itertools
import json
from pathlib import Path

import pytest

from app.modules.sbom.vulnerabilities.classification import MatchClass, Reason
from app.modules.sbom.vulnerabilities.identifiers import MAX_ALIASES, canonical_id, normalise_aliases, normalise_identifier
from app.modules.sbom.vulnerabilities.matching import (
    ComponentInput, NvdConfiguration, NvdCpeMatch, NvdNode, NvdRecord, OsvRecord, identify_component, match_nvd, match_osv,
)
from app.modules.sbom.vulnerabilities.ranges import NvdBounds, OsvAffected, OsvRange

KEY = "a" * 64


def comp(purl=None, cpe=None, version=None):
    return identify_component(ComponentInput(KEY, purl=purl, cpe=cpe, version=version))


def osv(ecosystem, name, *, ranges=(), versions=(), truncated=False, aliases=(), withdrawn=False, rid="GHSA-2222-3333-4444"):
    return OsvRecord(rid, (OsvAffected(ecosystem, name, tuple(ranges), tuple(versions), truncated),), tuple(aliases), withdrawn)


def sem(intro="0", fixed=None, last=None):
    events = [("introduced", intro)] + ([("fixed", fixed)] if fixed else []) + ([("last_affected", last)] if last else [])
    return OsvRange("SEMVER", tuple(events))


def eco(intro="0", fixed=None):
    return OsvRange("ECOSYSTEM", (("introduced", intro),) + ((("fixed", fixed),) if fixed else ()))


LOG4J = "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"


def nvd(*configs, rid="CVE-2021-44228", rejected=False):
    return NvdRecord(rid, tuple(configs), rejected)


def simple(criteria=LOG4J, vulnerable=True, **bounds):
    return NvdConfiguration((NvdNode((NvdCpeMatch(vulnerable, criteria, NvdBounds(**bounds), "MC-1"),)),))


# ---------------------------------------------------------------- identification

def test_component_without_identifiers_is_insufficient():
    ident = comp(version="1.0.0")
    assert not ident.identified and ident.reasons == [Reason.NO_PACKAGE_IDENTIFIER]


@pytest.mark.parametrize("purl,reason", [("not a purl", Reason.INVALID_PURL), ("pkg:npm/%zz@1.0.0", Reason.INVALID_PURL),
                                         ("pkg:npm/scope/x@1.0.0", Reason.INVALID_PURL),
                                         ("pkg:deb/debian/curl@7.88.1-10", Reason.DISTRIBUTION_RELEASE_UNKNOWN),   # Phase 3: no distro qualifier
                                         ("pkg:rpm/fedora/curl@7.50.3-1.fc25?distro=fedora-25", Reason.UNSUPPORTED_DISTRIBUTION),
                                         ("pkg:generic/openssl@3.0.0", Reason.UNSUPPORTED_ECOSYSTEM)])
def test_invalid_or_unsupported_purls_are_reported(purl, reason):
    ident = comp(purl=purl)
    assert ident.package is None and reason in ident.reasons


def test_invalid_and_unspecified_cpes_are_reported():
    assert comp(cpe="apache log4j").reasons == [Reason.INVALID_CPE]
    ident = comp(cpe="cpe:2.3:a:*:log4j:2.14.1:*:*:*:*:*:*:*")
    assert not ident.cpe_usable and ident.reasons == [Reason.CPE_IDENTITY_UNSPECIFIED]


def test_purl_version_and_component_version_must_agree():
    ident = comp(purl="pkg:npm/lodash@4.17.20", version="4.17.21")
    assert ident.version_conflict and ident.version is None and Reason.VERSION_CONFLICT in ident.reasons
    agree = comp(purl="pkg:golang/github.com/gorilla/mux@v1.8.0", version="1.8.0")           # equal under the Go comparator
    assert not agree.version_conflict and agree.version == "v1.8.0" and agree.version_source == "purl"
    assert not comp(purl="pkg:pypi/django@4.2", version="4.2.0").version_conflict           # PEP 440 equality
    assert comp(purl="pkg:cargo/serde@1.0.0", version="1.0").version_conflict               # no comparator: strings must match


def test_missing_and_wildcard_versions():
    assert Reason.MISSING_VERSION in comp(purl="pkg:npm/lodash").reasons
    ident = comp(purl="pkg:npm/lodash", version="*")
    assert ident.version is None and Reason.WILDCARD_VERSION in ident.reasons
    assert comp(purl="pkg:npm/lodash", version="4.17.21").version_source == "component"


# ---------------------------------------------------------------- OSV classification

def test_confirmed_match_inside_a_range_with_fixed_version_evidence():
    r = osv("npm", "lodash", ranges=[sem("4.0.0", fixed="4.17.21")], aliases=["CVE-2021-23337"])
    m = match_osv(comp(purl="pkg:npm/lodash@4.17.20"), r)
    assert m.match_class is MatchClass.CONFIRMED and m.reasons == (Reason.VERSION_IN_RANGE,)
    assert m.canonical_id == "CVE-2021-23337" and m.source == "osv" and m.source_id == "GHSA-2222-3333-4444"
    e = m.evidence
    assert e["identifier_used"] == "purl" and e["matched_identity"] == {"ecosystem": "npm", "name": "lodash"}
    assert e["evaluated_version"] == "4.17.20" and e["comparator"] == "semver" and e["fixed_in"] == "4.17.21"
    assert e["matched"]["kind"] == "range" and e["match_class"] == "confirmed"


def test_pypi_names_are_compared_after_pep503_normalisation_on_both_sides():
    r = osv("PyPI", "Django-REST.Framework", ranges=[eco(fixed="3.15.2")])
    m = match_osv(comp(purl="pkg:pypi/django_rest_framework@3.14.0"), r)
    assert m.match_class is MatchClass.CONFIRMED and m.evidence["comparator"] == "pep440"


def test_maven_and_go_confirmed_matches():
    maven = osv("Maven", "org.apache.logging.log4j:log4j-core", ranges=[eco("2.0-beta9", "2.15.0")])
    assert match_osv(comp(purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"), maven).match_class is MatchClass.CONFIRMED
    go = osv("Go", "github.com/gorilla/mux", ranges=[sem(fixed="1.8.1")])
    assert match_osv(comp(purl="pkg:golang/github.com/gorilla/mux@v1.8.0"), go).match_class is MatchClass.CONFIRMED


def test_no_match_outside_ranges():
    m = match_osv(comp(purl="pkg:npm/lodash@4.17.21"), osv("npm", "lodash", ranges=[sem(fixed="4.17.21")]))
    assert m.match_class is MatchClass.NO_MATCH and m.reasons == (Reason.VERSION_OUTSIDE_RANGES,)


def test_missing_wildcard_and_conflicting_versions_are_insufficient():
    r = osv("npm", "lodash", ranges=[sem(fixed="4.17.21")])
    assert match_osv(comp(purl="pkg:npm/lodash"), r).reasons == (Reason.MISSING_VERSION,)
    assert match_osv(comp(purl="pkg:npm/lodash", version="latest"), r).reasons == (Reason.WILDCARD_VERSION,)
    m = match_osv(comp(purl="pkg:npm/lodash@4.17.20", version="4.17.25"), r)
    assert m.match_class is MatchClass.INSUFFICIENT_INFORMATION and m.reasons == (Reason.VERSION_CONFLICT,)


def test_unparseable_component_version_is_insufficient():
    m = match_osv(comp(purl="pkg:npm/lodash@4.17.x"), osv("npm", "lodash", ranges=[sem(fixed="4.17.21")]))
    assert m.match_class is MatchClass.INSUFFICIENT_INFORMATION and Reason.UNPARSEABLE_VERSION in m.reasons


def test_match1_unparseable_component_against_a_versions_only_record_is_insufficient_not_no_match():
    """MATCH-1 (2026-12-09): a versions-only advisory used to classify an uncomparable version as NO_MATCH."""
    m = match_osv(comp(purl="pkg:pypi/demo@1.0.x"), osv("PyPI", "demo", versions=["1.0"]))
    assert m.match_class is MatchClass.INSUFFICIENT_INFORMATION and Reason.UNPARSEABLE_VERSION in m.reasons
    assert m.match_class is not MatchClass.NO_MATCH


def test_match1_versions_only_record_still_confirms_and_still_rules_out_comparable_versions():
    record = osv("PyPI", "demo", versions=["1.0"])
    assert match_osv(comp(purl="pkg:pypi/demo@1.0"), record).match_class is MatchClass.CONFIRMED
    assert match_osv(comp(purl="pkg:pypi/demo@1.1"), record).match_class is MatchClass.NO_MATCH


def test_git_and_unsupported_range_types_are_probable_never_confirmed():
    git = osv("npm", "lodash", ranges=[OsvRange("GIT", (("introduced", "0"), ("fixed", "deadbeef")))])
    m = match_osv(comp(purl="pkg:npm/lodash@1.0.0"), git)
    assert m.match_class is MatchClass.PROBABLE and m.reasons == (Reason.GIT_RANGE_NOT_EVALUATED,)
    odd = osv("npm", "lodash", ranges=[OsvRange("CUSTOM", (("introduced", "0"),))])
    assert match_osv(comp(purl="pkg:npm/lodash@1.0.0"), odd).match_class is MatchClass.PROBABLE


def test_truncated_version_lists_and_records_without_applicability_are_insufficient():
    trunc = osv("npm", "lodash", versions=["1.0.0"], truncated=True)
    assert match_osv(comp(purl="pkg:npm/lodash@1.0.0"), trunc).match_class is MatchClass.CONFIRMED
    m = match_osv(comp(purl="pkg:npm/lodash@1.0.1"), trunc)
    assert m.match_class is MatchClass.INSUFFICIENT_INFORMATION and m.reasons == (Reason.VERSIONS_LIST_TRUNCATED,)
    empty = osv("npm", "lodash")
    assert match_osv(comp(purl="pkg:npm/lodash@1.0.0"), empty).reasons == (Reason.NO_APPLICABILITY_DATA,)


def test_list_only_ecosystems_are_never_confirmed():
    hit = match_osv(comp(purl="pkg:hex/phoenix@1.7.0"), osv("Hex", "phoenix", versions=["1.7.0"]))
    assert hit.match_class is MatchClass.PROBABLE and Reason.LIST_ONLY_ECOSYSTEM in hit.reasons
    miss = match_osv(comp(purl="pkg:hex/phoenix@1.7.1"), osv("Hex", "phoenix", versions=["1.7.0"]))
    assert miss.match_class is MatchClass.INSUFFICIENT_INFORMATION
    pub = match_osv(comp(purl="pkg:pub/http@1.0.0"), osv("Pub", "http", ranges=[sem(fixed="1.0.1")]))
    assert pub.match_class is MatchClass.PROBABLE and Reason.UNSUPPORTED_ECOSYSTEM_SEMANTICS in pub.reasons


def test_workstream_g_ecosystems_confirm_in_range_and_never_outside():
    """Phase 2 completion (G): cargo, gem, nuget and composer range hits are CONFIRMED; outside the range is NO_MATCH."""
    crates = match_osv(comp(purl="pkg:cargo/serde@1.0.0"), osv("crates.io", "serde", ranges=[sem(fixed="1.0.1")]))
    assert crates.match_class is MatchClass.CONFIRMED
    assert match_osv(comp(purl="pkg:cargo/serde@1.0.1"), osv("crates.io", "serde", ranges=[sem(fixed="1.0.1")])).match_class is MatchClass.NO_MATCH
    gem_list = match_osv(comp(purl="pkg:gem/rails@7.0.4"), osv("RubyGems", "rails", versions=["7.0.4"]))
    assert gem_list.match_class is MatchClass.CONFIRMED and Reason.LIST_ONLY_ECOSYSTEM not in gem_list.reasons
    assert match_osv(comp(purl="pkg:gem/rails@7.0.5"), osv("RubyGems", "rails", versions=["7.0.4"])).match_class is MatchClass.NO_MATCH


def test_records_for_other_packages_or_ecosystems_do_not_apply_and_names_are_never_fuzzy_matched():
    ident = comp(purl="pkg:npm/lodash@4.17.20")
    for record in (osv("npm", "lodash-es", ranges=[sem()]), osv("npm", "Lodash", ranges=[sem()]), osv("npm", "lodas", ranges=[sem()]),
                   osv("PyPI", "lodash", ranges=[sem()]), osv("npm:legacy", "lodash", ranges=[sem()])):
        assert match_osv(ident, record) is None
    assert match_osv(comp(cpe="cpe:2.3:a:lodash:lodash:4.17.20:*:*:*:*:*:*:*"), osv("npm", "lodash", ranges=[sem()])) is None


def test_withdrawn_records_are_excluded():
    assert match_osv(comp(purl="pkg:npm/lodash@1.0.0"), osv("npm", "lodash", ranges=[sem()], withdrawn=True)) is None


# ---------------------------------------------------------------- NVD / CPE classification

APACHE = "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"


def test_cpe_match_inside_nvd_bounds_is_probable_and_never_states_a_fix():
    m = match_nvd(comp(cpe=APACHE), nvd(simple(start_including="2.0.1", end_excluding="2.15.0")))
    assert m.match_class is MatchClass.PROBABLE
    assert m.reasons[:2] == (Reason.CPE_SOURCE_UNVERIFIED, Reason.VERSION_WITHIN_NVD_BOUNDS)
    e = m.evidence
    assert e["identifier_used"] == "cpe" and e["matched_identity"] == {"part": "a", "vendor": "apache", "product": "log4j"}
    assert e["fixed_in"] is None and e["fixed_versions"] == [] and e["notes"]
    assert e["matched"]["criteria"] == LOG4J and e["matched"]["bounds"] == {"versionStartIncluding": "2.0.1", "versionEndExcluding": "2.15.0"}
    assert e["matched"]["configuration"]["simple"] is True


def test_no_cpe_derived_result_is_ever_confirmed():
    cpes = [APACHE, "cpe:2.3:a:apache:log4j:2.15.0:*:*:*:*:*:*:*", "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:apache:log4j:2.14.1-rc1:*:*:*:*:*:*:*", "cpe:/a:apache:log4j:2.14.1"]
    configs = [simple(), simple(start_including="2.0", end_excluding="2.15.0"), simple("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"),
               NvdConfiguration((NvdNode((NvdCpeMatch(True, LOG4J),)), NvdNode((NvdCpeMatch(False, "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"),))), "AND")]
    seen = set()
    for c, cfg in itertools.product(cpes, configs):
        m = match_nvd(comp(cpe=c), nvd(cfg))
        if m is not None:
            seen.add(m.match_class)
            assert m.match_class is not MatchClass.CONFIRMED
            assert Reason.CPE_SOURCE_UNVERIFIED in m.reasons
    assert {MatchClass.PROBABLE, MatchClass.NO_MATCH, MatchClass.INSUFFICIENT_INFORMATION} <= seen


def test_version_outside_numeric_bounds_is_no_match():
    m = match_nvd(comp(cpe="cpe:2.3:a:apache:log4j:2.17.1:*:*:*:*:*:*:*"), nvd(simple(end_excluding="2.15.0")))
    assert m.match_class is MatchClass.NO_MATCH and Reason.VERSION_OUTSIDE_NVD_BOUNDS in m.reasons


def test_non_numeric_versions_are_probable_not_compared():
    m = match_nvd(comp(cpe="cpe:2.3:a:apache:log4j:2.14.1-rc1:*:*:*:*:*:*:*"), nvd(simple(end_excluding="2.15.0")))
    assert m.match_class is MatchClass.PROBABLE and Reason.CPE_VERSION_NOT_COMPARABLE in m.reasons


def test_unspecified_or_wildcard_cpe_versions_are_insufficient():
    m = match_nvd(comp(cpe="cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"), nvd(simple(end_excluding="2.15.0")))
    assert m.match_class is MatchClass.INSUFFICIENT_INFORMATION and Reason.CPE_VERSION_UNSPECIFIED in m.reasons
    m = match_nvd(comp(cpe="cpe:2.3:a:apache:log4j:2.1?:*:*:*:*:*:*:*"), nvd(simple(end_excluding="2.15.0")))
    assert m.match_class is MatchClass.INSUFFICIENT_INFORMATION and Reason.CPE_WILDCARD_PATTERN_NOT_SUPPORTED in m.reasons


def test_and_configurations_are_not_flattened_and_need_review():
    platform = NvdNode((NvdCpeMatch(False, "cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*"),))
    cfg = NvdConfiguration((NvdNode((NvdCpeMatch(True, LOG4J, NvdBounds(end_excluding="2.15.0")),)), platform), "AND")
    m = match_nvd(comp(cpe=APACHE), nvd(cfg))
    assert m.match_class is MatchClass.PROBABLE and Reason.NVD_CONFIGURATION_REQUIRES_ADDITIONAL_CONDITIONS in m.reasons
    assert m.evidence["matched"]["configuration"]["operator"] == "AND"
    assert [n["operator"] for n in m.evidence["matched"]["configuration"]["nodes"]] == ["OR", "OR"]
    and_node = NvdConfiguration((NvdNode((NvdCpeMatch(True, LOG4J), NvdCpeMatch(True, "cpe:2.3:a:apache:other:*:*:*:*:*:*:*:*")), "AND"),))
    assert Reason.NVD_CONFIGURATION_REQUIRES_ADDITIONAL_CONDITIONS in match_nvd(comp(cpe=APACHE), nvd(and_node)).reasons


def test_negated_configurations_never_yield_no_match():
    cfg = NvdConfiguration((NvdNode((NvdCpeMatch(True, LOG4J, NvdBounds(end_excluding="2.0")),), negate=True),))
    m = match_nvd(comp(cpe=APACHE), nvd(cfg))
    assert m.match_class is MatchClass.PROBABLE and Reason.NVD_NEGATED_CONFIGURATION in m.reasons


def test_exact_version_criteria_and_attribute_semantics():
    exact = simple("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*")
    assert Reason.CPE_EXACT_VERSION_MATCH in match_nvd(comp(cpe=APACHE), nvd(exact)).reasons
    other = match_nvd(comp(cpe="cpe:2.3:a:apache:log4j:2.14.0:*:*:*:*:*:*:*"), nvd(exact))
    assert other.match_class is MatchClass.NO_MATCH
    sp = simple("cpe:2.3:a:apache:log4j:*:sp1:*:*:*:*:*:*")
    unspecified = match_nvd(comp(cpe=APACHE), nvd(sp))                       # component update ANY vs criteria sp1
    assert unspecified.match_class is MatchClass.PROBABLE and Reason.CPE_ATTRIBUTE_UNSPECIFIED in unspecified.reasons
    mismatch = match_nvd(comp(cpe="cpe:2.3:a:apache:log4j:2.14.1:sp2:*:*:*:*:*:*"), nvd(sp))
    assert mismatch.match_class is MatchClass.NO_MATCH and Reason.CPE_ATTRIBUTE_MISMATCH in mismatch.reasons
    na = simple("cpe:2.3:a:apache:log4j:-:*:*:*:*:*:*:*")
    assert match_nvd(comp(cpe=APACHE), nvd(na)).match_class is MatchClass.NO_MATCH
    exact_with_bounds = simple("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*", end_excluding="3.0")
    assert Reason.NVD_MATCH_CRITERIA_UNSUPPORTED in match_nvd(comp(cpe=APACHE), nvd(exact_with_bounds)).reasons


def test_cpe_and_component_version_conflict():
    m = match_nvd(comp(cpe=APACHE, version="2.17.0"), nvd(simple(end_excluding="2.15.0")))
    assert m.match_class is MatchClass.PROBABLE and Reason.VERSION_CONFLICT_WITH_CPE in m.reasons
    out = match_nvd(comp(cpe="cpe:2.3:a:apache:log4j:2.17.1:*:*:*:*:*:*:*", version="2.10.0"), nvd(simple(end_excluding="2.15.0")))
    assert out.match_class is MatchClass.INSUFFICIENT_INFORMATION                     # "not affected" is unreliable here
    assert Reason.VERSION_CONFLICT_WITH_CPE not in match_nvd(comp(cpe=APACHE, version="2.14.1.0"), nvd(simple())).reasons  # numerically equal


def test_nvd_records_for_other_products_rejected_records_and_non_vulnerable_entries_do_not_apply():
    ident = comp(cpe=APACHE)
    assert match_nvd(ident, nvd(simple("cpe:2.3:a:apache:log4net:*:*:*:*:*:*:*:*"))) is None
    assert match_nvd(ident, nvd(simple("cpe:2.3:a:apachee:log4j:*:*:*:*:*:*:*:*"))) is None
    assert match_nvd(ident, nvd(simple(vulnerable=False))) is None
    assert match_nvd(ident, nvd(simple(), rejected=True)) is None
    assert match_nvd(ident, nvd(simple("not a cpe"))) is None
    assert match_nvd(comp(purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"), nvd(simple())) is None


# ---------------------------------------------------------------- identifiers and aliases

def test_identifiers_are_validated_and_normalised():
    assert normalise_identifier("cve-2021-44228") == ("CVE-2021-44228", "cve")
    assert normalise_identifier("ghsa-JFH8-C2JP-5V3Q") == ("GHSA-jfh8-c2jp-5v3q", "ghsa")
    assert normalise_identifier("PYSEC-2021-19") == ("PYSEC-2021-19", "pysec")
    assert normalise_identifier("GO-2022-0001") == ("GO-2022-0001", "go")
    assert normalise_identifier("rhsa-2024:1234") == ("RHSA-2024:1234", "other")
    # Regression (2A.2): a known prefix with the wrong shape used to be accepted as an "other" identifier.
    for bad in ("", "CVE-21-1", "cve-2021-abc", "GHSA-1111-2222-3333", "PYSEC-x", "GO-22-1", "not an id", "CVE 2021 44228",
                None, "x" * 101):
        assert normalise_identifier(bad) is None


def test_aliases_are_deduplicated_and_the_canonical_id_needs_exactly_one_cve():
    aliases = normalise_aliases("GHSA-jfh8-c2jp-5v3q", ["CVE-2021-44228", "cve-2021-44228", "GHSA-JFH8-C2JP-5V3Q", "junk", "PYSEC-2021-1"])
    assert aliases == [("CVE-2021-44228", "cve"), ("PYSEC-2021-1", "pysec")]
    assert canonical_id("GHSA-jfh8-c2jp-5v3q", aliases) == "CVE-2021-44228"
    two = normalise_aliases("GHSA-jfh8-c2jp-5v3q", ["CVE-2021-44228", "CVE-2021-45046"])
    assert canonical_id("GHSA-jfh8-c2jp-5v3q", two) == "GHSA-jfh8-c2jp-5v3q"
    assert canonical_id("CVE-2021-44228", two) == "CVE-2021-44228"
    assert len(normalise_aliases("OSV-2020-1", [f"CVE-2020-{i:05d}" for i in range(MAX_ALIASES + 20)])) == MAX_ALIASES
    with pytest.raises(ValueError):
        canonical_id("not an id", [])


def test_multiple_source_records_keep_their_own_identity_and_share_a_canonical_id():
    ghsa = osv("npm", "lodash", ranges=[sem(fixed="4.17.21")], aliases=["CVE-2021-23337"], rid="GHSA-35jh-r3h4-6jhm")
    snyk = osv("npm", "lodash", ranges=[sem(fixed="4.17.21")], aliases=["CVE-2021-23337"], rid="OSV-2021-1")
    a, b = (match_osv(comp(purl="pkg:npm/lodash@4.17.20"), r) for r in (ghsa, snyk))
    assert a.canonical_id == b.canonical_id == "CVE-2021-23337" and a.source_id != b.source_id


# ---------------------------------------------------------------- evidence and purity

def test_evidence_is_complete_json_and_bounded():
    events = tuple(("introduced", f"1.{i}.0") for i in range(80))
    m = match_osv(comp(purl="pkg:npm/lodash@1.5.0"), osv("npm", "lodash", ranges=[OsvRange("SEMVER", events)]))
    e = json.loads(json.dumps(m.evidence))
    assert set(e) == {"evidence_version", "source", "source_id", "canonical_id", "component", "identifier_used", "matched_identity",
                      "evaluated_version", "version_source", "comparator", "matched", "fixed_in", "fixed_versions", "match_class",
                      "reasons", "notes"}
    assert e["component"] == {"identity_key": KEY, "purl": "pkg:npm/lodash@1.5.0", "cpe": None, "version": None}
    assert len(e["matched"]["events"]) == 50
    assert e["reasons"] == [r.value for r in m.reasons]


FORBIDDEN = ("sqlalchemy", "psycopg", "app.db", "app.models", "app.api", "app.services", "fastapi", "httpx", "requests",
             "urllib.request", "http.client", "socket", "subprocess", "os", "pathlib", "shutil", "asyncio", "threading")


def test_the_engine_is_pure():
    root = Path(__file__).resolve().parents[1] / "app" / "modules" / "sbom" / "vulnerabilities"
    files = sorted(root.rglob("*.py"))
    assert len(files) >= 12
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            for name in names:
                assert not any(name == f or name.startswith(f + ".") for f in FORBIDDEN), f"{path.name} imports {name}"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in ("open", "exec", "eval", "__import__"), f"{path.name} calls {node.func.id}"
