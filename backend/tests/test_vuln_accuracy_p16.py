"""P1-6 vulnerability-intelligence accuracy: CVSS v4 severity resolution (A), ecosystem package-name
canonicalisation (B) and stable vulnerability identity across catalogue re-imports (C).

Database-free: run with --noconftest. Every CVE/GHSA id, score and vector below is synthetic test data.
"""
from __future__ import annotations

from datetime import UTC, datetime

import pytest
from sqlalchemy.dialects import postgresql

from app.models.enums import Severity
from app.modules.sbom.catalogue.records import CatalogueRecord
from app.modules.sbom.catalogue.sql_store import keep_assigned_key
from app.modules.sbom.vulnerabilities.classification import MatchClass
from app.modules.sbom.vulnerabilities.cvss import (
    UNDETERMINED_NO_CVSS, UNDETERMINED_V4_VECTOR_ONLY, UNDETERMINED_VECTOR_NOT_CALCULABLE, calculate, resolve_severity,
)
from app.modules.sbom.vulnerabilities.identifiers import (
    canonical_id, normalise_aliases, resolve_key, stable_canonical_id,
)
from app.modules.sbom.vulnerabilities.matching import ComponentInput, OsvRecord, identify_component, match_osv
from app.modules.sbom.vulnerabilities.purl import comparison_key, package_identity, parse_purl
from app.modules.sbom.vulnerabilities.ranges import OsvAffected, OsvRange

KEY = "b" * 64
V4_CRIT = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
V31_CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"            # 9.8
V31_MED = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"             # 5.4
V2_HIGH = "AV:N/AC:L/Au:N/C:P/I:P/A:P"                               # 7.5


def cvss_row(version, vector=None, base=None, calc="auto"):
    if calc == "auto":
        calc = calculate(vector, version).score if vector else None
    return {"kind": "cvss", "cvss_version": version, "vector": vector, "base_score": base, "calculated_base_score": calc}


# ================================================================ A. CVSS v2 / v3.x / v4 resolution

def test_v4_only_with_source_score_is_critical_not_medium():
    r = resolve_severity([cvss_row("4.0", V4_CRIT, base=9.3)])
    assert (r.score, r.origin, r.band, r.version, r.vector) == (9.3, "source", "critical", "4.0", V4_CRIT)
    assert not r.undetermined and r.undetermined_reason is None


def test_v4_vector_without_score_is_undetermined_never_medium():
    row = cvss_row("4.0", V4_CRIT)
    assert row["calculated_base_score"] is None                  # no v4 calculator: never hand-rolled
    r = resolve_severity([row])
    assert r.score is None and r.band == "unscored" and r.undetermined
    assert r.undetermined_reason == UNDETERMINED_V4_VECTOR_ONLY
    assert r.vector is None and r.origin is None                  # no substitute band, no invented score


def test_missing_everything_is_undetermined():
    assert resolve_severity([]).undetermined_reason == UNDETERMINED_NO_CVSS
    qualitative = [{"kind": "qualitative", "cvss_version": None, "vector": None, "base_score": None,
                    "calculated_base_score": None, "base_severity": "CRITICAL"}]
    r = resolve_severity(qualitative)                             # GHSA database_specific is not a CVSS score
    assert r.undetermined and r.band == "unscored" and r.undetermined_reason == UNDETERMINED_NO_CVSS


def test_uncalculable_v3_vector_is_undetermined_with_its_own_reason():
    r = resolve_severity([cvss_row("3.1", "CVSS:3.1/AV:N/AC:L", calc=None)])
    assert r.undetermined and r.undetermined_reason == UNDETERMINED_VECTOR_NOT_CALCULABLE


def test_v2_and_v3_calculated_and_source_scores():
    assert resolve_severity([cvss_row("2.0", V2_HIGH)]).band == "high"
    r = resolve_severity([cvss_row("3.1", V31_CRIT)])
    assert (r.score, r.origin, r.band) == (9.8, "calculated", "critical")
    r = resolve_severity([cvss_row("3.1", V31_MED, base=5.4)])
    assert (r.score, r.origin, r.band) == (5.4, "source", "medium")


def test_mixed_sources_keep_precedence_source_over_calculated():
    # a source score always beats a calculated one, even when the calculated one is higher (the list SQL rule)
    r = resolve_severity([cvss_row("3.1", V31_CRIT), cvss_row("4.0", V4_CRIT, base=6.9)])
    assert (r.score, r.origin, r.version, r.band) == (6.9, "source", "4.0", "medium")
    # highest source score of any version wins; the v4 vector-only row does not make it undetermined
    r = resolve_severity([cvss_row("4.0", V4_CRIT), cvss_row("3.1", V31_CRIT, base=9.8), cvss_row("2.0", V2_HIGH, base=7.5)])
    assert (r.score, r.origin, r.version, r.vector) == (9.8, "source", "3.1", V31_CRIT)
    # v4 vector-only + calculable v3 -> the calculated v3 score (existing precedence), not undetermined
    r = resolve_severity([cvss_row("4.0", V4_CRIT), cvss_row("3.1", V31_MED)])
    assert (r.score, r.origin, r.band) == (5.4, "calculated", "medium")
    # equal source scores: the newest CVSS version's vector is kept (deterministic)
    r = resolve_severity([cvss_row("3.1", V31_CRIT, base=9.3), cvss_row("4.0", V4_CRIT, base=9.3)])
    assert (r.version, r.vector) == ("4.0", V4_CRIT)


def test_scores_from_the_store_as_decimal_strings_and_out_of_range_values():
    from decimal import Decimal
    assert resolve_severity([cvss_row("4.0", V4_CRIT, base=Decimal("9.3"))]).score == 9.3
    assert resolve_severity([cvss_row("4.0", V4_CRIT, base=11.0)]).undetermined     # never trusted outside 0..10


def test_band_edges_match_the_list_filter_bands():
    for score, band in ((0.0, "low"), (3.9, "low"), (4.0, "medium"), (6.9, "medium"), (7.0, "high"), (8.9, "high"),
                        (9.0, "critical"), (10.0, "critical")):
        assert resolve_severity([cvss_row("4.0", V4_CRIT, base=score)]).band == band


def test_promotion_severity_uses_the_resolved_value_and_flags_undetermined():
    fl = pytest.importorskip("app.modules.sbom_vulnerabilities.finding_link")
    sev, source, cvss, label = fl.promotion_severity(resolve_severity([cvss_row("4.0", V4_CRIT, base=9.3)]))
    assert (sev, source, label) == (Severity.CRITICAL, "cvss", None)
    assert (cvss.version, cvss.base_score, cvss.vector) == ("4.0", 9.3, V4_CRIT)
    sev, source, cvss, label = fl.promotion_severity(resolve_severity([cvss_row("4.0", V4_CRIT)]))
    assert source == "default" and cvss is None and label == fl.UNDETERMINED_LABEL and len(label) <= 32
    assert sev is fl.UNDETERMINED_PLACEHOLDER
    sev, source, cvss, _ = fl.promotion_severity(resolve_severity([cvss_row("2.0", V2_HIGH)]))
    assert (sev, source, cvss.version) == (Severity.HIGH, "cvss", "2.0")


# ================================================================ B. ecosystem canonicalisation

def ident(purl):
    return identify_component(ComponentInput(KEY, purl=purl))


def osv(ecosystem, name, fixed="99.0.0", intro="0", rtype="ECOSYSTEM"):
    rng = OsvRange(rtype, (("introduced", intro), ("fixed", fixed)))
    return OsvRecord("GHSA-2222-3333-4444", (OsvAffected(ecosystem, name, (rng,), (), False),), ("CVE-2099-0001",))


@pytest.mark.parametrize("ecosystem,a,b,equal", [
    ("NuGet", "Newtonsoft.json", "Newtonsoft.Json", True),
    ("NuGet", "NEWTONSOFT.JSON", "newtonsoft.json", True),
    ("NuGet", "Newtonsoft.Json", "Newtonsoft.Json.Bson", False),
    ("Packagist", "Laravel/Framework", "laravel/framework", True),
    ("Packagist", "laravel/framework", "laravel/frameworks", False),
    ("PyPI", "Django_Rest.Framework", "django-rest-framework", True),
    ("PyPI", "zope.interface", "Zope-Interface", True),
    ("npm", "JSONStream", "jsonstream", False),            # legacy mixed-case npm names are distinct packages
    ("npm", "@Scope/pkg", "@scope/pkg", False),
    ("RubyGems", "Rails", "rails", False),
    ("Maven", "org.Apache:Log4j-core", "org.apache:log4j-core", False),
    ("Go", "github.com/Sirupsen/logrus", "github.com/sirupsen/logrus", False),
    ("crates.io", "Serde", "serde", False),
])
def test_comparison_key_table(ecosystem, a, b, equal):
    assert (comparison_key(ecosystem, a) == comparison_key(ecosystem, b)) is equal


def test_identity_and_display_name_are_never_changed():
    pkg = package_identity(parse_purl("pkg:nuget/Newtonsoft.json@12.0.1"))
    assert (pkg.ecosystem, pkg.name, pkg.original_name) == ("NuGet", "Newtonsoft.json", "Newtonsoft.json")
    pkg = package_identity(parse_purl("pkg:composer/Laravel/Framework@10.0.0"))
    assert pkg.name == "Laravel/Framework"
    assert comparison_key("NuGet", None) is None


@pytest.mark.parametrize("purl,ecosystem,name,fixed,expected", [
    ("pkg:nuget/Newtonsoft.json@12.0.1", "NuGet", "Newtonsoft.Json", "13.0.1", MatchClass.CONFIRMED),
    ("pkg:nuget/newtonsoft.json@13.0.1", "NuGet", "Newtonsoft.Json", "13.0.1", MatchClass.NO_MATCH),
    ("pkg:nuget/NEWTONSOFT.JSON@13.0.0.1", "NuGet", "Newtonsoft.Json", "13.0.1", MatchClass.CONFIRMED),   # 4th part
    ("pkg:nuget/Newtonsoft.Json@13.0.1-beta1", "NuGet", "newtonsoft.json", "13.0.1", MatchClass.CONFIRMED),  # prerelease
    ("pkg:composer/Laravel/Framework@10.0.0", "Packagist", "laravel/framework", "10.0.1", MatchClass.CONFIRMED),
    ("pkg:composer/laravel/framework@v10.0.1", "Packagist", "Laravel/Framework", "10.0.1", MatchClass.NO_MATCH),
    ("pkg:pypi/Django_Rest.Framework@3.0.0", "PyPI", "djangorestframework", "3.1.0", None),               # different name
    ("pkg:pypi/django-rest-framework@3.0.0", "PyPI", "Django_Rest_Framework", "3.1.0", MatchClass.CONFIRMED),
])
def test_matching_canonicalises_both_sides(purl, ecosystem, name, fixed, expected):
    result = match_osv(ident(purl), osv(ecosystem, name, fixed=fixed))
    assert (result.match_class if result else None) is expected


@pytest.mark.parametrize("purl,ecosystem,name,rtype", [
    ("pkg:npm/jsonstream@1.0.0", "npm", "JSONStream", "SEMVER"),
    ("pkg:gem/Rails@7.0.0", "RubyGems", "rails", "ECOSYSTEM"),
    ("pkg:maven/org.Apache/log4j-core@2.14.1", "Maven", "org.apache:log4j-core", "ECOSYSTEM"),
    ("pkg:golang/github.com/Sirupsen/logrus@v1.0.0", "Go", "github.com/sirupsen/logrus", "SEMVER"),
])
def test_case_sensitive_ecosystems_are_never_case_folded(purl, ecosystem, name, rtype):
    assert match_osv(ident(purl), osv(ecosystem, name, rtype=rtype)) is None


def test_case_sensitive_ecosystems_still_match_exactly():
    assert match_osv(ident("pkg:npm/JSONStream@1.0.0"), osv("npm", "JSONStream", rtype="SEMVER")).match_class is MatchClass.CONFIRMED
    assert match_osv(ident("pkg:gem/rails@7.0.0"), osv("RubyGems", "rails")).match_class is MatchClass.CONFIRMED
    assert match_osv(ident("pkg:maven/org.apache/log4j-core@2.14.1"),
                     osv("Maven", "org.apache:log4j-core")).match_class is MatchClass.CONFIRMED
    assert match_osv(ident("pkg:golang/github.com/sirupsen/logrus@v1.0.0"),
                     osv("Go", "github.com/sirupsen/logrus", rtype="SEMVER")).match_class is MatchClass.CONFIRMED


def test_candidate_index_uses_the_same_comparison_form():
    repo = pytest.importorskip("app.modules.sbom_vulnerabilities.repository")
    c = repo.Candidates(key_form=repo.osv_package_key)
    c.records["r1"] = "record"
    c.by_key[repo.osv_package_key(("NuGet", "Newtonsoft.Json"))].append("r1")
    assert c.for_keys([("NuGet", "newtonsoft.JSON")]) == [("r1", "record")]
    assert c.for_key(("NuGet", "NEWTONSOFT.JSON")) == [("r1", "record")]
    c.by_key[repo.osv_package_key(("npm", "JSONStream"))].append("r1")
    assert c.for_key(("npm", "jsonstream")) == []
    nvd = repo.Candidates()                                         # NVD keys are left exactly as given
    nvd.records["n"] = "x"
    nvd.by_key[("apache", "log4j")].append("n")
    assert nvd.for_key(("apache", "log4j")) == [("n", "x")] and nvd.for_key(("Apache", "log4j")) == []


def test_candidate_sql_folds_case_only_for_case_insensitive_ecosystems():
    repo = pytest.importorskip("app.modules.sbom_vulnerabilities.repository")
    cond = repo.osv_package_condition({("NuGet", "Newtonsoft.json"), ("Packagist", "Laravel/Framework"), ("npm", "JSONStream")})
    sql = str(cond.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))
    assert "lower(vuln_affected_packages.package_name) IN ('newtonsoft.json')" in sql
    assert "lower(vuln_affected_packages.package_name) IN ('laravel/framework')" in sql
    assert "'JSONStream'" in sql and "'jsonstream'" not in sql      # npm compared exactly, never lowered
    only_exact = str(repo.osv_package_condition({("npm", "a")}).compile(dialect=postgresql.dialect()))
    assert "lower(" not in only_exact


# ================================================================ C. stable vulnerability identity

GHSA = "GHSA-2222-3333-4444"
GHSA2 = "GHSA-5555-6666-7777"
CVE1, CVE2, CVE3 = "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"


def aliases(*ids):
    return normalise_aliases(GHSA, list(ids))


def reimport(previous, *ids, source=GHSA):
    return stable_canonical_id(source, normalise_aliases(source, list(ids)), previous)


def test_gaining_a_second_cve_keeps_the_assigned_cve_key():
    first = canonical_id(GHSA, aliases(CVE1))
    assert first == CVE1
    assert canonical_id(GHSA, aliases(CVE1, CVE2)) == GHSA          # the pure rule would move the key ...
    assert reimport(first, CVE1, CVE2) == CVE1                      # ... the stored key does not move
    assert reimport(first, CVE2, CVE1) == CVE1                      # alias order is irrelevant
    assert reimport(reimport(first, CVE1, CVE2), CVE1, CVE2, CVE3) == CVE1


def test_alias_reordering_and_unchanged_sets_never_move_the_key():
    assert reimport(CVE1, GHSA2, CVE1) == CVE1 == reimport(CVE1, CVE1, GHSA2)
    assert reimport(GHSA, GHSA2) == GHSA
    assert stable_canonical_id(CVE1, normalise_aliases(CVE1, [GHSA]), CVE1) == CVE1     # CVE record: always itself


def test_losing_the_cve_moves_the_key_back_to_the_own_id_never_to_an_unrelated_id():
    assert reimport(CVE1) == GHSA                                   # the record no longer names CVE1
    assert reimport(CVE1, CVE2) == CVE2                             # replaced alias: CVE1 no longer describes it
    assert reimport(CVE1, CVE2, CVE3) == GHSA


def test_gaining_the_first_cve_upgrades_and_the_old_key_stays_resolvable():
    new = reimport(GHSA, CVE1)
    assert new == CVE1                                              # CVE-first rule (VEX statement correlation)
    catalogue = [(GHSA, new, (CVE1,)), (CVE1, CVE1, (GHSA,))]       # the GHSA record and an NVD record
    assert resolve_key(GHSA, catalogue) == CVE1                     # a decision/link keyed GHSA finds CVE1
    assert resolve_key(CVE1, catalogue) == CVE1


def test_resolution_of_existing_keys_after_each_transition():
    # gains a second CVE: key kept, so it is still a current canonical id
    catalogue = [(GHSA, reimport(CVE1, CVE1, CVE2), (CVE1, CVE2))]
    assert resolve_key(CVE1, catalogue) == CVE1
    # loses its CVE: a key equal to the own id resolves; the dropped CVE key resolves to nothing (never guessed)
    catalogue = [(GHSA, reimport(CVE1), ())]
    assert resolve_key(GHSA, catalogue) == GHSA
    assert resolve_key(CVE1, catalogue) is None
    # GHSA <-> CVE reordering between the record id and its aliases
    assert resolve_key("ghsa-2222-3333-4444", [(GHSA, CVE1, (CVE1,))]) == CVE1     # case-normalised identifiers


def test_unrelated_records_are_never_merged():
    catalogue = [(GHSA, CVE1, (CVE1,)), (GHSA2, CVE2, (CVE2,))]
    assert resolve_key(GHSA, catalogue) == CVE1 and resolve_key(GHSA2, catalogue) == CVE2
    # a key named as an alias by two records with different canonical ids is ambiguous -> unresolved
    catalogue = [("GHSA-8888-9999-cccc", "GHSA-8888-9999-cccc", (CVE3, CVE1)), ("PYSEC-2099-1", "PYSEC-2099-1", (CVE3, CVE2))]
    assert resolve_key(CVE3, catalogue) is None
    assert resolve_key("not an id", catalogue) is None
    assert resolve_key(CVE3, []) is None


def _record(source_id, alias_ids, canonical=None):
    al = normalise_aliases(source_id, list(alias_ids))
    return CatalogueRecord(source="osv", source_id=source_id, canonical_id=canonical or canonical_id(source_id, al),
                           status="active", modified_at=datetime(2099, 1, 1, tzinfo=UTC), raw_sha256="0" * 64, aliases=al)


def test_store_keeps_the_assigned_key_on_update():
    rec = _record(GHSA, [CVE1, CVE2])
    assert rec.canonical_id == GHSA
    kept = keep_assigned_key(rec, CVE1)
    assert kept.canonical_id == CVE1 and kept.aliases == rec.aliases and kept.source_id == GHSA
    assert keep_assigned_key(rec, None) is rec and keep_assigned_key(rec, GHSA) is rec
    assert keep_assigned_key(_record(GHSA, [CVE2]), CVE1).canonical_id == CVE2
