"""Analysis evaluation: catalogue rows -> engine -> stored results (checkpoint 2A.4). Database-free: --noconftest.

The catalogue rows are produced by the REAL 2A.3 parsers from synthetic OSV /
NVD documents and converted exactly as the repository stores and reads them,
so this exercises importer -> catalogue shape -> engine -> analysis rows.
"""
from __future__ import annotations

import copy
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from app.models.sbom_vulnerability import MAX_EVIDENCE_BYTES
from app.modules.sbom.catalogue.limits import ImportLimits
from app.modules.sbom.catalogue.nvd import parse_nvd_item
from app.modules.sbom.catalogue.osv import parse_osv_record
from app.modules.sbom_vulnerabilities.evaluation import (
    ComponentRow, Summary, bounded_evidence, evaluate_component, freshness, identities_for_lookup, nvd_record, osv_record,
)

L = ImportLimits()
AID, ORG, PID = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
KEY = "b" * 64


def osv_from(doc):
    """What the repository rebuilds from stored vuln_affected_packages rows."""
    rec = parse_osv_record(doc, L)
    rows = [{"ecosystem": a.ecosystem, "package_name_original": a.package_name_original, "ranges": a.ranges,
             "versions": a.versions, "versions_truncated": a.versions_truncated} for a in rec.affected]
    return uuid.uuid4(), osv_record(rec.source_id, [a for a, _ in rec.aliases], rec.status == "withdrawn", rows), rec


def nvd_from(item):
    rec = parse_nvd_item(item, L)
    return uuid.uuid4(), nvd_record(rec.source_id, rec.status == "rejected", rec.configurations), rec


LODASH = {"id": "GHSA-35jh-r3h4-6jhm", "modified": "2024-01-01T00:00:00Z", "aliases": ["CVE-2021-23337"],
          "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]},
                                   {"type": "SEMVER", "events": [{"introduced": "5.0.0"}, {"fixed": "5.0.2"}]}]}]}
GIT_ONLY = {"id": "OSV-2024-1", "modified": "2024-01-01T00:00:00Z",
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                          "ranges": [{"type": "GIT", "repo": "https://example.com/r.git", "events": [{"introduced": "0"}]}]}]}
LOG4J_CPE = "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"


def nvd_item(configs, status="Analyzed", cve="CVE-2021-44228"):
    return {"cve": {"id": cve, "published": "2021-12-10T10:15:09.143", "lastModified": "2023-04-03T20:15:08.100",
                    "vulnStatus": status, "descriptions": [{"lang": "en", "value": "x"}], "references": [],
                    "configurations": configs}}


def simple_cfg(**bounds):
    return [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
        {"vulnerable": True, "criteria": LOG4J_CPE, "matchCriteriaId": "A1B2C3D4-0000-4000-8000-000000000001", **bounds}]}]}]


def run(row, osv=(), nvd=(), canonical=None):
    return evaluate_component(row, list(osv), list(nvd), analysis_id=AID, organization_id=ORG, project_id=PID, canonical_ids=canonical)


def row(purl=None, cpe=None, version=None):
    return ComponentRow(KEY, purl, cpe, version)


# ---------------------------------------------------------------- OSV

def test_confirmed_osv_match_is_stored_with_evidence_and_fixed_versions():
    rid, rec, stored = osv_from(LODASH)
    out = run(row("pkg:npm/lodash@4.17.20"), [(rid, rec)], canonical={rid: stored.canonical_id})
    assert out.result["identification_status"] == "identified" and out.result["confirmed_count"] == 1
    (m,) = out.matches
    assert (m["match_class"], m["source"], m["canonical_id"], m["source_id"]) == ("confirmed", "osv", "CVE-2021-23337", "GHSA-35jh-r3h4-6jhm")
    # Fixed versions come from the range that affects this version only (not the 5.x range's fix).
    assert m["fixed_versions"] == ["4.17.21"] and m["evidence"]["fixed_in"] == "4.17.21"
    assert m["matched_identifier"] == "npm lodash" and m["comparator"] == "semver" and m["evaluated_version"] == "4.17.20"
    assert m["analysis_id"] == AID and m["project_id"] == PID and m["organization_id"] == ORG and m["source_record_id"] == rid


def test_second_affected_range_is_evaluated():
    rid, rec, _ = osv_from(LODASH)
    assert run(row("pkg:npm/lodash@5.0.1"), [(rid, rec)]).matches[0]["evidence"]["fixed_in"] == "5.0.2"


def test_no_match_is_counted_but_never_stored():
    rid, rec, _ = osv_from(LODASH)
    out = run(row("pkg:npm/lodash@4.17.21"), [(rid, rec)])
    assert out.matches == [] and out.result["no_match_count"] == 1 and out.result["confirmed_count"] == 0


def test_probable_and_insufficient_osv_results_are_stored_with_their_class():
    rid, rec, _ = osv_from(GIT_ONLY)
    assert run(row("pkg:npm/lodash@1.0.0"), [(rid, rec)]).matches[0]["match_class"] == "probable"
    rid2, rec2, _ = osv_from(LODASH)
    out = run(row("pkg:npm/lodash"), [(rid2, rec2)])                         # no version
    assert out.matches[0]["match_class"] == "insufficient_information" and out.result["insufficient_count"] == 1
    assert out.result["reason_code"] == "missing_version"


def test_conflicting_purl_and_component_versions_are_insufficient():
    rid, rec, _ = osv_from(LODASH)
    out = run(row("pkg:npm/lodash@4.17.20", version="4.17.25"), [(rid, rec)])
    assert out.matches[0]["match_class"] == "insufficient_information" and out.result["reason_code"] == "version_conflict"


def test_withdrawn_records_never_match():
    doc = copy.deepcopy(LODASH) | {"withdrawn": "2024-02-01T00:00:00Z"}
    rid, rec, _ = osv_from(doc)
    out = run(row("pkg:npm/lodash@4.17.20"), [(rid, rec)])
    assert out.matches == [] and out.result["no_match_count"] == 0


def test_unidentifiable_components_still_get_a_result_row():
    for r, reason in ((row(version="1.0"), "no_package_identifier"), (row("not a purl"), "invalid_purl"),
                      (row("pkg:deb/debian/curl@7.88.1-10"), "distribution_release_unknown"),
                      (row("pkg:generic/curl@7.88.1"), "unsupported_ecosystem")):
        out = run(r)
        assert out.result["identification_status"] == "unidentified" and out.result["reason_code"] == reason
        assert out.result["identifier_kind"] == "none" and out.matches == []


def test_duplicate_candidates_never_create_duplicate_rows():
    rid, rec, _ = osv_from(LODASH)
    out = run(row("pkg:npm/lodash@4.17.20"), [(rid, rec), (rid, rec)])
    assert len(out.matches) == 1 and out.result["confirmed_count"] == 1


def test_separate_source_records_for_one_vulnerability_are_kept_separately():
    rid, rec, stored = osv_from(LODASH)
    rid2, rec2, _ = osv_from(copy.deepcopy(LODASH) | {"id": "OSV-2021-99"})
    out = run(row("pkg:npm/lodash@4.17.20"), [(rid, rec), (rid2, rec2)])
    assert sorted(m["source_id"] for m in out.matches) == ["GHSA-35jh-r3h4-6jhm", "OSV-2021-99"]
    assert {m["canonical_id"] for m in out.matches} == {"CVE-2021-23337"}


# ---------------------------------------------------------------- NVD

APACHE = "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"


def test_nvd_matches_are_probable_at_most_and_never_state_a_fix():
    rid, rec, _ = nvd_from(nvd_item(simple_cfg(versionStartIncluding="2.0.1", versionEndExcluding="2.15.0")))
    out = run(row(cpe=APACHE), nvd=[(rid, rec)])
    (m,) = out.matches
    assert m["match_class"] == "probable" and m["source"] == "nvd" and m["fixed_versions"] == []
    assert "cpe_source_unverified" in m["reasons"] and m["matched_identifier"] == "a:apache:log4j"
    assert out.result["identifier_kind"] == "cpe" and out.result["probable_count"] == 1


def test_nvd_outside_bounds_is_a_counted_no_match():
    rid, rec, _ = nvd_from(nvd_item(simple_cfg(versionEndExcluding="2.15.0")))
    out = run(row(cpe="cpe:2.3:a:apache:log4j:2.17.1:*:*:*:*:*:*:*"), nvd=[(rid, rec)])
    assert out.matches == [] and out.result["no_match_count"] == 1


def test_nvd_and_configurations_and_negation_survive_storage_and_need_review():
    cfg = [{"operator": "AND", "nodes": [
        {"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": True, "criteria": LOG4J_CPE, "matchCriteriaId": "A1B2C3D4-0000-4000-8000-000000000001",
                                                          "versionEndExcluding": "2.15.0"}]},
        {"operator": "OR", "negate": True, "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*",
                                                         "matchCriteriaId": "A1B2C3D4-0000-4000-8000-000000000002"}]}]}]
    rid, rec, _ = nvd_from(nvd_item(cfg))
    (m,) = run(row(cpe=APACHE), nvd=[(rid, rec)]).matches
    assert m["match_class"] == "probable"
    assert {"nvd_configuration_requires_additional_conditions", "nvd_negated_configuration"} <= set(m["reasons"])
    assert m["matched_range"]["configuration"]["operator"] == "AND"


def test_rejected_nvd_records_never_match():
    rid, rec, _ = nvd_from(nvd_item(simple_cfg(), status="Rejected"))
    out = run(row(cpe=APACHE), nvd=[(rid, rec)])
    assert out.matches == [] and out.result["probable_count"] == 0


def test_a_component_with_purl_and_cpe_is_evaluated_against_both_sources():
    rid, rec, _ = osv_from({"id": "GHSA-jfh8-c2jp-5v3q", "modified": "2024-01-01T00:00:00Z", "aliases": ["CVE-2021-44228"],
                            "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.15.0"}]}]}]})
    nid, nrec, _ = nvd_from(nvd_item(simple_cfg(versionEndExcluding="2.15.0")))
    out = run(row("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", cpe=APACHE), [(rid, rec)], [(nid, nrec)])
    assert sorted((m["source"], m["match_class"]) for m in out.matches) == [("nvd", "probable"), ("osv", "confirmed")]
    assert out.result["identifier_kind"] == "purl_cpe" and {m["canonical_id"] for m in out.matches} == {"CVE-2021-44228"}


# ---------------------------------------------------------------- chunk identities, summary, evidence, freshness

def test_identities_for_lookup_collects_normalised_packages_and_cpe_pairs():
    rows = [ComponentRow("a" * 64, "pkg:pypi/Django_REST@1.0", None, None),
            ComponentRow("c" * 64, None, "cpe:2.3:a:Apache:Log4j:2.14.1:*:*:*:*:*:*:*", None),
            ComponentRow("d" * 64, "garbage", None, None)]
    packages, cpes, idents = identities_for_lookup(rows)
    assert packages == {("PyPI", "django-rest")} and cpes == {("apache", "log4j")} and len(idents) == 3


def test_summary_counts_add_up():
    rid, rec, _ = osv_from(LODASH)
    s = Summary()
    for r in (row("pkg:npm/lodash@4.17.20"), row("pkg:npm/lodash@4.17.21"), row("pkg:npm/lodash"), row(version="1")):
        s.add(run(r, [(rid, rec)]))
    assert s.as_dict() == {"component_count": 4, "identified_component_count": 3, "unidentified_component_count": 1,
                           "confirmed_match_count": 1, "probable_match_count": 0, "insufficient_match_count": 1, "no_match_count": 1}


def test_evidence_is_bounded_to_the_column_limit():
    huge = {"evidence_version": 1, "source": "osv", "source_id": "X", "canonical_id": "X", "component": {}, "identifier_used": "purl",
            "matched_identity": {}, "evaluated_version": "1", "comparator": "semver", "match_class": "confirmed", "reasons": [],
            "matched": {"kind": "range", "events": [{"introduced": "1." * 200}] * 50}, "fixed_versions": ["9" * 100] * 50,
            "notes": ["n" * 500] * 10}
    out = bounded_evidence(huge)
    assert len(json.dumps(out).encode()) <= MAX_EVIDENCE_BYTES and "trimmed" in out["notes"][-1] or "reduced" in out["notes"][-1]
    small = {"a": 1}
    assert bounded_evidence(small) is small


NOW = datetime(2026, 12, 1, tzinfo=UTC)


@pytest.mark.parametrize("docs,latest,catalogue,stale,reasons,newer", [
    (2, NOW, NOW, False, (), False),
    (3, NOW + timedelta(minutes=5), NOW, True, ("document_count_changed", "new_document_imported"), False),
    (2, NOW + timedelta(minutes=5), NOW, True, ("new_document_imported",), False),
    (1, NOW - timedelta(days=1), NOW, True, ("document_count_changed", "documents_changed"), False),
    (2, NOW, NOW + timedelta(hours=1), False, (), True),
    (2, NOW, None, False, (), False),
])
def test_freshness_is_computed_on_read(docs, latest, catalogue, stale, reasons, newer):
    f = freshness(analysis_document_count=2, analysis_latest_import=NOW, analysis_catalogue_snapshot=NOW,
                  current_document_count=docs, current_latest_import=latest, current_catalogue_snapshot=catalogue)
    assert (f.stale, f.stale_reasons, f.newer_intelligence) == (stale, reasons, newer)


def test_newer_intelligence_when_the_analysis_had_no_catalogue_snapshot():
    f = freshness(analysis_document_count=1, analysis_latest_import=NOW, analysis_catalogue_snapshot=None,
                  current_document_count=1, current_latest_import=NOW, current_catalogue_snapshot=NOW)
    assert f.newer_intelligence and not f.stale
