"""RW-16: malformed catalogue record policy.

Database-free: run with --noconftest. Policy (documented in osv.py / nvd.py):
- a record whose identity, timestamps, schema or overall structure is invalid is REJECTED and counted by code;
- an invalid PART of an otherwise valid record (one range, one affected entry, one severity, one reference, some version
  strings, one NVD metric) is skipped or kept as an explicit marker, the record is kept, and it is flagged
  `<source>_record_partial` with a fixed warning code;
- a malformed part must never turn into "not affected": a malformed OSV range evaluates UNDETERMINED (insufficient
  information) and an unparseable NVD criteria with a literal identity yields an insufficient-information candidate.
"""
from __future__ import annotations

import copy

import pytest

from app.modules.sbom.catalogue.importer import parse_osv, run_import
from app.modules.sbom.catalogue.limits import ImportLimits
from app.modules.sbom.catalogue.nvd import parse_nvd_item
from app.modules.sbom.catalogue.osv import parse_osv_record
from app.modules.sbom.catalogue.readers import Item
from app.modules.sbom.catalogue.records import RecordRejected
from app.modules.sbom.vulnerabilities.classification import MatchClass, Reason
from app.modules.sbom.vulnerabilities.cpe import lenient_identity
from app.modules.sbom.vulnerabilities.matching import (
    ComponentInput, NvdConfiguration, NvdCpeMatch, NvdNode, NvdRecord, identify_component, match_nvd, match_osv,
)
from app.modules.sbom.vulnerabilities.ranges import MALFORMED_RANGE_TYPE, NvdBounds
from app.modules.sbom_vulnerabilities.evaluation import nvd_record, osv_record

L = ImportLimits()
GOOD_RANGE = {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}


def osv(**changes):
    obj = {"schema_version": "1.6.0", "id": "GHSA-2222-3333-4444", "modified": "2024-01-02T00:00:00Z",
           "aliases": ["CVE-2024-0001"],
           "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
           "affected": [{"package": {"ecosystem": "npm", "name": "left"}, "ranges": [copy.deepcopy(GOOD_RANGE)]}],
           "references": [{"type": "ADVISORY", "url": "https://example.com/a"}]}
    obj.update(changes)
    return obj


def comp(purl=None, cpe=None):
    return identify_component(ComponentInput("k", purl=purl, cpe=cpe, version=None))


def as_engine(record):
    rows = [{"ecosystem": a.ecosystem, "package_name_original": a.package_name_original, "ranges": a.ranges,
             "versions": a.versions, "versions_truncated": a.versions_truncated} for a in record.affected]
    return osv_record(record.source_id, [], False, rows)


# ---------------------------------------------------------------- OSV: partial records are kept, flagged, never "safe"

@pytest.mark.parametrize("bad_range,code", [
    ({"type": "SEMVER", "events": [{"fixed": "1.0.0"}]}, "osv_range_without_introduced"),
    ({"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1"}, {"last_affected": "2"}]}, "osv_range_fixed_and_last_affected"),
    ({"type": "SEMVER", "events": [{"introduced": "0", "fixed": "1"}]}, "osv_invalid_range_events"),
    ({"type": "SEMVER", "events": [{"broken": "1"}]}, "osv_invalid_range_events"),
    ({"type": "GIT", "events": [{"introduced": "0"}]}, "osv_git_range_without_repo"),
])
def test_a_malformed_range_is_kept_as_a_marker_and_never_rules_a_component_out(bad_range, code):
    r = parse_osv_record(osv(affected=[{"package": {"ecosystem": "npm", "name": "left"}, "ranges": [bad_range]}]), L)
    (a,) = r.affected
    assert a.ranges == [{"type": MALFORMED_RANGE_TYPE, "events": [], "malformed": code}]
    assert {"osv_malformed_range_kept_undetermined", "osv_record_partial"} <= set(r.warnings)
    m = match_osv(comp(purl="pkg:npm/left@9.9.9"), as_engine(r))          # far outside anything the source could mean
    assert m is not None and m.match_class is MatchClass.INSUFFICIENT_INFORMATION
    assert Reason.SOURCE_RANGE_MALFORMED in m.reasons


def test_a_valid_range_beside_a_malformed_one_still_confirms_but_cannot_rule_out():
    bad = {"type": "SEMVER", "events": [{"fixed": "1.0.0"}]}
    r = parse_osv_record(osv(affected=[{"package": {"ecosystem": "npm", "name": "left"}, "ranges": [GOOD_RANGE, bad]}]), L)
    rec = as_engine(r)
    assert match_osv(comp(purl="pkg:npm/left@1.5.0"), rec).match_class is MatchClass.CONFIRMED
    outside = match_osv(comp(purl="pkg:npm/left@3.0.0"), rec)
    assert outside is not None and outside.match_class is MatchClass.INSUFFICIENT_INFORMATION


def test_invalid_affected_entries_are_skipped_and_the_valid_ones_kept():
    affected = [{"package": {"ecosystem": "npm"}}, "x", {"package": {"ecosystem": "npm", "name": "left"}, "ranges": [GOOD_RANGE]}]
    r = parse_osv_record(osv(affected=affected), L)
    assert [a.package_name_original for a in r.affected] == ["left"]
    assert {"osv_invalid_affected_skipped", "osv_record_partial"} <= set(r.warnings)


def test_affected_that_is_not_a_list_still_rejects_the_whole_record():
    with pytest.raises(RecordRejected) as exc:
        parse_osv_record(osv(affected={"package": {}}), L)
    assert exc.value.code == "osv_invalid_affected"


def test_invalid_version_strings_are_dropped_and_the_list_marked_truncated():
    r = parse_osv_record(osv(affected=[{"package": {"ecosystem": "npm", "name": "left"}, "versions": ["1.0.0", 2, None]}]), L)
    (a,) = r.affected
    assert a.versions == ["1.0.0"] and a.versions_truncated
    assert {"osv_invalid_versions_dropped", "osv_record_partial"} <= set(r.warnings)
    m = match_osv(comp(purl="pkg:npm/left@1.0.1"), as_engine(r))           # not listed, but the list is incomplete
    assert m.match_class is MatchClass.INSUFFICIENT_INFORMATION and Reason.VERSIONS_LIST_TRUNCATED in m.reasons


def test_absurd_version_lists_still_reject_the_record():
    huge = [f"1.0.{i}" for i in range(L.max_versions * 4 + 1)]
    with pytest.raises(RecordRejected):
        parse_osv_record(osv(affected=[{"package": {"ecosystem": "npm", "name": "left"}, "versions": huge}]), L)


def test_malformed_severities_and_references_are_skipped_not_record_fatal():
    sev = [{"type": "CVSS_V3"}, "x", {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    r = parse_osv_record(osv(severity=sev, references=["nope", {"type": "WEB", "url": "https://example.com/b"}]), L)
    assert [s.vector for s in r.severities if s.kind == "cvss"] == ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]
    assert [x.url for x in r.references] == ["https://example.com/b"]
    assert {"osv_invalid_severity_skipped", "osv_invalid_reference_skipped", "osv_record_partial"} <= set(r.warnings)


def test_a_clean_record_is_not_flagged_partial():
    assert not any(w.endswith("record_partial") for w in parse_osv_record(osv(), L).warnings)


def test_partial_records_are_imported_counted_and_located():
    class Store:
        def __init__(self):
            self.rows = {}

        def begin_run(self, *a):
            return 0

        def apply_batch(self, run_id, records, cursor):
            from app.modules.sbom.catalogue.importer import BatchCounts
            for r in records:
                self.rows[r.source_id] = r
            return BatchCounts(inserted=len(records))

        def finish_run(self, run_id, summary):
            pass

    partial = osv(id="GHSA-2222-3333-5555", affected=[{"package": {"ecosystem": "npm", "name": "left"},
                                                         "ranges": [{"type": "SEMVER", "events": [{"fixed": "1"}]}]}])
    store = Store()
    s = run_import(source="osv", items=iter([Item("entry 0", osv()), Item("entry 1", partial), Item("entry 2", {"id": "bad id"})]),
                   parse=parse_osv, limits=L, store=store, file_label="t.zip", file_sha256="0" * 64, file_size=1)
    assert (s.valid, s.rejected, s.inserted) == (2, 1, 2) and set(store.rows) == {"GHSA-2222-3333-4444", "GHSA-2222-3333-5555"}
    assert s.warnings_by_code["osv_record_partial"] == 1
    assert "entry 1: record_partial" in s.error_codes and "entry 2: osv_invalid_id" in s.error_codes


# ---------------------------------------------------------------- NVD

def nvd_item(**cve):
    base = {"id": "CVE-2024-0002", "published": "2024-01-01T00:00:00.000", "lastModified": "2024-01-02T00:00:00.000",
            "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "d"}], "references": []}
    base.update(cve)
    return {"cve": base}


@pytest.mark.parametrize("entry,code", [
    ({"source": "x", "type": "Primary", "cvssData": {"version": "3.0", "vectorString": "v", "baseScore": 1}}, "nvd_metric_version_mismatch"),
    ({"cvssData": {"version": "3.1", "vectorString": "v", "baseScore": 11}}, "nvd_invalid_base_score"),
    ("not a dict", "nvd_invalid_metrics"),
])
def test_an_invalid_nvd_metric_is_skipped_and_valid_metrics_kept(entry, code):
    good = {"source": "nvd", "type": "Primary", "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N", "baseScore": 7.5}}
    r = parse_nvd_item(nvd_item(metrics={"cvssMetricV31": [entry, good]}), L)
    assert [(s.cvss_version, s.base_score) for s in r.severities] == [("3.1", 7.5)]
    assert {f"{code}_skipped", "nvd_record_partial"} <= set(r.warnings)


def test_nvd_structural_configuration_errors_still_reject_the_record():
    with pytest.raises(RecordRejected) as exc:
        parse_nvd_item(nvd_item(configurations=[{"nodes": [{"operator": "XOR", "cpeMatch": []}]}]), L)
    assert exc.value.code == "nvd_invalid_configuration_node"


@pytest.mark.parametrize("text,expected", [
    ("cpe:2.3:a:only:three", ("a", "only", "three")),
    ("cpe:2.3:a:Apache:Log4j:2.0:*:*:*", ("a", "apache", "log4j")),           # too few fields for parse_cpe
    ("cpe:2.3:a:*:three", None), ("cpe:2.3:a:ven?:x", None),                    # identity not literal
    ("cpe:2.3:z:v:p", None), ("cpe:2.3:a:v", None), ("cpe:/a:v:p", None),       # bad part / too short / URI binding
    ("cpe:2.3:a:v p:x", None), (None, None), (42, None), ("", None),
])
def test_lenient_identity_only_accepts_literal_leading_attributes(text, expected):
    assert lenient_identity(text) == expected


def test_unparseable_criteria_for_the_components_identity_is_insufficient_never_silent():
    bad = "cpe:2.3:a:apache:log4j:2.14.1"                                      # parse_cpe refuses: wrong field count
    record = NvdRecord("CVE-2024-0003", (NvdConfiguration((NvdNode((NvdCpeMatch(True, bad, NvdBounds(), "MC-9"),)),)),), False)
    m = match_nvd(comp(cpe="cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"), record)
    assert m is not None and m.match_class is MatchClass.INSUFFICIENT_INFORMATION
    assert Reason.NVD_MATCH_CRITERIA_UNPARSEABLE in m.reasons
    other = match_nvd(comp(cpe="cpe:2.3:a:apache:struts:2.0.0:*:*:*:*:*:*:*"), record)
    assert other is None                                                       # a different product is still not a candidate


def test_parsed_nvd_item_with_unparseable_criteria_flows_to_an_insufficient_match():
    cfg = [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:log4j:2.14.1",
                                                        "matchCriteriaId": "A1B2C3D4-0000-4000-8000-000000000009"}]}]}]
    r = parse_nvd_item(nvd_item(configurations=cfg), L)
    assert [(a.cpe_vendor, a.cpe_product) for a in r.affected] == [("apache", "log4j")]
    m = match_nvd(comp(cpe="cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"), nvd_record(r.source_id, False, r.configurations))
    assert m.match_class is MatchClass.INSUFFICIENT_INFORMATION
