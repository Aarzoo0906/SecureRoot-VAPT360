"""NVD CVE JSON 2.0 parsing and the streaming reader (checkpoint 2A.3). Database-free: run with --noconftest.

Synthetic items shaped after NIST's "JSON Schema for NVD Vulnerability Data API version 2.2.4"
and the CVSS 2.0/3.0/3.1/4.0 cvssData schemas.
"""
from __future__ import annotations

import copy
import gzip
import json

import pytest

from app.modules.sbom.catalogue.limits import ImportLimits
from app.modules.sbom.catalogue.nvd import parse_nvd_item
from app.modules.sbom.catalogue.readers import Item, NvdHeader, iter_nvd_items
from app.modules.sbom.catalogue.records import FileRejected, RecordRejected

L = ImportLimits()
LOG4J = "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"
WINDOWS = "cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*"

CVE = {"cve": {
    "id": "CVE-2021-44228", "sourceIdentifier": "security@apache.org", "published": "2021-12-10T10:15:09.143",
    "lastModified": "2023-04-03T20:15:08.100", "vulnStatus": "Analyzed",
    "descriptions": [{"lang": "es", "value": "Descripción"}, {"lang": "en", "value": "Apache Log4j2 JNDI features ..."}],
    "metrics": {
        "cvssMetricV40": [{"source": "cna@example.org", "type": "Secondary", "cvssData": {
            "version": "4.0", "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "baseScore": 9.3, "baseSeverity": "CRITICAL"}}],
        "cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
            "version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "baseScore": 10.0, "baseSeverity": "CRITICAL"},
            "exploitabilityScore": 3.9, "impactScore": 6.0}],
        "cvssMetricV2": [{"source": "nvd@nist.gov", "type": "Primary", "baseSeverity": "HIGH", "cvssData": {
            "version": "2.0", "vectorString": "AV:N/AC:M/Au:N/C:C/I:C/A:C", "baseScore": 9.3}}],
    },
    "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-502"}]}],
    "configurations": [
        {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            {"vulnerable": True, "criteria": LOG4J, "versionStartIncluding": "2.0.1", "versionEndExcluding": "2.12.2",
             "matchCriteriaId": "03FA5E81-F9C0-403E-8A6C-A7F2D6FC4F48"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*",
             "matchCriteriaId": "17854E42-7063-4A55-BF2A-4C7074CC2D60"}]}]},
        {"operator": "AND", "nodes": [
            {"operator": "OR", "negate": False, "cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:siemens:sppa-t3000_ses3000_firmware:*:*:*:*:*:*:*:*",
                 "matchCriteriaId": "A1B2C3D4-0000-4000-8000-000000000001"}]},
            {"operator": "OR", "negate": True, "cpeMatch": [
                {"vulnerable": False, "criteria": WINDOWS, "matchCriteriaId": "A1B2C3D4-0000-4000-8000-000000000002"}]}]},
    ],
    "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html", "source": "security@apache.org",
                    "tags": ["Vendor Advisory", "Release Notes"]}, {"url": "mailto:x@example.org"}],
    "cveTags": [{"sourceIdentifier": "x", "tags": ["disputed"]}],
}}


def item(**changes):
    obj = copy.deepcopy(CVE)
    for key, value in changes.items():
        if value is None:
            obj["cve"].pop(key, None)
        else:
            obj["cve"][key] = value
    return obj


def test_identifiers_timestamps_status_and_description():
    r = parse_nvd_item(item(), L, feed_version="2.0")
    assert (r.source, r.source_id, r.canonical_id, r.status, r.vuln_status) == ("nvd", "CVE-2021-44228", "CVE-2021-44228", "active", "Analyzed")
    assert r.modified_at.isoformat() == "2023-04-03T20:15:08.100000+00:00"           # no offset in NVD: read as UTC
    assert r.source_identifier == "security@apache.org" and r.schema_version == "2.0"
    assert r.details == "Apache Log4j2 JNDI features ..." and r.aliases == []


def test_cvss_metrics_are_stored_exactly_as_supplied():
    sev = parse_nvd_item(item(), L).severities
    assert [(s.cvss_version, s.base_score, s.base_severity, s.source_label, s.metric_type) for s in sev] == [
        ("4.0", 9.3, "CRITICAL", "cna@example.org", "Secondary"),
        ("3.1", 10.0, "CRITICAL", "nvd@nist.gov", "Primary"),
        ("2.0", 9.3, "HIGH", "nvd@nist.gov", "Primary")]                                # V2 severity from the metric level
    assert sev[1].vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"


def test_configuration_tree_keeps_and_or_and_negation():
    r = parse_nvd_item(item(), L)
    first, second = r.configurations
    assert "operator" not in first and first["negate"] is False and len(first["nodes"][0]["cpeMatch"]) == 2
    assert second["operator"] == "AND" and [n["negate"] for n in second["nodes"]] == [False, True]
    assert second["nodes"][1]["cpeMatch"][0] == {"vulnerable": False, "criteria": WINDOWS,
                                                 "matchCriteriaId": "A1B2C3D4-0000-4000-8000-000000000002"}
    # one indexed row per VULNERABLE cpeMatch with a literal vendor/product, pointing into the tree
    assert [(a.cpe_vendor, a.cpe_product, a.configuration_ref) for a in r.affected] == [
        ("apache", "log4j", "0.0.0"), ("apache", "log4j", "0.0.1"), ("siemens", "sppa-t3000_ses3000_firmware", "1.0.0")]
    assert r.affected[0].ranges == [{"matchCriteriaId": "03FA5E81-F9C0-403E-8A6C-A7F2D6FC4F48",
                                     "versionStartIncluding": "2.0.1", "versionEndExcluding": "2.12.2"}]
    assert all(a.ecosystem is None and a.cpe_criteria for a in r.affected)


def test_no_fixed_version_is_ever_derived_from_an_exclusive_end_bound():
    r = parse_nvd_item(item(), L)
    blob = json.dumps([a.ranges for a in r.affected])
    assert "fixed" not in blob.lower()


def test_rejected_records_are_kept_and_marked():
    r = parse_nvd_item(item(vulnStatus="Rejected", configurations=None, metrics=None), L)
    assert r.status == "rejected" and r.configurations == [] and r.affected == [] and r.severities == []


def test_references_keep_http_only_with_source_and_tags():
    r = parse_nvd_item(item(), L)
    assert [(x.url, x.source_label, x.tags) for x in r.references] == [
        ("https://logging.apache.org/log4j/2.x/security.html", "security@apache.org", ["Vendor Advisory", "Release Notes"])]
    assert "nvd_reference_url_skipped" in r.warnings


def test_unparseable_criteria_stay_in_the_tree_and_get_an_index_row_only_by_literal_identity():
    # RW-16: a wrong field count no longer hides the statement; the literal part/vendor/product index it for an
    # insufficient-information candidate. Criteria without a literal identity still get no index row.
    cfg = [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:only:three",
                                                        "matchCriteriaId": "A1B2C3D4-0000-4000-8000-000000000003"}]}]}]
    r = parse_nvd_item(item(configurations=cfg), L)
    assert r.configurations[0]["nodes"][0]["cpeMatch"][0]["criteria"] == "cpe:2.3:a:only:three"
    assert [(a.cpe_part, a.cpe_vendor, a.cpe_product) for a in r.affected] == [("a", "only", "three")]
    assert {"nvd_unparseable_criteria_kept_in_tree", "nvd_unparseable_criteria_indexed_by_identity"} <= set(r.warnings)
    cfg[0]["nodes"][0]["cpeMatch"][0]["criteria"] = "cpe:2.3:a:*:three"
    r = parse_nvd_item(item(configurations=cfg), L)
    assert r.affected == [] and "nvd_unparseable_criteria_indexed_by_identity" not in r.warnings


@pytest.mark.parametrize("change,code", [
    ({"id": "CVE-21-1"}, "nvd_invalid_id"), ({"id": None}, "nvd_invalid_id"),
    ({"published": None}, "nvd_invalid_published"), ({"lastModified": "not a date"}, "nvd_invalid_last_modified"),
    ({"descriptions": []}, "nvd_invalid_descriptions"), ({"references": None}, "nvd_invalid_references"),
    ({"configurations": [{"nodes": [{"operator": "XOR", "cpeMatch": []}]}]}, "nvd_invalid_configuration_node"),
    ({"configurations": [{"operator": "NOT", "nodes": [{"operator": "OR", "cpeMatch": []}]}]}, "nvd_invalid_configurations"),
    ({"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": "yes", "criteria": LOG4J, "matchCriteriaId": "A"}]}]}]},
     "nvd_invalid_cpe_match"),
    ({"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": LOG4J}]}]}]}, "nvd_invalid_cpe_match"),
])
def test_invalid_items_are_rejected_with_fixed_codes(change, code):
    with pytest.raises(RecordRejected) as exc:
        parse_nvd_item(item(**change), L)
    assert exc.value.code == code


def test_oversized_configurations_are_rejected():
    with pytest.raises(RecordRejected) as exc:
        parse_nvd_item(item(), ImportLimits(max_cpe_matches=2))
    assert exc.value.code == "nvd_too_many_cpe_matches"


def test_hash_ignores_key_order_and_changes_with_content():
    a = parse_nvd_item(item(), L)
    b = parse_nvd_item(json.loads(json.dumps(item(), sort_keys=True)), L)
    c = parse_nvd_item(item(lastModified="2024-01-01T00:00:00.000"), L)
    assert a.raw_sha256 == b.raw_sha256 != c.raw_sha256


# ---------------------------------------------------------------- streaming reader

def feed(n=3, **header):
    doc = {"resultsPerPage": n, "startIndex": 0, "totalResults": n, "format": "NVD_CVE", "version": "2.0",
           "timestamp": "2024-01-01T00:00:00.000", **header}
    doc["vulnerabilities"] = [item(id=f"CVE-2024-{1000 + i}") for i in range(n)]
    return doc


def items_of(path, limits=L):
    return list(iter_nvd_items(path, limits))


def test_plain_and_gzip_feeds_stream_item_by_item_with_a_tiny_buffer(tmp_path):
    plain = tmp_path / "nvdcve-2.0-2024.json"
    plain.write_text(json.dumps(feed(), indent=2), encoding="utf-8")
    gz = tmp_path / "nvdcve-2.0-2024.json.gz"
    with gzip.open(gz, "wt", encoding="utf-8") as fh:
        json.dump(feed(), fh)
    for path in (plain, gz):
        out = items_of(path, ImportLimits(read_chunk_chars=7))                  # 7 characters per read
        assert isinstance(out[0], NvdHeader) and out[0].version == "2.0"
        assert [i.value["cve"]["id"] for i in out[1:]] == ["CVE-2024-1000", "CVE-2024-1001", "CVE-2024-1002"]
        assert all(isinstance(i, Item) and i.position == f"item {n}" for n, i in enumerate(out[1:]))


def test_the_buffer_never_holds_more_than_one_item(tmp_path):
    path = tmp_path / "f.json"
    path.write_text(json.dumps(feed(50)), encoding="utf-8")
    one_item = len(json.dumps(item()))
    limits = ImportLimits(read_chunk_chars=512, max_item_bytes=one_item + 200)   # far smaller than the file
    assert len(items_of(path, limits)) == 51
    assert path.stat().st_size > 20 * limits.max_item_bytes


def test_header_must_declare_nvd_cve_2_x_before_the_array(tmp_path):
    for header, code in (({"format": "CVE_SOMETHING"}, "unsupported_nvd_document"),
                         ({"version": "1.1"}, "unsupported_nvd_document")):
        p = tmp_path / "h.json"
        p.write_text(json.dumps(feed(**header)), encoding="utf-8")
        with pytest.raises(FileRejected) as exc:
            items_of(p)
        assert exc.value.code == code
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps({"CVE_data_type": "CVE", "CVE_data_format": "MITRE", "CVE_Items": []}), encoding="utf-8")
    with pytest.raises(FileRejected) as exc:
        items_of(legacy)
    assert exc.value.code == "unsupported_nvd_document"
    late = tmp_path / "late.json"
    late.write_text('{"vulnerabilities": [], "format": "NVD_CVE", "version": "2.0"}', encoding="utf-8")
    with pytest.raises(FileRejected):
        items_of(late)


def test_item_record_and_decompression_limits(tmp_path):
    p = tmp_path / "f.json"
    p.write_text(json.dumps(feed(3)), encoding="utf-8")
    # Regression (2A.3): an over-limit item that fit in one read used to be accepted.
    with pytest.raises(FileRejected) as exc:
        items_of(p, ImportLimits(max_item_bytes=500))
    assert exc.value.code == "item_too_large"
    with pytest.raises(FileRejected) as exc:
        items_of(p, ImportLimits(max_item_bytes=500, read_chunk_chars=64))      # and across several reads
    assert exc.value.code == "item_too_large"
    with pytest.raises(FileRejected) as exc:
        items_of(p, ImportLimits(max_records=2))
    assert exc.value.code == "too_many_records"
    gz = tmp_path / "f.json.gz"
    with gzip.open(gz, "wt", encoding="utf-8") as fh:
        json.dump(feed(20), fh)
    with pytest.raises(FileRejected) as exc:
        items_of(gz, ImportLimits(max_total_uncompressed_bytes=5000, read_chunk_chars=1024))
    assert exc.value.code == "stream_too_large_uncompressed"


@pytest.mark.parametrize("text,code", [
    ('{"format": "NVD_CVE", "version": "2.0", "vulnerabilities": [{"cve": {}} ', "malformed_json"),
    ('{"format": "NVD_CVE", "version": "2.0", "vulnerabilities": []} trailing', "trailing_content"),
    ('[1, 2, 3]', "not_an_nvd_document"),
    # Regressions (2A.3): separators used to be optional, so these were accepted.
    ('{"format": "NVD_CVE" "version": "2.0"}', "malformed_json"),
    ('{"format": "NVD_CVE", "version": "2.0", "vulnerabilities": [{"cve": {}} {"cve": {}}]}', "malformed_json"),
    ('{"format": "NVD_CVE", "version": "2.0", "vulnerabilities": [, {"cve": {}}]}', "malformed_json"),
    ('{"format": "NVD_CVE", "version": "2.0", "vulnerabilities": [{"cve": {}},]}', "malformed_json"),
    ('{, "format": "NVD_CVE"}', "malformed_json"),
])
def test_malformed_documents_are_refused(tmp_path, text, code):
    p = tmp_path / "m.json"
    p.write_text(text, encoding="utf-8")
    with pytest.raises(FileRejected) as exc:
        items_of(p)
    assert exc.value.code == code


def test_corrupt_gzip_and_wrong_suffix_are_refused(tmp_path):
    gz = tmp_path / "c.json.gz"
    gz.write_bytes(b"\x1f\x8b\x08\x00garbage-not-deflate")
    with pytest.raises(FileRejected) as exc:
        items_of(gz)
    assert exc.value.code == "unreadable_or_corrupt_stream"
    z = tmp_path / "feed.zip"
    z.write_bytes(b"PK")
    with pytest.raises(FileRejected) as exc:
        items_of(z)
    assert exc.value.code == "unsupported_file_type"
