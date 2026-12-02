"""OSV record parsing and OSV file readers (checkpoint 2A.3). Database-free: run with --noconftest.

All advisories are synthetic, shaped after OSV Schema 1.9.3 (ossf.github.io/osv-schema).
"""
from __future__ import annotations

import copy
import json
import zipfile

import pytest

from app.modules.sbom.catalogue.limits import ImportLimits
from app.modules.sbom.catalogue.osv import parse_osv_record
from app.modules.sbom.catalogue.readers import iter_osv_documents
from app.modules.sbom.catalogue.records import FileRejected, RecordRejected

L = ImportLimits()

BASE = {
    "schema_version": "1.6.0", "id": "GHSA-jfh8-c2jp-5v3q", "modified": "2024-01-02T03:04:05.123456Z",
    "published": "2021-12-10T00:00:00Z", "aliases": ["CVE-2021-44228"], "related": ["CVE-2021-45046"],
    "summary": "Remote code injection in Log4j", "details": "Details in **markdown**.",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
    "affected": [
        {"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core",
                     "purl": "pkg:maven/org.apache.logging.log4j/log4j-core"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]},
                    {"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.3.1"}]}],
         "versions": ["2.13.0", "2.14.1"]},
        {"package": {"ecosystem": "PyPI", "name": "Some_Pkg"},
         "ranges": [{"type": "GIT", "repo": "https://example.com/repo.git", "events": [{"introduced": "0"}, {"limit": "*"}]}]},
    ],
    "references": [{"type": "ADVISORY", "url": "https://example.com/advisory"}, {"type": "WEB", "url": "javascript:alert(1)"}],
    "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-502"]},
    "credits": [{"name": "Someone"}],
}


def rec(**changes):
    obj = copy.deepcopy(BASE)
    for key, value in changes.items():
        if value is None:
            obj.pop(key, None)
        else:
            obj[key] = value
    return obj


def test_valid_record_keeps_identifiers_timestamps_and_structure():
    r = parse_osv_record(rec(), L)
    assert (r.source, r.source_id, r.canonical_id, r.status, r.schema_version) == ("osv", "GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228", "active", "1.6.0")
    assert r.modified_at.isoformat() == "2024-01-02T03:04:05.123456+00:00" and r.published_at.year == 2021
    assert r.aliases == [("CVE-2021-44228", "cve")]                            # `related` is not an alias
    assert r.summary == "Remote code injection in Log4j" and r.details == "Details in **markdown**."
    assert len(r.raw_sha256) == 64


def test_multiple_affected_packages_and_ranges_are_preserved_without_flattening():
    a, b = parse_osv_record(rec(), L).affected
    assert (a.ecosystem, a.package_name, a.purl) == ("Maven", "org.apache.logging.log4j:log4j-core", "pkg:maven/org.apache.logging.log4j/log4j-core")
    assert a.ranges == [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]},
                        {"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.3.1"}]}]
    assert a.versions == ["2.13.0", "2.14.1"] and not a.versions_truncated
    assert (b.ecosystem, b.package_name, b.package_name_original) == ("PyPI", "some-pkg", "Some_Pkg")
    assert b.ranges == [{"type": "GIT", "events": [{"introduced": "0"}, {"limit": "*"}], "repo": "https://example.com/repo.git"}]


def test_severities_are_stored_as_supplied_and_never_scored():
    sev = parse_osv_record(rec(), L).severities
    assert [(s.kind, s.cvss_version, s.vector, s.base_score, s.base_severity, s.source_label) for s in sev] == [
        ("cvss", "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", None, None, None),
        ("qualitative", None, None, None, "CRITICAL", "database_specific")]
    v2 = parse_osv_record(rec(severity=[{"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:P/I:P/A:P", "source": "NVD"}]), L).severities[0]
    assert (v2.cvss_version, v2.source_label) == ("2.0", "NVD")
    v4 = parse_osv_record(rec(severity=[{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]), L)
    assert v4.severities[0].cvss_version == "4.0"
    ubuntu = parse_osv_record(rec(severity=[{"type": "Ubuntu", "score": "high"}], database_specific=None), L).severities
    assert [(s.kind, s.base_severity, s.source_label) for s in ubuntu] == [("qualitative", "high", "Ubuntu")]
    unknown = parse_osv_record(rec(severity=[{"type": "FUTURE_SCORE", "score": "x"}]), L)
    assert "osv_unknown_severity_type_skipped" in unknown.warnings


def test_package_level_severity_keeps_its_affected_ordinal():
    obj = rec(severity=None, database_specific=None)
    obj["affected"][0]["severity"] = [{"type": "CVSS_V3", "score": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]
    s = parse_osv_record(obj, L).severities
    assert [(x.cvss_version, x.affected_ordinal) for x in s] == [("3.0", 0)]


@pytest.mark.parametrize("bad", ["CVSS:3.1", "CVSS:4.0/AV:N", "AV:N/AC:L", "CVSS:3.1/AV:N <script>"])
def test_invalid_cvss_vectors_reject_the_record(bad):
    with pytest.raises(RecordRejected) as exc:            # a 4.0 vector under CVSS_V3 is a version mismatch
        parse_osv_record(rec(severity=[{"type": "CVSS_V3", "score": bad}]), L)
    assert exc.value.code == "osv_invalid_cvss_vector"


def test_withdrawn_records_are_kept_and_marked():
    r = parse_osv_record(rec(withdrawn="2024-02-01T00:00:00Z"), L)
    assert r.status == "withdrawn" and r.withdrawn_at.month == 2


def test_aliases_canonical_id_and_bounds():
    assert parse_osv_record(rec(aliases=["CVE-2021-44228", "CVE-2021-45046"]), L).canonical_id == "GHSA-jfh8-c2jp-5v3q"
    assert parse_osv_record(rec(aliases=None), L).canonical_id == "GHSA-jfh8-c2jp-5v3q"
    many = parse_osv_record(rec(aliases=[f"CVE-2020-{i:05d}" for i in range(60)]), L)
    assert len(many.aliases) == L.max_aliases
    assert parse_osv_record(rec(id="MAL-2024-1234"), L).canonical_id == "CVE-2021-44228"


def test_references_keep_http_only_and_normalise_the_scheme():
    r = parse_osv_record(rec(references=[{"type": "FIX", "url": "HTTPS://Example.com/Fix"}, {"url": "ftp://x"}]), L)
    assert [(x.url, x.ref_type) for x in r.references] == [("https://Example.com/Fix", "FIX")]
    assert "osv_reference_url_skipped" in r.warnings


def test_summary_and_details_are_bounded_plain_text():
    r = parse_osv_record(rec(summary="x" * 5000 + "\x00", details="d" * 70000), L)
    assert len(r.summary) == L.max_summary_chars and len(r.details) == L.max_details_chars


def test_long_version_lists_are_truncated_and_flagged():
    obj = rec()
    obj["affected"][0]["versions"] = [f"1.0.{i}" for i in range(L.max_versions + 5)]
    a = parse_osv_record(obj, L).affected[0]
    assert len(a.versions) == L.max_versions and a.versions_truncated


@pytest.mark.parametrize("change,code", [
    ({"id": None}, "osv_invalid_id"), ({"id": "bad id/with slash"}, "osv_invalid_id"),
    ({"modified": None}, "osv_invalid_modified"), ({"modified": "yesterday"}, "osv_invalid_modified"),
    ({"schema_version": "2.0.0"}, "osv_unsupported_schema_version"), ({"schema_version": "v1"}, "osv_invalid_schema_version"),
    ({"aliases": "CVE-2021-44228"}, "osv_invalid_aliases"), ({"affected": {"package": {}}}, "osv_invalid_affected"),
    ({"affected": [{"package": {"ecosystem": "npm"}}]}, "osv_invalid_package"),
    ({"affected": [{"package": {"ecosystem": "npm", "name": "x"}, "ranges": [{"type": "SEMVER", "events": [{"fixed": "1.0.0"}]}]}]},
     "osv_range_without_introduced"),
    ({"affected": [{"package": {"ecosystem": "npm", "name": "x"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1"}, {"last_affected": "2"}]}]}]},
     "osv_range_fixed_and_last_affected"),
    ({"affected": [{"package": {"ecosystem": "npm", "name": "x"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0", "fixed": "1"}]}]}]},
     "osv_invalid_range_events"),
    ({"affected": [{"package": {"ecosystem": "npm", "name": "x"}, "ranges": [{"type": "SEMVER", "events": [{"broken": "1"}]}]}]},
     "osv_invalid_range_events"),
    ({"affected": [{"package": {"ecosystem": "npm", "name": "x"}, "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}]},
     "osv_git_range_without_repo"),
    ({"affected": [{"package": {"ecosystem": "npm", "name": "x"}, "versions": [1, 2]}]}, "osv_invalid_versions"),
    ({"severity": [{"type": "CVSS_V3"}]}, "osv_invalid_severity"),
])
def test_invalid_records_are_rejected_with_fixed_codes(change, code):
    with pytest.raises(RecordRejected) as exc:
        parse_osv_record(rec(**change), L)
    assert exc.value.code == code


def test_non_objects_and_oversized_structures_are_rejected():
    with pytest.raises(RecordRejected):
        parse_osv_record(["not", "an", "object"], L)
    small = ImportLimits(max_affected=1)
    with pytest.raises(RecordRejected) as exc:
        parse_osv_record(rec(), small)
    assert exc.value.code == "osv_too_many_affected"


def test_identical_content_has_the_same_hash_whatever_the_key_order():
    a = parse_osv_record(rec(), L)
    b = parse_osv_record(json.loads(json.dumps(rec(), sort_keys=True, indent=4)), L)
    c = parse_osv_record(rec(summary="changed"), L)
    assert a.raw_sha256 == b.raw_sha256 != c.raw_sha256


# ---------------------------------------------------------------- readers

def write_zip(path, entries, compression=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, "w", compression=compression) as z:
        for name, data in entries:
            z.writestr(name, data)
    return path


def test_single_json_file_and_zip_archive(tmp_path):
    single = tmp_path / "GHSA-1.json"
    single.write_text(json.dumps(rec()), encoding="utf-8")
    items = list(iter_osv_documents(single, L))
    assert len(items) == 1 and items[0].value["id"] == "GHSA-jfh8-c2jp-5v3q"
    z = write_zip(tmp_path / "all.zip", [("a.json", json.dumps(rec())), ("b.json", "{not json"), ("readme.txt", "x"),
                                         ("dir/", b"")])
    out = list(iter_osv_documents(z, L))
    assert [(i.position, i.rejected) for i in out] == [("entry 0", None), ("entry 1", "malformed_json"), ("entry 2", "non_json_entry")]


@pytest.mark.parametrize("name", ["advisory.yaml", "feed.tar.gz", "x.json.gz", "noext"])
def test_unsupported_file_types_are_refused(tmp_path, name):
    p = tmp_path / name
    p.write_text("{}", encoding="utf-8")
    with pytest.raises(FileRejected) as exc:
        list(iter_osv_documents(p, L))
    assert exc.value.code == "unsupported_file_type"


def test_file_and_entry_size_limits(tmp_path):
    big = tmp_path / "big.json"
    big.write_text(json.dumps(rec(details="x" * 3000)), encoding="utf-8")
    with pytest.raises(FileRejected) as exc:
        list(iter_osv_documents(big, ImportLimits(max_file_bytes=1000)))
    assert exc.value.code == "file_too_large"
    with pytest.raises(FileRejected) as exc:
        list(iter_osv_documents(big, ImportLimits(max_entry_bytes=1000)))
    assert exc.value.code == "entry_too_large"
    z = write_zip(tmp_path / "e.zip", [("a.json", json.dumps(rec(details="y" * 3000))), ("b.json", json.dumps(rec()))])
    out = list(iter_osv_documents(z, ImportLimits(max_entry_bytes=2500, max_compression_ratio=1000)))
    assert [i.rejected for i in out] == ["entry_too_large", None]


def test_compression_ratio_limit(tmp_path):
    bomb = write_zip(tmp_path / "bomb.zip", [("a.json", '{"id": "' + "A" * 1_000_000 + '"}')])
    with pytest.raises(FileRejected) as exc:
        list(iter_osv_documents(bomb, ImportLimits(max_entry_bytes=4_000_000)))
    assert exc.value.code == "compression_ratio_exceeded"


def test_total_decompressed_and_entry_count_limits(tmp_path):
    z = write_zip(tmp_path / "t.zip", [(f"{i}.json", json.dumps(rec())) for i in range(5)], compression=zipfile.ZIP_STORED)
    with pytest.raises(FileRejected) as exc:
        list(iter_osv_documents(z, ImportLimits(max_total_uncompressed_bytes=3000)))
    assert exc.value.code == "archive_too_large_uncompressed"
    with pytest.raises(FileRejected) as exc:
        list(iter_osv_documents(z, ImportLimits(max_archive_entries=4)))
    assert exc.value.code == "too_many_archive_entries"
    with pytest.raises(FileRejected) as exc:
        list(iter_osv_documents(z, ImportLimits(max_records=3)))
    assert exc.value.code == "too_many_records"


def test_malformed_zip_and_empty_files(tmp_path):
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"PK\x03\x04 not really a zip")
    with pytest.raises(FileRejected) as exc:
        list(iter_osv_documents(bad, L))
    assert exc.value.code == "malformed_zip"
    empty = tmp_path / "empty.json"
    empty.write_bytes(b"")
    with pytest.raises(FileRejected) as exc:
        list(iter_osv_documents(empty, L))
    assert exc.value.code == "empty_file"
