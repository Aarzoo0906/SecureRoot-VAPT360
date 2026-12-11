"""VEX parsing, validation and mapping (Phase 2B). Database-free: run with --noconftest."""
from __future__ import annotations

import copy
import json

import pytest

from app.modules.sbom_vex.parsing import MAX_DOCUMENT_BYTES, MAX_SOURCE_BYTES, VexRejected, parse_vex

OPENVEX = {
    "@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.org/vex/p2b-0001", "author": "Example Security Team",
    "role": "Document Creator", "timestamp": "2026-12-01T10:00:00Z", "last_updated": "2026-12-02T09:00:00Z", "version": 2,
    "statements": [
        {"vulnerability": {"name": "CVE-2099-0001", "aliases": ["GHSA-2345-6789-cfgh"]},
         "products": [{"@id": "pkg:npm/p2a-lodash@4.17.20"}], "status": "not_affected",
         "justification": "vulnerable_code_not_in_execute_path", "impact_statement": "<b>merge()</b> is never called"},
        {"vulnerability": {"name": "CVE-2099-1070"}, "status": "affected", "action_statement": "Upgrade lib70 to 2.0",
         "products": [{"@id": "https://example.org/products/app", "subcomponents": [
             {"@id": "cpe:2.3:a:p2avendor:lib70:1.0:*:*:*:*:*:*:*"}, {"identifiers": {"purl": "pkg:npm/p2a-pkg-00@1.0.0"}}]}]},
        {"vulnerability": {"name": "CVE-2099-0003"}, "products": [{"@id": "pkg:pypi/p2a-py@1.3"}], "status": "under_investigation",
         "timestamp": "2026-12-02T08:00:00Z"},
        {"vulnerability": {"name": "GHSA-cfgh-jmpq-rvwx"}, "products": [{"@id": "pkg:npm/p2a-git@1.0.0"}], "status": "fixed"},
    ],
}

CYCLONEDX = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "version": 1,
    "metadata": {"timestamp": "2026-12-01T10:00:00Z", "authors": [{"name": "Example PSIRT"}], "manufacturer": {"name": "Example Corp"}},
    "components": [{"type": "library", "bom-ref": "lodash-old", "name": "p2a-lodash", "version": "4.17.20", "purl": "pkg:npm/p2a-lodash@4.17.20"},
                   {"type": "library", "bom-ref": "lib40", "name": "lib40", "version": "1.0", "cpe": "cpe:2.3:a:p2avendor:lib40:1.0:*:*:*:*:*:*:*"}],
    "vulnerabilities": [
        {"id": "CVE-2099-0001", "references": [{"id": "GHSA-2345-6789-cfgh", "source": {"name": "GitHub"}}],
         "analysis": {"state": "exploitable", "response": ["update"], "detail": "Reachable through the import path",
                      "lastUpdated": "2026-12-02T10:00:00Z"},
         "recommendation": "Upgrade to 4.17.21", "affects": [{"ref": "lodash-old"}]},
        {"id": "CVE-2099-1040", "analysis": {"state": "not_affected", "justification": "code_not_reachable", "detail": "Not loaded"},
         "affects": [{"ref": "lib40"}, {"ref": "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#lib40"}]},
        {"id": "CVE-2099-1039", "analysis": {"state": "false_positive"}, "affects": [{"ref": "pkg:npm/p2a-pkg-01@1.0.0"}]},
        {"id": "CVE-2099-1000", "analysis": {"state": "resolved_with_pedigree"}, "affects": [{"ref": "pkg:npm/p2a-pkg-02"}]},
        {"id": "CVE-2099-1090", "analysis": {"state": "in_triage"},
         "affects": [{"ref": "pkg:npm/p2a-pkg-03", "versions": [{"range": "vers:npm/<2.0.0", "status": "affected"}]}]},
        {"id": "CVE-2099-1001", "description": "no analysis: an ordinary vulnerability entry, not VEX", "affects": [{"ref": "lodash-old"}]},
    ],
}


def _bytes(doc) -> bytes:
    return json.dumps(doc).encode()


def _rejected(doc_or_bytes) -> VexRejected:
    with pytest.raises(VexRejected) as exc:
        parse_vex(doc_or_bytes if isinstance(doc_or_bytes, bytes) else _bytes(doc_or_bytes))
    return exc.value


# ---------------------------------------------------------------- OpenVEX v0.2.0

def test_openvex_document_metadata_and_statements():
    p = parse_vex(_bytes(OPENVEX))
    assert (p.format, p.spec_version, p.source_document_id, p.source_version, p.author, p.author_role) == (
        "openvex", "0.2.0", "https://example.org/vex/p2b-0001", 2, "Example Security Team", "Document Creator")
    assert p.issued_at.isoformat() == "2026-12-01T10:00:00+00:00" and p.updated_at.isoformat() == "2026-12-02T09:00:00+00:00"
    assert [(s.vulnerability_id, s.status) for s in p.statements] == [
        ("CVE-2099-0001", "not_affected"), ("CVE-2099-1070", "affected"), ("CVE-2099-1070", "affected"),
        ("CVE-2099-0003", "under_investigation"), ("GHSA-cfgh-jmpq-rvwx", "fixed")]
    first = p.statements[0]
    assert first.aliases == ["GHSA-2345-6789-cfgh"] and first.product_purl == "pkg:npm/p2a-lodash@4.17.20"
    assert first.justification == first.justification_source == "vulnerable_code_not_in_execute_path"
    assert first.impact_statement == "<b>merge()</b> is never called"            # kept as text, rendered as text
    assert [s.ordinal for s in p.statements] == [0, 1, 2, 3, 4]


def test_openvex_subcomponents_become_the_statement_products():
    sub = parse_vex(_bytes(OPENVEX)).statements[1:3]
    assert sub[0].product_cpe == "cpe:2.3:a:p2avendor:lib70:1.0:*:*:*:*:*:*:*" and sub[0].product_purl is None
    assert sub[1].product_purl == "pkg:npm/p2a-pkg-00@1.0.0"
    assert all(s.action_statement == "Upgrade lib70 to 2.0" for s in sub)


def test_openvex_statement_timestamp_is_kept_and_missing_ones_stay_missing():
    p = parse_vex(_bytes(OPENVEX))
    assert p.statements[3].timestamp.isoformat() == "2026-12-02T08:00:00+00:00" and p.statements[0].timestamp is None


@pytest.mark.parametrize("mutate,code", [
    (lambda d: d.pop("@id"), "missing_document_id"),
    (lambda d: d.pop("author"), "missing_author"),
    (lambda d: d.update(timestamp="yesterday"), "invalid_timestamp"),
    (lambda d: d.update(version=0), "invalid_version"),
    (lambda d: d.update(statements=[]), "missing_statements"),
    (lambda d: d["statements"][0].update(status="exploitable"), "invalid_status"),
    (lambda d: d["statements"][0].update(justification="it_is_fine"), "invalid_justification"),
    (lambda d: d["statements"][0]["vulnerability"].update(name="not a vuln id"), "invalid_vulnerability_id"),
    (lambda d: d["statements"][0].update(products=[{"@id": "pkg:"}]), "invalid_product_identifier"),
    (lambda d: d["statements"][0].update(products=[]), "missing_products"),
    (lambda d: (d["statements"][0].pop("justification"), d["statements"][0].pop("impact_statement")), "missing_justification"),
    (lambda d: d["statements"][1].pop("action_statement"), "missing_action_statement"),
])
def test_openvex_invalid_documents_are_rejected_with_a_code(mutate, code):
    doc = copy.deepcopy(OPENVEX)
    mutate(doc)
    exc = _rejected(doc)
    assert exc.code == code and exc.status == "invalid" and exc.issues[0]["code"] == code


def test_other_openvex_versions_are_unsupported():
    exc = _rejected(dict(OPENVEX, **{"@context": "https://openvex.dev/ns/v0.0.1"}))
    assert (exc.code, exc.status) == ("unsupported_version", "unsupported")


# ---------------------------------------------------------------- CycloneDX VEX 1.4-1.6

def test_cyclonedx_states_justifications_and_responses_are_mapped():
    p = parse_vex(_bytes(CYCLONEDX))
    assert (p.format, p.spec_version, p.source_document_id, p.source_version) == ("cyclonedx", "1.6", CYCLONEDX["serialNumber"], 1)
    assert (p.author, p.publisher) == ("Example PSIRT", "Example Corp")
    rows = [(s.vulnerability_id, s.status, s.status_source, s.justification, s.justification_source) for s in p.statements]
    assert rows == [
        ("CVE-2099-0001", "affected", "exploitable", None, None),
        ("CVE-2099-1040", "not_affected", "not_affected", "vulnerable_code_not_in_execute_path", "code_not_reachable"),
        ("CVE-2099-1040", "not_affected", "not_affected", "vulnerable_code_not_in_execute_path", "code_not_reachable"),
        ("CVE-2099-1039", "not_affected", "false_positive", None, None),            # no justification is invented
        ("CVE-2099-1000", "fixed", "resolved_with_pedigree", None, None),
        ("CVE-2099-1090", "under_investigation", "in_triage", None, None),
    ]
    assert p.statements[0].responses == ["update"] and p.statements[0].action_statement == "Upgrade to 4.17.21"
    assert p.statements[0].aliases == ["GHSA-2345-6789-cfgh"]


def test_cyclonedx_product_references():
    st = parse_vex(_bytes(CYCLONEDX)).statements
    assert (st[0].product_purl, st[0].product_issue) == ("pkg:npm/p2a-lodash@4.17.20", None)          # bom-ref -> purl
    assert (st[1].product_cpe, st[1].product_issue) == ("cpe:2.3:a:p2avendor:lib40:1.0:*:*:*:*:*:*:*", None)
    assert st[2].product_issue == "bom_link_not_supported"                                                # external BOM not fetched
    assert (st[3].product_purl, st[3].product_issue) == ("pkg:npm/p2a-pkg-01@1.0.0", None)               # a purl used as ref
    assert st[5].product_issue == "version_ranges_not_supported"


def test_cyclonedx_vulnerabilities_without_analysis_are_skipped_with_a_warning():
    p = parse_vex(_bytes(CYCLONEDX))
    assert len(p.statements) == 6 and [w["code"] for w in p.warnings].count("no_analysis_state") == 1


@pytest.mark.parametrize("spec", ["1.4", "1.5", "1.6"])
def test_supported_cyclonedx_versions(spec):
    assert parse_vex(_bytes(dict(CYCLONEDX, specVersion=spec))).spec_version == spec


@pytest.mark.parametrize("mutate,code,status", [
    (lambda d: d.update(specVersion="1.3"), "unsupported_version", "unsupported"),
    (lambda d: d.update(vulnerabilities=[{"id": "CVE-2099-0001", "affects": [{"ref": "x"}]}]), "not_a_vex_document", "invalid"),
    (lambda d: d["vulnerabilities"][0]["analysis"].update(state="probably_fine"), "invalid_status", "invalid"),
    (lambda d: d["vulnerabilities"][1]["analysis"].update(justification="trust_me"), "invalid_justification", "invalid"),
    (lambda d: d["vulnerabilities"][0]["analysis"].update(response=["ignore"]), "invalid_response", "invalid"),
    (lambda d: d["vulnerabilities"][0].update(id="CVE-21-1"), "invalid_vulnerability_id", "invalid"),
    (lambda d: d["vulnerabilities"][0].update(affects=[]), "missing_affects", "invalid"),
    (lambda d: d["components"][0].update(purl="pkg:/broken"), "invalid_product_identifier", "invalid"),
    (lambda d: d.update(serialNumber="not-a-urn"), "invalid_serial_number", "invalid"),
])
def test_cyclonedx_invalid_documents_are_rejected(mutate, code, status):
    doc = copy.deepcopy(CYCLONEDX)
    mutate(doc)
    exc = _rejected(doc)
    assert (exc.code, exc.status) == (code, status)


# ---------------------------------------------------------------- not VEX, malformed, oversized

@pytest.mark.parametrize("payload,code", [
    (b'{"hello": "world"}', "not_a_vex_document"),
    (json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}).encode(), "not_a_vex_document"),
    (b"[1, 2, 3]", "not_json"),
    (b"not json at all", "not_json"),
    (b"\xff\xfe\x00garbage", "not_utf8"),
    (b'{"bomFormat": "CycloneDX", ', "invalid_json"),
])
def test_arbitrary_or_malformed_input_is_not_vex(payload, code):
    exc = _rejected(payload)
    assert exc.code == code or (code == "invalid_json" and exc.status == "invalid")


def test_xml_is_refused_without_parsing():
    exc = _rejected(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><bom>&e;</bom>')
    assert (exc.code, exc.status) == ("unsupported_format", "unsupported")


def test_oversized_documents_are_refused():
    assert _rejected(b"{" + b" " * MAX_DOCUMENT_BYTES + b"}").code == "document_too_large"


def test_deeply_nested_json_is_refused_by_the_bounded_loader():
    deep = b'{"bomFormat": "CycloneDX", "x": ' + b"[" * 200 + b"]" * 200 + b"}"
    assert _rejected(deep).status == "invalid"


def test_long_text_is_bounded_and_big_source_statements_are_trimmed():
    doc = copy.deepcopy(OPENVEX)
    doc["statements"][0]["impact_statement"] = "x" * 20_000
    doc["statements"][0]["status_notes"] = "y" * 20_000
    st = parse_vex(_bytes(doc)).statements[0]
    assert len(st.impact_statement) == 8000 and len(st.detail) == 8000
    assert len(json.dumps(st.source).encode()) <= MAX_SOURCE_BYTES and st.source.get("_truncated") is True
