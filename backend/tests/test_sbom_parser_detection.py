"""SBOM format detection (checkpoint 3A). Database-free: run with --noconftest."""
from __future__ import annotations

import json

import pytest

from app.modules.sbom.parsers import registry
from tests.sbom_parser_support import as_json, cdx_xml, codes, cyclonedx, fixture_bytes, isolated_parse, spdx, tag_value


@pytest.mark.parametrize("name,fmt,serialization,version", [
    ("cyclonedx-1.6.json", "cyclonedx", "json", "1.6"),
    ("cyclonedx-1.4.json", "cyclonedx", "json", "1.4"),
    ("cyclonedx-1.6.xml", "cyclonedx", "xml", "1.6"),
    ("cyclonedx-1.5.xml", "cyclonedx", "xml", "1.5"),
    ("spdx-2.3.json", "spdx", "json", "2.3"),
    ("spdx-2.2.json", "spdx", "json", "2.2"),
    ("spdx-2.3.spdx", "spdx", "tag_value", "2.3"),
])
def test_fixtures_are_detected_from_content(name, fmt, serialization, version):
    result = isolated_parse(fixture_bytes(name)).result
    assert (result.detected_format, result.serialization, result.specification_version) == (fmt, serialization, version)
    assert result.is_valid


def test_registry_lists_exactly_the_supported_combinations():
    combos = {(e.format, e.serialization): e.versions for e in registry.entries()}
    assert combos == {("cyclonedx", "json"): ("1.4", "1.5", "1.6"), ("cyclonedx", "xml"): ("1.4", "1.5", "1.6"),
                      ("spdx", "json"): ("2.2", "2.3"), ("spdx", "tag_value"): ("2.2", "2.3")}


def test_detection_ignores_names_and_media_types_entirely():
    """The engine takes only bytes: a CycloneDX document is CycloneDX whatever
    it was called; a file named like an SPDX document is still refused if it is not one."""
    import inspect
    from app.modules.sbom.parsers.engine import parse_sbom
    assert list(inspect.signature(parse_sbom).parameters) == ["content", "limits", "parsers"]
    assert isolated_parse(fixture_bytes("cyclonedx-1.6.json")).result.detected_format == "cyclonedx"
    not_an_sbom = isolated_parse(b'{"name": "report.spdx.json", "mediaType": "application/spdx+json"}')
    assert not_an_sbom.result.status == "unsupported" and codes(not_an_sbom) == ["unrecognised_format"]


@pytest.mark.parametrize("content,code", [
    (b"hello world", "unrecognised_format"),
    (b"[1, 2, 3]", "unrecognised_format"),
    (b'{"some": "json"}', "unrecognised_format"),
    (b"<html><body>not a bom</body></html>", "unrecognised_format"),
    (b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/>', "unsupported_serialization"),
    (b"spdxVersion: SPDX-2.3\nname: doc\n", "unsupported_serialization"),          # YAML: deferred
    (b"bomFormat: CycloneDX\nspecVersion: '1.6'\n", "unsupported_serialization"),
    (as_json({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}), "unsupported_version"),
])
def test_unsupported_formats_are_refused_with_a_reason(content, code):
    outcome = isolated_parse(content)
    assert outcome.result.status == "unsupported" and outcome.sbom is None
    assert codes(outcome) == [code]


@pytest.mark.parametrize("doc,version", [
    (cyclonedx(specVersion="1.7"), "1.7"), (cyclonedx(specVersion="1.3"), "1.3"), (cyclonedx(specVersion="2.0"), "2.0"),
    (spdx(spdxVersion="SPDX-2.1"), "2.1"), (spdx(spdxVersion="SPDX-3.0"), "3.0"),
])
def test_unsupported_specification_versions(doc, version):
    outcome = isolated_parse(as_json(doc))
    assert outcome.result.status == "unsupported"
    assert codes(outcome) == ["unsupported_version"]
    assert outcome.result.specification_version == version
    assert "supported:" in outcome.result.errors[0].message


def test_unsupported_xml_and_tag_value_versions():
    assert codes(isolated_parse(cdx_xml("", version="1.7"))) == ["unsupported_version"]
    assert codes(isolated_parse(tag_value(header=tag_value_header_with("SPDX-2.1")))) == ["unsupported_version"]


def tag_value_header_with(version: str) -> str:
    from tests.sbom_parser_support import TAG_VALUE_HEADER
    return TAG_VALUE_HEADER.replace("SPDX-2.3", version)


def test_ambiguous_documents_are_refused():
    both = cyclonedx(spdxVersion="SPDX-2.3")
    outcome = isolated_parse(as_json(both))
    assert outcome.result.status == "invalid" and codes(outcome) == ["ambiguous_document"]


@pytest.mark.parametrize("content,code", [
    (as_json(cyclonedx(bomFormat="CycloneDx")), "invalid_format_marker"),
    (as_json(cyclonedx(specVersion=1.6)), "invalid_specification_version"),
    (as_json(spdx(spdxVersion="2.3")), "invalid_specification_version"),
    (b'<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><components>', "malformed_xml"),
    (b'<components xmlns="http://cyclonedx.org/schema/bom/1.6"/>', "invalid_root_element"),
    (b'{"bomFormat": "CycloneDX", "specVersion": "1.6",', "malformed_json"),
    (b"SPDXVersion: SPDX-two\nDataLicense: CC0-1.0\n", "invalid_specification_version"),
])
def test_malformed_documents_are_invalid(content, code):
    outcome = isolated_parse(content)
    assert outcome.result.status == "invalid" and codes(outcome)[0] == code


def test_json_detection_does_not_trust_a_loose_marker_string():
    # "CycloneDX" inside a value is not a format marker.
    outcome = isolated_parse(json.dumps({"description": "bomFormat CycloneDX spdxVersion SPDX-2.3"}).encode())
    assert codes(outcome) == ["unrecognised_format"]
