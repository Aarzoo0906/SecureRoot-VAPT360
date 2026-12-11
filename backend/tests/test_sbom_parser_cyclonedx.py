"""CycloneDX JSON / XML parsing (checkpoint 3A). Database-free: run with --noconftest."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest

from tests.sbom_parser_support import as_json, cdx_xml, codes, cyclonedx, fixture_bytes, isolated_parse


@pytest.fixture(scope="module")
def full():
    return isolated_parse(fixture_bytes("cyclonedx-1.6.json"))


def _by_name(outcome):
    return {c.name: c for c in outcome.sbom.components}


def test_document_metadata(full):
    meta = full.sbom.metadata
    assert (meta.original_format, meta.serialization, meta.specification_version) == ("cyclonedx", "json", "1.6")
    assert meta.document_serial_number == "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"
    assert meta.document_version == 2
    assert meta.source_created_at == datetime(2024, 5, 1, 10, 0, tzinfo=UTC)
    assert meta.document_name == "acme-portal"                       # metadata.component
    assert meta.document_namespace is None                           # an SPDX concept: never invented
    assert [(a.name, a.email) for a in meta.authors] == [("Jane Developer", "jane@example.com")]
    assert [(t.vendor, t.name, t.version) for t in meta.tools] == [("example", "example-sbom-generator", "2.1.0")]
    assert [(s.name, s.url) for s in meta.suppliers] == [("Example Corp", "https://example.com")]
    p = meta.provenance
    assert p["primary_component_reference"] == "acme-portal" and p["lifecycles"] == [{"phase": "build"}]
    assert p["compositions"] == [{"aggregate": "incomplete", "assemblies": ["acme-portal"]}]
    assert p["licenses"] == [{"kind": "id", "value": "CC0-1.0", "source": "unspecified"}]
    assert p["services"] == [{"bom_ref": "svc-auth", "name": "auth-service", "version": "1"}]
    assert p["properties"] == [{"name": "example:build-id", "value": "4711"}]


def test_components_in_document_order_with_primary_first(full):
    names = [(c.ordinal, c.name) for c in full.sbom.components]
    assert names == [(0, "acme-portal"), (1, "commons-text"), (2, "lodash"), (3, "acme-ui"), (4, "acme-ui-icons"), (5, "zlib")]
    assert full.sbom.components[0].metadata["primary"] is True


def test_component_fields_are_preserved(full):
    c = _by_name(full)["commons-text"]
    assert c.source_reference == "pkg:maven/org.apache.commons/commons-text@1.10.0?type=jar"
    assert (c.group, c.version, c.component_type) == ("org.apache.commons", "1.10.0", "library")
    assert c.purl == "pkg:maven/org.apache.commons/commons-text@1.10.0?type=jar"
    assert c.cpe == "cpe:2.3:a:apache:commons_text:1.10.0:*:*:*:*:*:*:*"
    assert c.supplier == "The Apache Software Foundation"
    assert c.description.startswith("Apache Commons Text")
    assert [(h.algorithm, h.value[:8], h.original_algorithm) for h in c.checksums] == [
        ("SHA-1", "3363381a", "SHA-1"), ("SHA-256", "770cd5f6", "SHA-256")]          # multiple hashes, lowercased
    assert [(lic.kind, lic.value, lic.source) for lic in c.licenses] == [("id", "Apache-2.0", "declared")]
    assert [(r.type, r.locator) for r in c.external_references] == [
        ("vcs", "https://github.com/apache/commons-text"), ("website", "https://commons.apache.org/proper/commons-text/")]
    assert c.metadata["scope"] == "required" and c.metadata["supplier"]["url"] == "https://www.apache.org"


def test_licence_expression_publisher_and_missing_optional_fields(full):
    by = _by_name(full)
    assert [(lic.kind, lic.value) for lic in by["lodash"].licenses] == [("expression", "MIT")]
    ui = by["acme-ui"]
    assert ui.publisher == "Example Corp"
    assert (ui.version, ui.purl, ui.cpe, ui.supplier, ui.description) == (None, None, None, None, None)
    assert ui.checksums == [] and ui.licenses == [] and ui.external_references == []


def test_nested_components_record_their_parent(full):
    icons = _by_name(full)["acme-ui-icons"]
    assert icons.metadata["parent_reference"] == "acme-ui" and icons.metadata["parent_ordinal"] == 3


def test_component_without_bom_ref_keeps_no_invented_reference(full):
    zlib = _by_name(full)["zlib"]
    assert zlib.source_reference is None and zlib.purl == "pkg:generic/zlib@1.3"


def test_dependencies_resolution_and_unresolved_references(full):
    deps = {(d.source_reference, d.target_reference): d for d in full.sbom.dependencies}
    assert len(deps) == 6
    assert deps[("acme-portal", "acme-ui")].resolution_status == "resolved"
    assert deps[("acme-portal", "acme-ui")].relationship_type == "depends_on"
    assert deps[("acme-portal", "acme-ui")].metadata == {"original_type": "dependsOn", "recognised": True}
    service = deps[("acme-portal", "svc-auth")]
    assert service.resolution_status == "unresolved_target" and service.metadata["target_kind"] == "service"
    missing = deps[("pkg:maven/org.apache.commons/commons-text@1.10.0?type=jar", "pkg:maven/org.apache.commons/commons-lang3@3.12.0")]
    assert missing.resolution_status == "unresolved_target" and missing.metadata["target_kind"] == "unknown"
    assert full.result.unresolved_reference_count == 1 and full.result.has_unresolved_references
    assert full.result.status == "valid_with_warnings"
    assert "unresolved_reference" in codes(full, "warnings")


def test_json_and_xml_give_the_same_canonical_document(full):
    xml = isolated_parse(fixture_bytes("cyclonedx-1.6.xml"))
    assert xml.result.status == full.result.status and xml.sbom.metadata.serialization == "xml"
    assert xml.sbom.components == full.sbom.components
    assert xml.sbom.dependencies == full.sbom.dependencies
    assert xml.sbom.metadata.model_copy(update={"serialization": "json"}) == full.sbom.metadata


def test_cyclonedx_1_4_legacy_tools_and_deprecated_author():
    outcome = isolated_parse(fixture_bytes("cyclonedx-1.4.json"))
    assert outcome.result.status == "valid"
    assert [(t.vendor, t.name, t.version) for t in outcome.sbom.metadata.tools] == [("Example", "legacy-generator", "0.5.0")]
    requests = outcome.sbom.components[0]
    assert requests.metadata["author"] == "Example Maintainer"
    assert [(lic.kind, lic.value, lic.url) for lic in requests.licenses] == [("name", "Example Licence 1.0", "https://example.org/licence")]
    assert [(h.algorithm, h.value) for h in requests.checksums] == [("MD5", "d41d8cd98f00b204e9800998ecf8427e")]


def test_cyclonedx_1_5_xml_tools_object_and_manufacture():
    outcome = isolated_parse(fixture_bytes("cyclonedx-1.5.xml"))
    assert outcome.result.status == "valid"
    meta = outcome.sbom.metadata
    assert [(t.name, t.vendor) for t in meta.tools] == [("example-scanner", None), ("example-sbom-service", "Example SaaS")]
    assert meta.provenance["manufacture"] == {"name": "Example Devices Ltd", "kind": "organization"}
    assert meta.source_created_at.utcoffset().total_seconds() == 3600
    fw = outcome.sbom.components[0]
    assert fw.component_type == "firmware" and fw.licenses[0].kind == "expression"
    assert outcome.sbom.components[1].component_type == "operating-system"


def test_cyclonedx_1_4_xml_matches_the_1_4_json_fixture():
    """RW-13 (2026-12-09): CycloneDX 1.4 XML (legacy <tool>, deprecated <author>) parses like its JSON twin."""
    xml, js = isolated_parse(fixture_bytes("cyclonedx-1.4.xml")), isolated_parse(fixture_bytes("cyclonedx-1.4.json"))
    assert xml.result.status == js.result.status == "valid"
    assert (xml.sbom.metadata.specification_version, xml.sbom.metadata.serialization) == ("1.4", "xml")
    assert xml.sbom.components == js.sbom.components
    assert xml.sbom.dependencies == js.sbom.dependencies
    assert [(t.vendor, t.name, t.version) for t in xml.sbom.metadata.tools] == [("Example", "legacy-generator", "0.5.0")]


def test_cyclonedx_1_5_json_matches_the_1_5_xml_fixture():
    """RW-13 (2026-12-09): CycloneDX 1.5 JSON (object-form tools, manufacture) parses like its XML twin."""
    js, xml = isolated_parse(fixture_bytes("cyclonedx-1.5.json")), isolated_parse(fixture_bytes("cyclonedx-1.5.xml"))
    assert js.result.status == xml.result.status == "valid"
    assert (js.sbom.metadata.specification_version, js.sbom.metadata.serialization) == ("1.5", "json")
    assert js.sbom.components == xml.sbom.components
    assert js.sbom.dependencies == xml.sbom.dependencies
    assert [(t.name, t.vendor) for t in js.sbom.metadata.tools] == [("example-scanner", None), ("example-sbom-service", "Example SaaS")]
    assert js.sbom.metadata.provenance["manufacture"] == {"name": "Example Devices Ltd", "kind": "organization"}


def test_duplicate_component_references_make_the_document_invalid():
    doc = cyclonedx(components=[{"type": "library", "bom-ref": "a", "name": "one"},
                                {"type": "library", "bom-ref": "a", "name": "two"}], dependencies=[])
    outcome = isolated_parse(as_json(doc))
    assert outcome.result.status == "invalid" and outcome.sbom is None
    assert "duplicate_reference" in codes(outcome)


def test_missing_name_is_an_error_but_missing_type_only_a_warning():
    outcome = isolated_parse(as_json(cyclonedx(components=[{"type": "library", "bom-ref": "x"}], dependencies=[])))
    assert "missing_field" in codes(outcome) and outcome.result.status == "invalid"
    outcome = isolated_parse(as_json(cyclonedx(components=[{"bom-ref": "x", "name": "untyped"}], dependencies=[])))
    assert outcome.result.status == "valid_with_warnings" and outcome.sbom.components[0].component_type is None
    assert "missing_component_type" in codes(outcome, "warnings")


def test_minimal_document_without_optional_sections():
    outcome = isolated_parse(as_json({"bomFormat": "CycloneDX", "specVersion": "1.5"}))
    assert outcome.result.status == "valid"
    assert outcome.sbom.components == [] and outcome.sbom.dependencies == []
    meta = outcome.sbom.metadata
    assert (meta.document_serial_number, meta.document_version, meta.source_created_at) == (None, None, None)


def test_sections_not_imported_are_reported_not_dropped_silently():
    doc = cyclonedx(vulnerabilities=[{"id": "CVE-2024-0001"}], annotations=[{"text": "x"}], extraThing=True)
    outcome = isolated_parse(as_json(doc))
    warnings = codes(outcome, "warnings")
    assert "section_not_imported" in warnings and "unrecognised_field" in warnings
    p = outcome.sbom.metadata.provenance
    assert p["sections_not_imported"] == {"vulnerabilities": 1, "annotations": 1}
    assert p["unrecognised_fields"] == ["extraThing"]


def test_xml_unrecognised_and_extension_elements_are_warned_and_listed():
    body = ('<components><component type="library" bom-ref="a"><name>a</name><colour>red</colour></component></components>'
            '<x:extension xmlns:x="https://example.org/ext">data</x:extension>')
    outcome = isolated_parse(cdx_xml(body))
    assert outcome.result.status == "valid_with_warnings"
    assert codes(outcome, "warnings").count("unrecognised_element") == 2
    listed = outcome.sbom.metadata.provenance["unrecognised_elements"]
    assert any(item.endswith("/colour") for item in listed) and any("example.org/ext" in item for item in listed)


def test_provides_relationship_and_xml_dependency_shape():
    body = ('<components><component type="library" bom-ref="a"><name>a</name></component>'
            '<component type="cryptographic-asset" bom-ref="b"><name>b</name></component></components>'
            '<dependencies><dependency ref="a"><provides ref="b"/></dependency></dependencies>')
    outcome = isolated_parse(cdx_xml(body))
    dep = outcome.sbom.dependencies[0]
    assert (dep.relationship_type, dep.resolution_status, dep.metadata["original_type"]) == ("provides", "resolved", "provides")


def test_invalid_values_are_reported_without_crashing():
    doc = cyclonedx(serialNumber="not-a-urn", version="seven", metadata={"timestamp": "yesterday", "tools": "x"},
                    components=[{"type": "library", "bom-ref": "a", "name": "a", "purl": "not a purl",
                                 "cpe": "cpe-ish", "hashes": [{"alg": "SHA-256"}, {"alg": "CRC32", "content": "zz"}],
                                 "licenses": [{"license": {}}], "externalReferences": [{"type": "vcs"}]}],
                    dependencies=[{"dependsOn": ["a"]}])
    outcome = isolated_parse(as_json(doc))
    warnings = set(codes(outcome, "warnings"))
    assert {"invalid_serial_number", "wrong_type", "invalid_timestamp", "invalid_purl", "invalid_cpe", "incomplete_checksum",
            "unrecognised_checksum_algorithm", "checksum_not_hex", "incomplete_license",
            "incomplete_external_reference"} <= warnings
    assert "missing_field" in codes(outcome)          # dependency entry without ref: a structural error
    assert outcome.result.status == "invalid" and outcome.sbom is None
