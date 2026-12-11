"""SPDX JSON / tag-value parsing (checkpoint 3A). Database-free: run with --noconftest."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest

from tests.sbom_parser_support import as_json, codes, fixture_bytes, isolated_parse, spdx, tag_value


@pytest.fixture(scope="module")
def full():
    return isolated_parse(fixture_bytes("spdx-2.3.json"))


def _by_ref(outcome):
    return {c.source_reference: c for c in outcome.sbom.components}


def _rel(outcome):
    return {(d.source_reference, d.relationship_type, d.target_reference): d for d in outcome.sbom.dependencies}


def test_document_metadata(full):
    meta = full.sbom.metadata
    assert (meta.original_format, meta.serialization, meta.specification_version) == ("spdx", "json", "2.3")
    assert meta.document_name == "acme-portal-3.2.0"
    assert meta.document_namespace == "https://example.com/spdx/acme-portal-3.2.0-6f1c2a7e"
    assert (meta.document_serial_number, meta.document_version) == (None, None)       # CycloneDX concepts
    assert meta.source_created_at == datetime(2024, 5, 1, 10, 0, tzinfo=UTC)
    assert [(a.name, a.email, a.kind) for a in meta.authors] == [("Example Corp", "sbom@example.com", "organization")]
    assert [t.name for t in meta.tools] == ["example-sbom-generator-2.1.0"]
    p = meta.provenance
    assert p["data_license"] == "CC0-1.0" and p["license_list_version"] == "3.22"
    assert p["creators"] == ["Organization: Example Corp (sbom@example.com)", "Tool: example-sbom-generator-2.1.0"]
    assert p["external_document_refs"] == [{"id": "DocumentRef-base-image", "document": "https://example.com/spdx/base-image-1.0",
                                            "checksum_algorithm": "SHA1", "checksum_value": "d6a770ba38583ed4bb4525bd96e50461655d2759"}]
    assert p["extracted_licences"] == [{"id": "LicenseRef-Acme-Proprietary", "name": "Acme proprietary", "text_length": 37}]


def test_package_metadata(full):
    portal = _by_ref(full)["SPDXRef-Package-acme-portal"]
    assert (portal.name, portal.version, portal.component_type, portal.supplier) == ("acme-portal", "3.2.0", "application", "Example Corp")
    assert portal.purl == "pkg:generic/acme-portal@3.2.0" and portal.description == "The Acme customer portal."
    assert [(c.algorithm, c.value[:6], c.original_algorithm) for c in portal.checksums] == [("SHA-256", "11b6d3", "SHA256"),
                                                                                            ("SHA-1", "85ed08", "SHA1")]
    assert [(lic.kind, lic.value, lic.source) for lic in portal.licenses] == [
        ("id", "Apache-2.0", "declared"), ("expression", "Apache-2.0 AND MIT", "concluded"),
        ("id", "Apache-2.0", "info_from_files"), ("id", "MIT", "info_from_files")]
    m = portal.metadata
    assert m["originator_original"] == "Person: Jane Developer (jane@example.com)" and m["originator_kind"] == "person"
    assert m["supplier_original"] == "Organization: Example Corp"
    assert m["verification_code"] == {"value": "d6a770ba38583ed4bb4525bd96e50461655d2758", "excluded_files": ["./acme-portal.spdx"]}
    assert m["files_analyzed"] is True and m["downloadLocation"].endswith("acme-portal-3.2.0.tar.gz")
    assert m["homepage"] == "https://example.com/acme-portal" and m["copyrightText"] == "Copyright 2024 Example Corp"


def test_external_references_purl_and_cpe(full):
    commons = _by_ref(full)["SPDXRef-Package-commons-text"]
    assert commons.purl == "pkg:maven/org.apache.commons/commons-text@1.10.0"
    assert commons.cpe == "cpe:2.3:a:apache:commons_text:1.10.0:*:*:*:*:*:*:*"
    assert [(r.category, r.type) for r in commons.external_references] == [("PACKAGE-MANAGER", "purl"), ("SECURITY", "cpe23Type")]
    assert [(lic.kind, lic.source) for lic in commons.licenses] == [("id", "declared"), ("noassertion", "concluded")]
    lodash = _by_ref(full)["SPDXRef-Package-lodash"]
    assert lodash.supplier is None and lodash.metadata["supplier_original"] == "NOASSERTION"
    assert lodash.component_type is None                          # no primaryPackagePurpose: no guess
    assert lodash.external_references[0].comment == "from package-lock.json"


def test_files_are_components(full):
    main = _by_ref(full)["SPDXRef-File-main"]
    assert (main.name, main.component_type, main.version) == ("./src/main.py", "file", None)
    assert main.metadata["file_types"] == ["SOURCE"] and main.metadata["element"] == "file"


def test_relationships_including_document_level_external_and_none(full):
    rel = _rel(full)
    assert len(rel) == 7
    describes = rel[("SPDXRef-DOCUMENT", "describes", "SPDXRef-Package-acme-portal")]
    assert describes.resolution_status == "unresolved_source" and describes.metadata["source_kind"] == "document"
    assert rel[("SPDXRef-Package-acme-portal", "depends_on", "SPDXRef-Package-commons-text")].resolution_status == "resolved"
    assert rel[("SPDXRef-Package-acme-portal", "depends_on", "SPDXRef-Package-lodash")].metadata["comment"] == "runtime dependency"
    assert rel[("SPDXRef-Package-acme-portal", "contains", "SPDXRef-File-main")].resolution_status == "resolved"
    external = rel[("SPDXRef-Package-acme-portal", "depends_on", "DocumentRef-base-image:SPDXRef-Package-glibc")]
    assert external.resolution_status == "unresolved_target" and external.metadata["target_kind"] == "external_document"
    none = rel[("SPDXRef-Package-lodash", "depends_on", "NONE")]
    assert none.metadata["target_kind"] == "none"
    unknown = rel[("SPDXRef-Package-commons-text", "depends_on", "SPDXRef-Package-commons-lang3")]
    assert unknown.metadata["target_kind"] == "unknown"
    # Only the genuinely dangling reference counts as unresolved; document-level ones are legitimate.
    assert full.result.unresolved_reference_count == 1 and full.result.status == "valid_with_warnings"
    for d in full.sbom.dependencies:
        assert d.metadata["original_type"].isupper() and d.metadata["recognised"] is True


def test_tag_value_gives_the_same_canonical_document(full):
    tv = isolated_parse(fixture_bytes("spdx-2.3.spdx"))
    assert tv.result.status == full.result.status and tv.sbom.metadata.serialization == "tag_value"
    assert tv.sbom.components == full.sbom.components
    assert tv.sbom.dependencies == full.sbom.dependencies
    assert tv.sbom.metadata.model_copy(update={"serialization": "json"}) == full.sbom.metadata
    unresolved = next(w for w in tv.result.warnings if w.code == "unresolved_reference")
    assert unresolved.path.startswith("line ")                    # tag-value issues point at the source line


def test_spdx_2_2_document_describes_has_files_and_underscore_category():
    outcome = isolated_parse(fixture_bytes("spdx-2.2.json"))
    assert outcome.result.status == "valid"
    rel = _rel(outcome)
    assert rel[("SPDXRef-DOCUMENT", "describes", "SPDXRef-Package-example-tool")].metadata["origin"] == "documentDescribes"
    assert rel[("SPDXRef-Package-example-tool", "contains", "SPDXRef-File-cli")].metadata["origin"] == "hasFiles"
    tool = outcome.sbom.components[0]
    assert tool.purl == "pkg:github/example/example-tool@v1.4"
    assert tool.external_references[0].category == "PACKAGE-MANAGER"     # 2.2 PACKAGE_MANAGER normalised


def test_spdx_2_2_tag_value_matches_the_2_2_json_fixture():
    """RW-13 (2026-12-09): SPDX 2.2 tag-value. Tag-value has no documentDescribes/hasFiles, so the same facts are
    explicit relationships: same components and the same relationship triples, only their origin differs."""
    tv, js = isolated_parse(fixture_bytes("spdx-2.2.spdx")), isolated_parse(fixture_bytes("spdx-2.2.json"))
    assert tv.result.status == js.result.status == "valid"
    assert (tv.sbom.metadata.specification_version, tv.sbom.metadata.serialization) == ("2.2", "tag_value")
    assert tv.sbom.components == js.sbom.components
    assert set(_rel(tv)) == set(_rel(js))
    assert set(_rel(tv)) >= {("SPDXRef-DOCUMENT", "describes", "SPDXRef-Package-example-tool"),
                             ("SPDXRef-Package-example-tool", "contains", "SPDXRef-File-cli")}
    tool = tv.sbom.components[0]
    assert tool.purl == "pkg:github/example/example-tool@v1.4" and tool.external_references[0].category == "PACKAGE-MANAGER"


def test_unknown_relationship_type_is_kept_not_remapped():
    doc = spdx(relationships=[{"spdxElementId": "SPDXRef-A", "relationshipType": "VENDORED_FROM", "relatedSpdxElement": "SPDXRef-B"}])
    outcome = isolated_parse(as_json(doc))
    dep = outcome.sbom.dependencies[0]
    assert dep.relationship_type == "vendored_from"
    assert dep.metadata == {"original_type": "VENDORED_FROM", "recognised": False, "origin": "relationships"}
    assert "unrecognised_relationship_type" in codes(outcome, "warnings")


def test_document_describes_and_explicit_describes_are_not_duplicated():
    doc = spdx(documentDescribes=["SPDXRef-A"],
               relationships=[{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-A"}])
    outcome = isolated_parse(as_json(doc))
    assert len(outcome.sbom.dependencies) == 1
    assert "duplicate_relationship" in codes(outcome, "warnings")


def test_missing_optional_fields():
    outcome = isolated_parse(as_json(spdx(relationships=[])))
    assert outcome.result.status == "valid"
    beta = outcome.sbom.components[1]
    assert (beta.version, beta.purl, beta.cpe, beta.supplier, beta.component_type) == (None, None, None, None, None)
    assert beta.licenses == [] and beta.checksums == []


@pytest.mark.parametrize("field,code", [("name", "missing_field"), ("documentNamespace", "missing_field"),
                                        ("SPDXID", "missing_field"), ("creationInfo", "missing_field")])
def test_required_document_fields(field, code):
    doc = spdx()
    del doc[field]
    outcome = isolated_parse(as_json(doc))
    assert outcome.result.status == "invalid" and code in codes(outcome)


def test_duplicate_spdx_ids_and_packages_without_name_are_errors():
    doc = spdx(packages=[{"SPDXID": "SPDXRef-A", "name": "a", "downloadLocation": "NOASSERTION"},
                         {"SPDXID": "SPDXRef-A", "name": "b", "downloadLocation": "NOASSERTION"},
                         {"SPDXID": "SPDXRef-C", "downloadLocation": "NOASSERTION"}], relationships=[])
    errors = codes(isolated_parse(as_json(doc)))
    assert "duplicate_reference" in errors and "missing_field" in errors


def test_snippets_and_annotations_are_recorded():
    doc = spdx(snippets=[{"SPDXID": "SPDXRef-Snippet-1", "snippetFromFile": "SPDXRef-File-x"}],
               annotations=[{"annotator": "Person: A", "annotationType": "REVIEW"}],
               relationships=[{"spdxElementId": "SPDXRef-Snippet-1", "relationshipType": "GENERATED_FROM", "relatedSpdxElement": "SPDXRef-A"}])
    outcome = isolated_parse(as_json(doc))
    p = outcome.sbom.metadata.provenance
    assert p["snippets"]["count"] == 1 and p["annotations_count"] == 1
    assert outcome.sbom.dependencies[0].metadata["source_kind"] == "snippet"
    assert outcome.result.unresolved_reference_count == 0


# ---------------------------------------------------------------- tag-value specifics

def test_tag_value_multiline_text_comments_and_relationship_comment():
    body = """# a comment line
PackageName: alpha
SPDXID: SPDXRef-A
PackageDownloadLocation: NOASSERTION
PackageDescription: <text>first line
second line</text>
PackageName: beta
SPDXID: SPDXRef-B
PackageDownloadLocation: NOASSERTION
Relationship: SPDXRef-A DEPENDS_ON SPDXRef-B
RelationshipComment: <text>because</text>
"""
    outcome = isolated_parse(tag_value(body))
    assert outcome.result.status == "valid"
    assert outcome.sbom.components[0].description == "first line\nsecond line"
    assert outcome.sbom.dependencies[0].metadata["comment"] == "because"


@pytest.mark.parametrize("body,code", [
    ("PackageName: a\nSPDXID: SPDXRef-A\nPackageDescription: <text>never closed\n", "unterminated_text"),
    ("this line is not a tag\n", "malformed_line"),
    ("PackageVersion: 1.0\n", "tag_out_of_place"),
    ("PackageName: a\nSPDXID: SPDXRef-A\nPackageVersion: 1\nPackageVersion: 2\n", "duplicate_tag"),
    ("PackageName: a\nSPDXID: SPDXRef-A\nFilesAnalyzed: maybe\n", "invalid_value"),
    ("PackageName: a\nSPDXID: SPDXRef-A\nPackageChecksum: nonsense\n", "malformed_checksum"),
    ("Relationship: SPDXRef-A DEPENDS_ON\n", "malformed_relationship"),
    ("PackageName: a\nSPDXID: SPDXRef-A\nExternalRef: PACKAGE-MANAGER purl\n", "malformed_external_ref"),
])
def test_tag_value_structural_errors(body, code):
    outcome = isolated_parse(tag_value(body))
    assert outcome.result.status == "invalid" and code in codes(outcome)
    assert any(e.path and e.path.startswith("line ") for e in outcome.result.errors)


def test_tag_value_unknown_tags_are_kept_in_provenance():
    outcome = isolated_parse(tag_value("PackageName: a\nSPDXID: SPDXRef-A\nPackageDownloadLocation: NOASSERTION\nXVendorTag: hello\n"))
    assert outcome.result.status == "valid_with_warnings" and "unrecognised_tag" in codes(outcome, "warnings")
    assert outcome.sbom.metadata.provenance["unrecognised_tags"] == {
        "count": 1, "items": [{"tag": "XVendorTag", "line": 11, "value_length": 5}]}   # the value itself is not copied


def test_tag_value_files_after_a_package_are_not_assumed_to_belong_to_it():
    body = "PackageName: a\nSPDXID: SPDXRef-A\nPackageDownloadLocation: NOASSERTION\nFileName: ./x.c\nSPDXID: SPDXRef-F\n"
    outcome = isolated_parse(tag_value(body))
    assert [c.component_type for c in outcome.sbom.components] == [None, "file"]
    assert outcome.sbom.dependencies == []                        # no invented CONTAINS
