"""Canonical normalisation (checkpoint 3A), including compatibility with the
sbom_* table constraints. Database-free: run with --noconftest (the models
are inspected as SQLAlchemy metadata only; no connection is made)."""
from __future__ import annotations

import re

import pytest

from app.models.sbom import MAX_REFERENCE_BYTES, RESOLUTION_STATUSES
from app.models import Base
from app.modules.sbom.normalization.components import (
    IDENTITY_KEY_VERSION, identity_key, normalise_checksum, normalise_purl,
)
from app.modules.sbom.normalization.dependencies import normalise_relationship_name
from app.modules.sbom.normalization.values import FieldReader
from app.modules.sbom.validation.errors import IssueCollector
from app.modules.sbom.validation.limits import DEFAULT_LIMITS, FIELD_MAX_CHARS
from tests.sbom_parser_support import as_json, cyclonedx, fixture_bytes, isolated_parse, spdx

FIXTURES = ["cyclonedx-1.6.json", "cyclonedx-1.6.xml", "cyclonedx-1.5.xml", "cyclonedx-1.5.json", "cyclonedx-1.4.json",
            "cyclonedx-1.4.xml", "spdx-2.3.json", "spdx-2.3.spdx", "spdx-2.2.json", "spdx-2.2.spdx"]


def _reader():
    return FieldReader(IssueCollector(50), DEFAULT_LIMITS)


# ---------------------------------------------------------------- identity

def test_identity_key_is_deterministic_and_versioned():
    a = identity_key(purl="pkg:npm/lodash@4.17.21", component_type="library", group=None, name="lodash", version="4.17.21")
    b = identity_key(purl="pkg:npm/lodash@4.17.21", component_type="framework", group="x", name="other", version="9")
    assert a == b                                               # a purl identifies the package on its own
    assert re.fullmatch(r"[0-9a-f]{64}", a)
    no_purl = identity_key(purl=None, component_type="library", group=None, name="acme-ui", version=None)
    assert no_purl == identity_key(purl=None, component_type="library", group=None, name="acme-ui", version=None)
    assert no_purl != identity_key(purl=None, component_type="library", group=None, name="acme-ui", version="1")
    assert IDENTITY_KEY_VERSION == "sbom-identity-v1"


def test_same_package_has_the_same_identity_across_formats():
    cdx = isolated_parse(fixture_bytes("cyclonedx-1.6.json")).sbom
    spdx_doc = isolated_parse(fixture_bytes("spdx-2.3.json")).sbom
    cdx_lodash = next(c for c in cdx.components if c.name == "lodash")
    spdx_lodash = next(c for c in spdx_doc.components if c.name == "lodash")
    assert cdx_lodash.identity_key == spdx_lodash.identity_key
    assert cdx_lodash.source_reference != spdx_lodash.source_reference      # source identifiers stay as written


def test_identical_documents_give_identical_canonical_output():
    first = isolated_parse(fixture_bytes("cyclonedx-1.6.json")).sbom
    second = isolated_parse(fixture_bytes("cyclonedx-1.6.json")).sbom
    assert first == second


# ---------------------------------------------------------------- purl

@pytest.mark.parametrize("raw,expected", [
    ("pkg:npm/lodash@4.17.21", "pkg:npm/lodash@4.17.21"),
    ("PKG:NPM/Lodash@4.17.21", "pkg:npm/Lodash@4.17.21"),                 # scheme/type case only; name kept
    ("pkg:maven/org.a/b@1?type=jar&classifier=dist", "pkg:maven/org.a/b@1?classifier=dist&type=jar"),
    ("pkg://pypi/requests@2.31.0", "pkg:pypi/requests@2.31.0"),
    ("pkg:golang/example.org/x/y@v1#sub/path/", "pkg:golang/example.org/x/y@v1#sub/path"),
    ("not a purl", None), ("pkg:npm/", None), ("pkg:npm/has space@1", None), ("pkg:npm/é@1", None), ("", None),
])
def test_purl_normalisation(raw, expected):
    assert normalise_purl(raw) == expected


def test_original_purl_is_kept_when_normalised():
    doc = cyclonedx(components=[{"type": "library", "bom-ref": "a", "name": "a", "purl": "PKG:NPM/a@1"}], dependencies=[])
    component = isolated_parse(as_json(doc)).sbom.components[0]
    assert component.purl == "pkg:npm/a@1" and component.metadata["purl_original"] == "PKG:NPM/a@1"


# ---------------------------------------------------------------- checksums

@pytest.mark.parametrize("alg,canonical", [
    ("SHA256", "SHA-256"), ("SHA-256", "SHA-256"), ("sha_256", "SHA-256"), ("SHA1", "SHA-1"), ("SHA3-512", "SHA3-512"),
    ("BLAKE2b-256", "BLAKE2B-256"), ("BLAKE3", "BLAKE3"), ("MD5", "MD5"), ("ADLER32", "ADLER32"),
])
def test_checksum_algorithms_are_unified(alg, canonical):
    checksum = normalise_checksum(alg, "AB" * 4, _reader(), "/x")
    assert checksum.algorithm == canonical and checksum.original_algorithm == alg and checksum.value == "ab" * 4


def test_checksum_values_from_both_formats_match():
    cdx = isolated_parse(fixture_bytes("cyclonedx-1.6.json")).sbom
    sha1 = next(c for c in cdx.components if c.name == "commons-text").checksums[0]
    assert (sha1.algorithm, sha1.value) == ("SHA-1", "3363381aef8cef2dbc1023b3e3a9433b08b64e01")


def test_duplicate_checksums_are_merged():
    doc = cyclonedx(components=[{"type": "library", "bom-ref": "a", "name": "a",
                                 "hashes": [{"alg": "SHA-1", "content": "A" * 40}, {"alg": "SHA-1", "content": "a" * 40}]}],
                    dependencies=[])
    assert len(isolated_parse(as_json(doc)).sbom.components[0].checksums) == 1


# ---------------------------------------------------------------- relationships

@pytest.mark.parametrize("raw,expected", [
    ("dependsOn", "depends_on"), ("provides", "provides"), ("DEPENDS_ON", "depends_on"), ("DESCRIBED_BY", "described_by"),
    ("BUILD_DEPENDENCY_OF", "build_dependency_of"), ("VENDORED_FROM", "vendored_from"), ("Depends On", None), ("1ABC", None),
])
def test_relationship_names(raw, expected):
    assert normalise_relationship_name(raw) == expected


def test_self_relationships_are_reported_and_listed_not_silently_dropped():
    doc = spdx(relationships=[{"spdxElementId": "SPDXRef-A", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-A"}])
    outcome = isolated_parse(as_json(doc))
    assert outcome.sbom.dependencies == []
    assert outcome.sbom.metadata.provenance["relationships_not_stored"] == [
        {"source": "SPDXRef-A", "target": "SPDXRef-A", "type": "DEPENDS_ON", "reason": "self_reference"}]
    assert "self_relationship" in [w.code for w in outcome.result.warnings]


def test_unresolved_dependencies_remain_available():
    doc = cyclonedx(dependencies=[{"ref": "a", "dependsOn": ["b", "ghost"]}, {"ref": "phantom", "dependsOn": ["a"]}])
    outcome = isolated_parse(as_json(doc))
    statuses = {(d.source_reference, d.target_reference): d.resolution_status for d in outcome.sbom.dependencies}
    assert statuses == {("a", "b"): "resolved", ("a", "ghost"): "unresolved_target", ("phantom", "a"): "unresolved_source"}
    assert outcome.result.unresolved_reference_count == 2


# ---------------------------------------------------------------- timestamps and values

def test_timestamps_need_a_time_zone():
    naive = isolated_parse(as_json(cyclonedx(metadata={"timestamp": "2024-05-01T10:00:00"})))
    assert naive.sbom.metadata.source_created_at is None
    assert naive.sbom.metadata.provenance["timestamp"] == "2024-05-01T10:00:00"
    assert "timestamp_without_timezone" in [w.code for w in naive.result.warnings]


def test_numbers_where_strings_are_expected_are_kept_with_a_warning():
    doc = cyclonedx(components=[{"type": "library", "bom-ref": "a", "name": "a", "version": 1.1}], dependencies=[])
    outcome = isolated_parse(as_json(doc))
    assert outcome.sbom.components[0].version == "1.1"
    assert "coerced_to_string" in [w.code for w in outcome.result.warnings]


# ---------------------------------------------------------------- compatibility with the sbom_* tables

T = Base.metadata.tables


def test_parser_limits_match_the_table_definitions():
    assert DEFAULT_LIMITS.max_reference_bytes == MAX_REFERENCE_BYTES
    columns = {"name": ("sbom_components", "name"), "version": ("sbom_components", "version"),
               "group": ("sbom_components", "group_name"), "component_type": ("sbom_components", "component_type"),
               "purl": ("sbom_components", "purl"), "cpe": ("sbom_components", "cpe"),
               "supplier": ("sbom_components", "supplier"), "publisher": ("sbom_components", "publisher"),
               "relationship_type": ("sbom_dependencies", "relationship_type"),
               "document_name": ("sbom_documents", "document_name"),
               "document_serial_number": ("sbom_documents", "document_serial_number"),
               "document_namespace": ("sbom_documents", "document_namespace"),
               "specification_version": ("sbom_documents", "specification_version")}
    for field, (table, column) in columns.items():
        assert FIELD_MAX_CHARS[field] == T[table].c[column].type.length, field


def _check(table: str, name: str) -> str:
    return next(str(c.sqltext) for c in T[table].constraints if str(c.name) == f"ck_{table}_{name}")


@pytest.mark.parametrize("name", FIXTURES)
def test_every_parsed_row_satisfies_the_table_constraints(name):
    outcome = isolated_parse(fixture_bytes(name))
    assert outcome.sbom is not None
    identity = re.compile(r"^[0-9a-f]{64}$")
    ctype = re.compile(r"^[a-z][a-z0-9-]{0,39}$")
    purl = re.compile(r"^pkg:[!-~]+$")
    rel = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
    assert "^[a-z][a-z0-9-]{0,39}$" in _check("sbom_components", "component_type_format")
    assert "^pkg:[!-~]+$" in _check("sbom_components", "purl_format")
    assert "^[a-z][a-z0-9_]{0,63}$" in _check("sbom_dependencies", "relationship_type_format")
    ordinals, refs = set(), set()
    for c in outcome.sbom.components:
        assert identity.match(c.identity_key) and c.name.strip()
        assert c.component_type is None or ctype.match(c.component_type)
        assert c.purl is None or (purl.match(c.purl) and len(c.purl) <= 2000)
        assert c.source_reference is None or (c.source_reference.strip() and len(c.source_reference.encode()) <= MAX_REFERENCE_BYTES)
        assert c.ordinal not in ordinals and (c.source_reference is None or c.source_reference not in refs)
        ordinals.add(c.ordinal)
        refs.add(c.source_reference)
    seen = set()
    for d in outcome.sbom.dependencies:
        assert rel.match(d.relationship_type) and d.resolution_status in RESOLUTION_STATUSES
        assert d.source_reference != d.target_reference
        assert len(d.source_reference.encode()) <= MAX_REFERENCE_BYTES and len(d.target_reference.encode()) <= MAX_REFERENCE_BYTES
        key = (d.source_reference, d.target_reference, d.relationship_type)
        assert key not in seen
        seen.add(key)
        resolved = {"source": d.source_reference in refs, "target": d.target_reference in refs}
        expected = {(True, True): "resolved", (True, False): "unresolved_target", (False, True): "unresolved_source",
                    (False, False): "unresolved"}[(resolved["source"], resolved["target"])]
        assert d.resolution_status == expected
    meta = outcome.sbom.metadata
    assert meta.original_format in ("cyclonedx", "spdx") and meta.serialization in ("json", "xml", "tag_value")
    assert meta.document_version is None or meta.document_version >= 1
