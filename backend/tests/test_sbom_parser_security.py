"""Hostile and malformed input (checkpoint 3A). Database-free: run with --noconftest.

Every test parses through `isolated_parse`, which forbids file, socket and
process access while the parser runs.
"""
from __future__ import annotations

import json
import time

import pytest

from app.modules.sbom.validation.limits import ABSOLUTE_MAX_DOCUMENT_BYTES, ParserLimits
from tests.sbom_parser_support import (
    ForbiddenIO, as_json, cdx_xml, codes, cyclonedx, fixture_bytes, isolated_parse, no_io, spdx, tag_value,
)

SECRET_MARKER = "TOPSECRET-VALUE-0123456789"


def _all_messages(outcome) -> str:
    return " ".join(f"{i.message} {i.path}" for i in outcome.result.errors + outcome.result.warnings)


# ---------------------------------------------------------------- limits

def test_limits_are_bounded_by_the_absolute_maximum():
    assert ParserLimits().max_document_bytes == 20 * 1024 * 1024
    assert ABSOLUTE_MAX_DOCUMENT_BYTES == 50 * 1024 * 1024
    ParserLimits(max_document_bytes=ABSOLUTE_MAX_DOCUMENT_BYTES)
    with pytest.raises(ValueError):
        ParserLimits(max_document_bytes=ABSOLUTE_MAX_DOCUMENT_BYTES + 1)
    with pytest.raises(ValueError):
        ParserLimits(max_components=0)


def test_oversized_input_is_refused_before_decoding():
    outcome = isolated_parse(b" " * 2049, limits=ParserLimits(max_document_bytes=2048))
    assert outcome.result.status == "invalid" and codes(outcome) == ["document_too_large"]


def test_deeply_nested_json_is_refused():
    deep = b'{"bomFormat":"CycloneDX","specVersion":"1.6","x":' + b"[" * 5000 + b"]" * 5000 + b"}"
    assert codes(isolated_parse(deep)) == ["too_deep"]
    moderate = b'{"bomFormat":"CycloneDX","specVersion":"1.6","x":' + b"[" * 150 + b"]" * 150 + b"}"
    assert codes(isolated_parse(moderate)) == ["too_deep"]                 # within Python's limit, beyond ours


def test_json_node_count_is_bounded_before_parsing():
    many = as_json(cyclonedx(x=[0] * 5000))
    assert codes(isolated_parse(many, limits=ParserLimits(max_nodes=1000))) == ["too_many_nodes"]


@pytest.mark.parametrize("content,code", [
    (b'{"bomFormat":"CycloneDX","bomFormat":"CycloneDX","specVersion":"1.6"}', "duplicate_key"),
    (b'{"bomFormat":"CycloneDX","specVersion":"1.6","version":NaN}', "non_finite_number"),
    (b'{"bomFormat":"CycloneDX","specVersion":"1.6","version":Infinity}', "non_finite_number"),
    (b'{"bomFormat":"CycloneDX","specVersion":"1.6","version":1e999}', "non_finite_number"),
    (b'{"bomFormat":"CycloneDX","specVersion":"1.6","version":' + b"9" * 100 + b"}", "number_too_long"),
    (b'{"bomFormat":"CycloneDX","specVersion":"1.6","name":"\\ud800"}', "invalid_unicode"),
    (b'{"bomFormat":"CycloneDX","specVersion":"1.6","name":"a\\u0000b"}', "invalid_unicode"),
])
def test_json_hardening(content, code):
    outcome = isolated_parse(content)
    assert outcome.result.status == "invalid" and codes(outcome) == [code]


def test_json_objects_are_never_deserialised_into_python_objects():
    hostile = as_json(cyclonedx(components=[{"type": "library", "bom-ref": "a", "name": "a",
                                             "__class__": "os.system", "py/object": "subprocess.Popen"}], dependencies=[]))
    outcome = isolated_parse(hostile)
    component = outcome.sbom.components[0]
    assert type(component.metadata) is dict and "__class__" not in component.metadata


# ---------------------------------------------------------------- XML

XXE = b"""<?xml version="1.0"?>
<!DOCTYPE bom [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><components><component type="library"><name>&xxe;</name></component></components></bom>"""
BILLION_LAUGHS = b"""<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><metadata><timestamp>&lol3;</timestamp></metadata></bom>"""
EXTERNAL_DTD = b"""<?xml version="1.0"?><!DOCTYPE bom SYSTEM "http://example.org/evil.dtd"><bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>"""
PARAMETER_ENTITY = b"""<?xml version="1.0"?><!DOCTYPE bom [<!ENTITY % remote SYSTEM "http://example.org/x">%remote;]><bom/>"""


@pytest.mark.parametrize("payload", [XXE, BILLION_LAUGHS, EXTERNAL_DTD, PARAMETER_ENTITY], ids=["xxe", "billion-laughs", "external-dtd", "parameter-entity"])
def test_xml_entity_and_dtd_attacks_are_refused(payload):
    outcome = isolated_parse(payload)            # would raise ForbiddenIO if anything were opened or fetched
    assert outcome.result.status == "invalid" and codes(outcome) == ["forbidden_xml_declaration"]
    assert "passwd" not in _all_messages(outcome)


def test_undeclared_entity_reference_is_malformed():
    assert codes(isolated_parse(cdx_xml("<components><component><name>&nope;</name></component></components>"))) == ["malformed_xml"]


def test_deep_and_huge_xml_are_stopped_during_parsing():
    deep = cdx_xml("<components>" + "<component><name>x</name><components>" * 80 + "</components></component>" * 80 + "</components>")
    assert codes(isolated_parse(deep)) == ["too_deep"]
    wide = cdx_xml("<properties>" + "<property name='p'>v</property>" * 2000 + "</properties>")
    assert codes(isolated_parse(wide, limits=ParserLimits(max_xml_elements=500))) == ["too_many_elements"]


@pytest.mark.parametrize("content,code", [
    (b'<?xml version="1.0" encoding="ISO-8859-1"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>', "unsupported_encoding"),
    (b"<bom xmlns='http://cyclonedx.org/schema/bom/1.6'><components><component>", "malformed_xml"),
    (b"<bom xmlns='http://cyclonedx.org/schema/bom/1.6'></bom><extra/>", "malformed_xml"),
])
def test_malformed_xml(content, code):
    assert codes(isolated_parse(content)) == [code]


# ---------------------------------------------------------------- encodings and empty input

@pytest.mark.parametrize("content,code", [
    (b"", "empty_document"),
    (b"   \n\t  ", "empty_document"),
    (b"\xff\xfe{\x00}\x00", "unsupported_encoding"),                         # UTF-16 LE with BOM
    ('{"bomFormat":"CycloneDX"}'.encode("utf-16-be"), "unsupported_encoding"),   # UTF-16 without BOM (NULs)
    (b'{"bomFormat":"CycloneDX","specVersion":"1.6","name":"\xc3\x28"}', "invalid_encoding"),
    (b"\x89PNG\r\n\x1a\n\x00\x00\x00", "unsupported_encoding"),                # binary
])
def test_encoding_and_empty_input(content, code):
    outcome = isolated_parse(content)
    assert outcome.result.status == "invalid" and codes(outcome) == [code]


def test_utf8_byte_order_mark_is_accepted():
    assert isolated_parse(b"\xef\xbb\xbf" + fixture_bytes("cyclonedx-1.4.json")).result.status == "valid"


@pytest.mark.parametrize("cut", [10, 200, 1000])
def test_truncated_documents_are_invalid_not_crashes(cut):
    for name in ("cyclonedx-1.6.json", "cyclonedx-1.6.xml", "spdx-2.3.json"):
        outcome = isolated_parse(fixture_bytes(name)[:cut])
        assert outcome.result.status in ("invalid", "unsupported") and outcome.sbom is None, name


def test_truncated_tag_value_keeps_what_is_structurally_valid_or_reports_errors():
    outcome = isolated_parse(fixture_bytes("spdx-2.3.spdx")[:900])
    assert outcome.result.status in ("valid", "valid_with_warnings", "invalid")


# ---------------------------------------------------------------- counts and sizes

def test_too_many_components_and_dependencies():
    comps = [{"type": "library", "bom-ref": f"c{i}", "name": f"c{i}"} for i in range(20)]
    assert codes(isolated_parse(as_json(cyclonedx(components=comps, dependencies=[])),
                                limits=ParserLimits(max_components=10))) == ["too_many_components"]
    deps = [{"ref": "c0", "dependsOn": [f"c{i}" for i in range(1, 20)]}]
    assert codes(isolated_parse(as_json(cyclonedx(components=comps, dependencies=deps)),
                                limits=ParserLimits(max_dependencies=5))) == ["too_many_dependencies"]


def test_extremely_long_references_are_refused():
    long_ref = "r" * 1001
    doc = cyclonedx(components=[{"type": "library", "bom-ref": long_ref, "name": "a"}], dependencies=[{"ref": "a", "dependsOn": [long_ref]}])
    outcome = isolated_parse(as_json(doc))
    assert outcome.result.status == "invalid" and "reference_too_long" in codes(outcome)
    multibyte = "é" * 600                                                  # 1200 bytes, 600 characters
    tv = tag_value(f"PackageName: a\nSPDXID: SPDXRef-{multibyte}\nPackageDownloadLocation: NOASSERTION\n")
    assert "reference_too_long" in codes(isolated_parse(tv))


def test_oversized_fields_and_metadata_are_refused():
    doc = cyclonedx(components=[{"type": "library", "bom-ref": "a", "name": "n" * 501}], dependencies=[])
    assert "field_too_long" in codes(isolated_parse(as_json(doc)))
    props = [{"name": f"p{i}", "value": "v" * 100} for i in range(400)]
    doc = cyclonedx(components=[{"type": "library", "bom-ref": "a", "name": "a", "properties": props}], dependencies=[])
    assert "metadata_too_large" in codes(isolated_parse(as_json(doc), limits=ParserLimits(max_component_metadata_bytes=10_000)))


def test_issue_lists_are_capped():
    comps = [{"type": "library", "bom-ref": "same", "name": f"c{i}"} for i in range(30)]
    outcome = isolated_parse(as_json(cyclonedx(components=comps, dependencies=[])), limits=ParserLimits(max_issues=5))
    assert len(outcome.result.errors) == 6 and outcome.result.errors[-1].code == "issues_truncated"


# ---------------------------------------------------------------- information exposure

def test_error_messages_never_echo_document_content():
    doc = cyclonedx(components=[{"type": "library", "bom-ref": "a", "name": "a", "description": SECRET_MARKER * 4000}],
                    dependencies=[])
    outcome = isolated_parse(as_json(doc))
    assert "field_too_long" in codes(outcome)
    assert SECRET_MARKER not in _all_messages(outcome)


def test_quoted_identifiers_are_short_and_printable():
    long_ref = "x" * 300 + "\x1b[31m"
    doc = cyclonedx(components=[{"type": "library", "bom-ref": "a", "name": "a"}], dependencies=[{"ref": "a", "dependsOn": [long_ref]}])
    message = next(w.message for w in isolated_parse(as_json(doc)).result.warnings if w.code == "unresolved_reference")
    assert len(message) < 200 and "\x1b" not in message


def test_the_io_guard_blocks_real_calls_and_parsing_never_trips_it():
    import socket
    import subprocess
    with no_io():
        for attempt in (lambda: open(__file__, "rb"), lambda: socket.create_connection(("127.0.0.1", 9)),
                        lambda: socket.socket().connect(("127.0.0.1", 9)), lambda: subprocess.Popen(["whoami"])):
            with pytest.raises(ForbiddenIO):
                attempt()
    for name in ("cyclonedx-1.6.json", "cyclonedx-1.6.xml", "spdx-2.3.json", "spdx-2.3.spdx"):
        assert isolated_parse(fixture_bytes(name)).sbom is not None


def test_external_references_are_never_fetched():
    doc = spdx(externalDocumentRefs=[{"externalDocumentId": "DocumentRef-x", "spdxDocument": "http://127.0.0.1:9/never",
                                      "checksum": {"algorithm": "SHA1", "checksumValue": "0" * 40}}])
    outcome = isolated_parse(as_json(doc))      # ForbiddenIO would be raised by any socket use
    assert outcome.sbom.metadata.provenance["external_document_refs"][0]["document"] == "http://127.0.0.1:9/never"


# ---------------------------------------------------------------- performance smoke

def test_a_large_document_parses_in_reasonable_time():
    comps = [{"type": "library", "bom-ref": f"pkg:npm/p{i}@1.0.{i}", "name": f"p{i}", "version": f"1.0.{i}",
              "purl": f"pkg:npm/p{i}@1.0.{i}", "hashes": [{"alg": "SHA-256", "content": "ab" * 32}],
              "licenses": [{"license": {"id": "MIT"}}]} for i in range(5000)]
    deps = [{"ref": f"pkg:npm/p{i}@1.0.{i}", "dependsOn": [f"pkg:npm/p{i + 1}@1.0.{i + 1}"]} for i in range(4999)]
    content = json.dumps(cyclonedx(components=comps, dependencies=deps)).encode()
    started = time.perf_counter()
    outcome = isolated_parse(content)
    elapsed = time.perf_counter() - started
    assert outcome.result.status == "valid" and outcome.result.component_count == 5000
    assert outcome.result.dependency_count == 4999
    assert elapsed < 20, f"{elapsed:.1f}s for {len(content)} bytes"
