"""Day 23: safe OpenAPI parsing, validation, references, inventory, servers,
redaction and limits. Pure tests — no database, no network, no files."""
import json
import socket

import pytest

from app.services import openapi_parser as p
from app.services.openapi_parser import SpecificationError, parse_specification

TARGET = "https://api.example.com/v2"


def minimal(**over):
    doc = {"openapi": "3.0.3", "info": {"title": "Pets", "version": "1.0"},
           "servers": [{"url": "https://api.example.com/v2"}],
           "paths": {"/pets": {"get": {"operationId": "listPets", "responses": {"200": {"description": "ok"}}}}}}
    doc.update(over)
    return doc


def parse(doc, fmt="json", target=TARGET):
    text = json.dumps(doc) if fmt == "json" else doc
    return parse_specification(text, source_format=fmt, asset_target=target)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Any attempt to open a socket during parsing is a test failure."""
    def boom(*a, **k):
        raise AssertionError("network access attempted during specification parsing")
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)


# ----------------------------------------------------------------- loading
def test_valid_json_and_yaml_parse_to_the_same_canonical_document():
    r_json = parse(minimal())
    r_yaml = parse("openapi: 3.0.3\ninfo: {title: Pets, version: '1.0'}\nservers: [{url: https://api.example.com/v2}]\n"
                   "paths:\n  /pets:\n    get:\n      operationId: listPets\n      responses: {'200': {description: ok}}\n", fmt="yaml")
    assert r_json.is_valid and r_yaml.is_valid
    assert r_json.content_sha256 == r_yaml.content_sha256
    assert r_json.source_format == "json" and r_yaml.source_format == "yaml"
    assert r_json.submitted_sha256 != r_yaml.submitted_sha256


def test_format_detection_without_declaration():
    assert parse_specification(json.dumps(minimal()), source_format=None, asset_target=TARGET).source_format == "json"
    assert parse_specification("openapi: 3.0.3\ninfo: {title: t, version: v}\npaths: {}\n", source_format=None, asset_target=TARGET).source_format == "yaml"


@pytest.mark.parametrize("text,fmt,fragment", [
    ('{"openapi": 1', "json", "invalid JSON"),
    ("openapi: [unclosed", "yaml", "invalid YAML"),
    ("", "json", "empty"),
    ("   \n", "yaml", "empty"),
    ('{"a": 1, "a": 2}', "json", "duplicate JSON key"),
    ("a: 1\na: 2\n", "yaml", "duplicate mapping key"),
    ("a: !!python/object/apply:os.system ['echo x']\n", "yaml", "invalid YAML"),
    ("\x00", "json", "NUL"),
])
def test_unparseable_input_is_refused(text, fmt, fragment):
    with pytest.raises(SpecificationError) as exc:
        parse_specification(text, source_format=fmt, asset_target=TARGET)
    assert fragment in str(exc.value)


def test_oversized_document_refused_before_parsing():
    big = '{"openapi":"3.0.3","pad":"' + "x" * (p.MAX_DOCUMENT_BYTES + 10) + '"}'
    with pytest.raises(SpecificationError, match="exceeds"):
        parse_specification(big, source_format="json", asset_target=TARGET)


def test_excessive_nesting_refused_for_json_and_yaml():
    deep_json = "[" * (p.MAX_DEPTH + 5) + "]" * (p.MAX_DEPTH + 5)
    with pytest.raises(SpecificationError, match="deeper"):
        parse_specification(deep_json, source_format="json", asset_target=TARGET)
    deep_yaml = "".join("  " * i + "k:\n" for i in range(p.MAX_DEPTH + 5)) + "  " * (p.MAX_DEPTH + 5) + "v"
    with pytest.raises(SpecificationError, match="deeper"):
        parse_specification(deep_yaml, source_format="yaml", asset_target=TARGET)


def test_excessive_node_count_refused(monkeypatch):
    monkeypatch.setattr(p, "MAX_NODES", 50)
    doc = minimal(components={"schemas": {f"S{i}": {"type": "string"} for i in range(40)}})
    with pytest.raises(SpecificationError, match="nodes"):
        parse(doc)


def test_yaml_alias_bomb_is_refused_during_composition(monkeypatch):
    monkeypatch.setattr(p, "MAX_YAML_ALIASES", 8)
    bomb = "a: &a [x, x]\nb: &b [*a, *a, *a]\nc: &c [*b, *b, *b]\nd: [*c, *c, *c]\n"
    with pytest.raises(SpecificationError, match="aliases"):
        parse_specification(bomb, source_format="yaml", asset_target=TARGET)


def test_moderate_yaml_anchors_are_expanded_and_counted_as_nodes():
    text = "openapi: 3.0.3\ninfo: {title: t, version: v}\nx-base: &b {description: shared}\npaths:\n  /a:\n    get: {responses: {'200': *b}}\n"
    r = parse_specification(text, source_format="yaml", asset_target=TARGET)
    assert r.is_valid and r.canonical["paths"]["/a"]["get"]["responses"]["200"] == {"description": "shared"}


# ----------------------------------------------------------------- structure
@pytest.mark.parametrize("over,path,fragment", [
    ({"openapi": "2.0"}, "/openapi", "3.0.x or 3.1.x"),
    ({"openapi": "4.0.0"}, "/openapi", "3.0.x or 3.1.x"),
    ({"info": {"version": "1"}}, "/info/title", "required"),
    ({"paths": "nope"}, "/paths", "must be an object"),
    ({"paths": {"pets": {}}}, "/paths/pets", "begin with '/'"),
    ({"paths": {"/pets": {"fetch": {}}}}, "/paths/~1pets/fetch", "not a valid path item field or HTTP method"),
    ({"paths": {"/pets": {"get": {}}}}, "/paths/~1pets/get/responses", "required"),
    ({"paths": {"/pets": {"get": {"responses": {"ok": {}}}}}}, "/paths/~1pets/get/responses/ok", "status code"),
    ({"paths": {"/pets": {"get": {"operationId": "a", "responses": {"200": {}}}}, "/dogs": {"get": {"operationId": "a", "responses": {"200": {}}}}}}, "/paths/~1dogs/get/operationId", "duplicate operationId"),
    ({"paths": {"/pets/{id}": {"get": {"responses": {"200": {}}}}, "/pets/{petId}": {"get": {"responses": {"200": {}}}}}}, "/paths/~1pets~1{petId}", "ambiguous"),
    ({"servers": [{"description": "no url"}]}, "/servers/0", "string url"),
    ({"paths": {"/pets": {"get": {"responses": {"200": {}}, "parameters": [{"name": "x", "in": "body"}]}}}}, "/paths/~1pets/get/parameters/0", "in ∈"),
])
def test_structural_errors_have_locations(over, path, fragment):
    r = parse(minimal(**over))
    assert not r.is_valid
    assert any(e.path == path and fragment in e.message for e in r.errors), [e.as_dict() for e in r.errors]


def test_swagger_2_is_refused_explicitly():
    r = parse_specification("swagger: '2.0'\ninfo: {title: t, version: v}\npaths: {}\n", source_format="yaml", asset_target=TARGET)
    assert not r.is_valid and "Swagger" in r.errors[0].message


def test_openapi_31_without_paths_is_a_warning_only_with_components():
    r = parse({"openapi": "3.1.0", "info": {"title": "t", "version": "v"}, "components": {"schemas": {}}})
    assert r.is_valid and any("webhooks/components" in w.message for w in r.warnings)
    r2 = parse({"openapi": "3.1.0", "info": {"title": "t", "version": "v"}})
    assert not r2.is_valid


def test_openapi_31_missing_responses_is_a_warning_not_an_error():
    r = parse({"openapi": "3.1.0", "info": {"title": "t", "version": "v"}, "paths": {"/a": {"get": {}}}})
    assert r.is_valid and any(w.path.endswith("/responses") for w in r.warnings)


def test_too_many_paths_and_operations(monkeypatch):
    monkeypatch.setattr(p, "MAX_PATHS", 3)
    r = parse(minimal(paths={f"/p{i}": {"get": {"responses": {"200": {}}}} for i in range(4)}))
    assert any("more than 3 paths" in e.message for e in r.errors)
    monkeypatch.setattr(p, "MAX_PATHS", 2000)
    monkeypatch.setattr(p, "MAX_OPERATIONS", 2)
    r = parse(minimal(paths={"/a": {m: {"responses": {"200": {}}} for m in ("get", "post", "put")}}))
    assert any("more than 2 operations" in e.message for e in r.errors)


# ----------------------------------------------------------------- references
def test_local_references_resolve_and_inventory_follows_them():
    doc = minimal(paths={"/pets/{id}": {"parameters": [{"$ref": "#/components/parameters/Id"}], "get": {"responses": {"200": {"$ref": "#/components/responses/Ok"}}}}},
                  components={"parameters": {"Id": {"name": "id", "in": "path", "required": True}}, "responses": {"Ok": {"description": "ok"}}})
    r = parse(doc)
    assert r.is_valid and r.inventory[0]["parameters"] == [{"ref": "#/components/parameters/Id"}]


def test_missing_local_reference_is_an_error():
    r = parse(minimal(paths={"/a": {"get": {"responses": {"200": {"$ref": "#/components/responses/Nope"}}}}}))
    assert any("does not exist" in e.message and e.path == "/paths/~1a/get/responses/200/$ref" for e in r.errors)


def test_pointer_escaping_round_trip():
    doc = minimal(components={"schemas": {"a/b~c": {"type": "string"}}}, paths={"/a": {"get": {"responses": {"200": {"description": "x", "x-s": {"$ref": "#/components/schemas/a~1b~0c"}}}}}})
    assert parse(doc).is_valid


def test_reference_cycles_are_reported_as_warnings_and_not_followed():
    doc = minimal(components={"schemas": {"A": {"$ref": "#/components/schemas/B"}, "B": {"$ref": "#/components/schemas/A"}}})
    r = parse(doc)
    assert r.is_valid and any("cycle" in w.message for w in r.warnings)


def test_reference_chain_depth_limit(monkeypatch):
    monkeypatch.setattr(p, "MAX_REF_DEPTH", 3)
    chain = {f"S{i}": {"$ref": f"#/components/schemas/S{i + 1}"} for i in range(6)}
    chain["S6"] = {"type": "string"}
    r = parse(minimal(components={"schemas": chain}))
    assert any("deeper than 3" in e.message for e in r.errors)


@pytest.mark.parametrize("ref", [
    "https://example.com/schema.json", "http://127.0.0.1/x", "file:///etc/passwd", "../other.yaml", "other.json#/components/schemas/X",
    "urn:uuid:1234", "ftp://x/y", "//evil.example/x", "#components/schemas/X", "",
])
def test_external_or_malformed_references_are_rejected_without_any_fetch(ref):
    r = parse(minimal(components={"schemas": {"X": {"$ref": ref}}}))
    assert not r.is_valid
    assert any(e.path == "/components/schemas/X/$ref" for e in r.errors)
    # the no_network fixture would have raised if anything had been opened


# ----------------------------------------------------------------- servers
def test_server_classification_and_comparison_is_informational():
    doc = minimal(servers=[{"url": "https://api.example.com/v2"}, {"url": "https://API.EXAMPLE.COM:443/other"}, {"url": "http://api.example.com"},
                           {"url": "https://other.example.org"}, {"url": "/v2"}, {"url": "https://{env}.example.com", "variables": {"env": {"default": "api"}}},
                           {"url": "https://{region}.example.com"}, {"url": "mailto:x"}])
    r = parse(doc)
    kinds = [(s.kind, s.comparison) for s in r.servers]
    assert kinds == [("absolute", "match"), ("absolute", "match"), ("absolute", "mismatch"), ("absolute", "mismatch"), ("relative", "relative"),
                     ("absolute", "match"), ("template", "unresolved"), ("invalid", "invalid")]
    assert r.summary()["servers_matching"] == 3 and r.summary()["servers_mismatching"] == 2
    # Nothing about the asset is in the result besides the comparison labels.
    assert "asset" not in json.dumps([s.as_dict() for s in r.servers])


def test_missing_servers_produces_a_warning_not_an_error():
    r = parse(minimal(servers=None) if False else {k: v for k, v in minimal().items() if k != "servers"})
    assert r.is_valid and any(w.path == "/servers" for w in r.warnings) and r.servers == []


def test_server_descriptions_are_redacted():
    r = parse(minimal(servers=[{"url": "https://api.example.com", "description": "use token=abcdef123456 to call"}]))
    assert "abcdef" not in (r.servers[0].description or "")


# ----------------------------------------------------------------- inventory
def test_inventory_rows_and_security_states():
    doc = minimal(security=[{"k": []}], paths={
        "/a": {"get": {"operationId": "ga", "summary": "A", "tags": ["t1", "t2"], "parameters": [{"name": "q", "in": "query"}], "responses": {"200": {}, "404": {}}}},
        "/b": {"post": {"security": [], "requestBody": {"content": {}}, "responses": {"201": {}}}},
        "/c": {"put": {"security": [{"k": []}], "deprecated": True, "responses": {"200": {}}}},
    })
    r = parse(doc)
    by = {(i["method"], i["path"]): i for i in r.inventory}
    assert r.path_count == 3 and r.operation_count == 3
    assert by[("GET", "/a")]["security"] == "inherited" and by[("GET", "/a")]["responses"] == ["200", "404"] and by[("GET", "/a")]["tags"] == ["t1", "t2"]
    assert by[("POST", "/b")]["security"] == "none" and by[("POST", "/b")]["request_body"] is True
    assert by[("PUT", "/c")]["security"] == "declared" and by[("PUT", "/c")]["deprecated"] is True
    r2 = parse(minimal(paths={"/a": {"get": {"responses": {"200": {}}}}}))
    assert r2.inventory[0]["security"] == "undeclared"


def test_inventory_never_contains_examples_or_bodies():
    doc = minimal(paths={"/a": {"post": {"requestBody": {"content": {"application/json": {"example": {"password": "hunter2hunter2"}}}}, "responses": {"200": {"content": {"application/json": {"example": "secret-token-value-12345"}}}}}}})
    r = parse(doc)
    dumped = json.dumps(r.inventory)
    assert "hunter2" not in dumped and "secret-token" not in dumped and "content" not in dumped


# ----------------------------------------------------------------- redaction
def test_secret_like_values_are_redacted_in_the_canonical_document():
    doc = minimal(components={"securitySchemes": {"k": {"type": "apiKey", "in": "header", "name": "X-API-Key", "x-api-key": "AKIAABCDEFGHIJKLMNOP"}},
                              "schemas": {"S": {"properties": {"token": {"type": "string", "example": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc"},
                                                               "note": {"type": "string", "example": "hello world"},
                                                               "pw": {"type": "string", "default": "password=SuperSecret123"}}}}},
                  info={"title": "T", "version": "1", "description": "Authorization: Bearer abcdefghijklmnop"})
    r = parse(doc)
    text = r.canonical_text
    assert "AKIAABCDEFGHIJKLMNOP" not in text and "eyJhbGci" not in text and "SuperSecret123" not in text and "abcdefghijklmnop" not in text
    assert r.canonical["components"]["schemas"]["S"]["properties"]["note"]["example"] == "hello world"
    assert r.canonical["components"]["securitySchemes"]["k"]["name"] == "X-API-Key"   # structural field kept
    assert r.redaction_count >= 4
    assert r.summary()["redaction_count"] == r.redaction_count


def test_redaction_is_best_effort_and_documented():
    # A plain high-entropy string in a free field is not recognised: the limits of pattern matching are part of the contract.
    r = parse(minimal(info={"title": "T", "version": "1", "x-note": "ZmFrZS1zZWNyZXQtbm90LW1hdGNoZWQ"}))
    assert r.canonical["info"]["x-note"] == "ZmFrZS1zZWNyZXQtbm90LW1hdGNoZWQ"


def test_canonical_text_is_deterministic():
    a = parse(minimal()); b = parse({**minimal(), "paths": minimal()["paths"]})
    assert a.canonical_text == b.canonical_text and a.content_sha256 == b.content_sha256
