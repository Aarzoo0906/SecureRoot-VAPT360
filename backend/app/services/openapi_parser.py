"""Safe OpenAPI document parsing, validation, inventory extraction and
redaction (Day 23). Pure functions: no database, no filesystem, no network.

Threat model and the limits that answer it
------------------------------------------
* Hostile YAML/JSON: `yaml.SafeLoader` subclass only (no Python object
  construction), duplicate mapping keys rejected, anchors/aliases counted and
  capped during composition (alias bombs never expand), JSON duplicate keys
  rejected via `object_pairs_hook`.
* Resource exhaustion: byte cap before any parsing, textual nesting pre-check
  for JSON, iterative (non-recursive) walk that caps depth and node count on
  the *expanded* structure, caps on paths, operations and reference depth.
  RecursionError from the parsers is caught and reported as "too deep".
* SSRF / file access: every `$ref` must be a local JSON pointer (`#/...`).
  Anything else — http(s), file, relative document, bare URI — is a
  validation error; nothing is ever fetched or opened.
* Secrets: values under secret-like keys and token-shaped values in examples,
  defaults, descriptions, extensions and security schemes are replaced by
  "[REDACTED]" before the canonical document is produced; only the canonical,
  redacted document leaves this module. Detection is best effort and is
  reported as such.

Supported document versions: OpenAPI 3.0.x and 3.1.x. Swagger 2.0 and
anything else is refused with a clear error, never silently accepted.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit

import yaml

from app.workers.redaction import is_secret_key, redact_text

# ---------------------------------------------------------------- limits
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024    # 2 MiB: the largest public specs (e.g. cloud provider APIs) are ~1 MiB
MAX_DEPTH = 64                          # OpenAPI documents are rarely deeper than ~15 levels
MAX_NODES = 200_000                     # containers + scalars after expansion
MAX_PATHS = 2_000
MAX_OPERATIONS = 10_000
MAX_REF_DEPTH = 32                      # chained $ref → $ref hops
MAX_YAML_ALIASES = 200                  # alias *uses*; a billion-laughs document needs thousands
MAX_PARAMETERS_PER_OPERATION = 50
MAX_TAGS_PER_OPERATION = 10
MAX_RESPONSES_PER_OPERATION = 30
MAX_SERVERS = 20
MAX_ERRORS = 200                        # validation stops collecting after this many

REDACTED = "[REDACTED]"
HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
PATH_ITEM_KEYS = frozenset(HTTP_METHODS) | {"$ref", "summary", "description", "servers", "parameters"}
_VERSION_RE = re.compile(r"^3\.(0|1)\.\d+$")
_OPERATION_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,200}$")
_SENSITIVE_VALUE_KEYS = frozenset({"example", "examples", "default", "x-example", "x-examples", "value"})
_TOKEN_SHAPES = re.compile(r"(?i)^(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})")


class SpecificationError(ValueError):
    """Raised for documents that cannot be parsed at all (limits, syntax)."""


@dataclass
class Issue:
    path: str          # JSON-pointer-like location, e.g. "/paths/~1users/get/responses"
    message: str

    def as_dict(self) -> dict[str, str]:
        return {"path": self.path, "message": self.message}


@dataclass
class ServerInfo:
    url: str
    description: str | None
    kind: Literal["absolute", "relative", "template", "invalid"]
    origin: str | None
    # Filled in by `compare_servers`: match | mismatch | relative | unresolved | invalid
    comparison: str = "unresolved"

    def as_dict(self) -> dict[str, Any]:
        return {"url": self.url, "description": self.description, "kind": self.kind, "origin": self.origin, "comparison": self.comparison}


@dataclass
class ParsedSpecification:
    spec_version: str
    title: str | None
    canonical: dict[str, Any]
    canonical_text: str
    content_sha256: str
    submitted_sha256: str
    size_bytes: int
    source_format: Literal["json", "yaml"]
    errors: list[Issue] = field(default_factory=list)
    warnings: list[Issue] = field(default_factory=list)
    servers: list[ServerInfo] = field(default_factory=list)
    inventory: list[dict[str, Any]] = field(default_factory=list)
    path_count: int = 0
    operation_count: int = 0
    redaction_count: int = 0
    inventory_truncated: bool = False

    @property
    def is_valid(self) -> bool:
        return not self.errors

    @property
    def validation_status(self) -> str:
        return "invalid" if self.errors else ("valid_with_warnings" if self.warnings else "valid")

    def summary(self) -> dict[str, Any]:
        return {
            "status": self.validation_status, "error_count": len(self.errors), "warning_count": len(self.warnings),
            "path_count": self.path_count, "operation_count": self.operation_count, "server_count": len(self.servers),
            "redaction_count": self.redaction_count, "inventory_truncated": self.inventory_truncated,
            "servers_matching": sum(1 for s in self.servers if s.comparison == "match"),
            "servers_mismatching": sum(1 for s in self.servers if s.comparison == "mismatch"),
        }


# ---------------------------------------------------------------- loading
class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate keys and caps alias expansion."""

    alias_uses = 0

    def compose_node(self, parent, index):  # type: ignore[override]
        if self.check_event(yaml.AliasEvent):
            self.alias_uses += 1
            if self.alias_uses > MAX_YAML_ALIASES:
                raise SpecificationError(f"YAML uses more than {MAX_YAML_ALIASES} aliases; refused")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):  # type: ignore[override]
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if isinstance(key, (dict, list)):
                raise SpecificationError(f"unhashable mapping key at line {key_node.start_mark.line + 1}")
            if key in seen:
                raise SpecificationError(f"duplicate mapping key {key!r} at line {key_node.start_mark.line + 1}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise SpecificationError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _json_nesting_ok(text: str) -> bool:
    """Cheap O(n) bracket-depth check so a 2 MiB `[[[[…` never reaches the recursive parser."""
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                return False
        elif ch in "]}":
            depth -= 1
    return True


def load_document(text: str, source_format: Literal["json", "yaml"]) -> Any:
    """Parse text into Python data under the limits. Raises SpecificationError."""
    raw = text.encode("utf-8", "replace")
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise SpecificationError(f"document exceeds {MAX_DOCUMENT_BYTES} bytes")
    if not text.strip():
        raise SpecificationError("document is empty")
    if "\x00" in text:
        raise SpecificationError("document contains NUL bytes")
    try:
        if source_format == "json":
            if not _json_nesting_ok(text):
                raise SpecificationError(f"document nests deeper than {MAX_DEPTH} levels")
            try:
                data = json.loads(text, object_pairs_hook=_json_pairs)
            except json.JSONDecodeError as exc:
                raise SpecificationError(f"invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}") from None
        else:
            loader = _StrictLoader(text)
            try:
                data = loader.get_single_data()
            except yaml.YAMLError as exc:
                mark = getattr(exc, "problem_mark", None)
                where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
                raise SpecificationError(f"invalid YAML{where}: {getattr(exc, 'problem', None) or 'parse error'}") from None
            finally:
                loader.dispose()
    except RecursionError:
        raise SpecificationError(f"document nests deeper than {MAX_DEPTH} levels") from None
    _enforce_structure_limits(data)
    return data


def _enforce_structure_limits(data: Any) -> None:
    """Iterative depth/node check on the expanded structure (aliases included)."""
    nodes = 0
    stack: list[tuple[Any, int]] = [(data, 1)]
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES:
            raise SpecificationError(f"document has more than {MAX_NODES} nodes")
        if depth > MAX_DEPTH:
            raise SpecificationError(f"document nests deeper than {MAX_DEPTH} levels")
        if isinstance(node, dict):
            for k, v in node.items():
                if not isinstance(k, str):
                    raise SpecificationError(f"non-string mapping key {k!r}")
                stack.append((v, depth + 1))
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)
        elif isinstance(node, (bytes, set, tuple)) or (node is not None and not isinstance(node, (str, int, float, bool))):
            raise SpecificationError(f"unsupported value type {type(node).__name__}")


def detect_format(text: str, declared: str | None) -> Literal["json", "yaml"]:
    if declared in ("json", "yaml"):
        return declared  # type: ignore[return-value]
    return "json" if text.lstrip()[:1] in ("{", "[") else "yaml"


# ---------------------------------------------------------------- references
def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _unescape(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def resolve_pointer(document: Any, pointer: str) -> Any:
    """RFC 6901 pointer `#/a/b/0` against the in-memory document only. Raises KeyError."""
    if not pointer.startswith("#"):
        raise KeyError(pointer)
    body = pointer[1:]
    if body == "":
        return document
    if not body.startswith("/"):
        raise KeyError(pointer)
    node = document
    for raw in body[1:].split("/"):
        token = _unescape(raw)
        if isinstance(node, dict):
            if token not in node:
                raise KeyError(pointer)
            node = node[token]
        elif isinstance(node, list):
            if not token.isdigit() or int(token) >= len(node):
                raise KeyError(pointer)
            node = node[int(token)]
        else:
            raise KeyError(pointer)
    return node


def _collect_refs(document: Any) -> list[tuple[str, Any]]:
    """Every ($ref location pointer, value) pair, found iteratively."""
    found: list[tuple[str, Any]] = []
    stack: list[tuple[Any, str]] = [(document, "")]
    while stack:
        node, where = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                here = f"{where}/{_escape(k)}"
                if k == "$ref":
                    found.append((here, v))
                else:
                    stack.append((v, here))
        elif isinstance(node, list):
            stack.extend((v, f"{where}/{i}") for i, v in enumerate(node))
    return found


def check_references(document: Any, errors: list[Issue], warnings: list[Issue]) -> None:
    """Local pointers only; targets must exist; chains are depth-limited; cycles are warnings."""
    refs = _collect_refs(document)
    for where, value in refs:
        if not isinstance(value, str):
            errors.append(Issue(where, "$ref must be a string"))
            continue
        if not value.startswith("#"):
            # http(s)://, file:, relative files, urn: — none is ever dereferenced.
            errors.append(Issue(where, "external or non-local $ref is not permitted; only '#/...' references inside this document are resolved"))
            continue
        try:
            resolve_pointer(document, value)
        except KeyError:
            errors.append(Issue(where, f"$ref target '{value}' does not exist in this document"))
    # Chain / cycle detection over resolvable local refs.
    local = [(w, v) for w, v in refs if isinstance(v, str) and v.startswith("#")]
    for where, value in local:
        seen: list[str] = []
        current: Any = value
        depth = 0
        while isinstance(current, str) and current.startswith("#"):
            if current in seen:
                warnings.append(Issue(where, f"$ref cycle through '{current}' (left unresolved)"))
                break
            seen.append(current)
            depth += 1
            if depth > MAX_REF_DEPTH:
                errors.append(Issue(where, f"$ref chain deeper than {MAX_REF_DEPTH}"))
                break
            try:
                target = resolve_pointer(document, current)
            except KeyError:
                break  # already reported
            current = target.get("$ref") if isinstance(target, dict) else None


# ---------------------------------------------------------------- validation
def _is_obj(x: Any) -> bool:
    return isinstance(x, dict)


def validate_structure(doc: Any, errors: list[Issue], warnings: list[Issue]) -> tuple[str, str | None]:
    """OpenAPI 3.0.x / 3.1.x structural validation. Returns (version, title)."""
    if not _is_obj(doc):
        errors.append(Issue("", "document root must be an object"))
        return "", None
    if "swagger" in doc and "openapi" not in doc:
        errors.append(Issue("/swagger", f"Swagger {doc.get('swagger')!r} documents are not supported; convert to OpenAPI 3.0.x or 3.1.x"))
        return "", None
    version = doc.get("openapi")
    if not isinstance(version, str) or not _VERSION_RE.match(version):
        errors.append(Issue("/openapi", "openapi must be a version string matching 3.0.x or 3.1.x"))
        version = ""
    minor = 1 if version.startswith("3.1") else 0

    info = doc.get("info")
    title: str | None = None
    if not _is_obj(info):
        errors.append(Issue("/info", "info object is required"))
    else:
        if not isinstance(info.get("title"), str) or not info["title"].strip():
            errors.append(Issue("/info/title", "info.title is required"))
        else:
            title = " ".join(info["title"].split())[:300]
        if not isinstance(info.get("version"), str):
            errors.append(Issue("/info/version", "info.version is required and must be a string"))

    paths = doc.get("paths")
    if paths is None:
        if minor == 1 and ("webhooks" in doc or "components" in doc):
            warnings.append(Issue("/paths", "no paths object; document describes only webhooks/components"))
        else:
            errors.append(Issue("/paths", "paths object is required"))
    elif not _is_obj(paths):
        errors.append(Issue("/paths", "paths must be an object"))
    else:
        _validate_paths(paths, minor, errors, warnings)

    servers = doc.get("servers")
    if servers is not None:
        if not isinstance(servers, list):
            errors.append(Issue("/servers", "servers must be an array"))
        elif len(servers) > MAX_SERVERS:
            errors.append(Issue("/servers", f"more than {MAX_SERVERS} servers declared"))
        else:
            for i, s in enumerate(servers):
                if not _is_obj(s) or not isinstance(s.get("url"), str):
                    errors.append(Issue(f"/servers/{i}", "server object requires a string url"))

    components = doc.get("components")
    if components is not None:
        if not _is_obj(components):
            errors.append(Issue("/components", "components must be an object"))
        else:
            for name, group in components.items():
                if not name.startswith("x-") and not _is_obj(group):
                    errors.append(Issue(f"/components/{_escape(name)}", "component group must be an object"))
    security = doc.get("security")
    if security is not None and not isinstance(security, list):
        errors.append(Issue("/security", "security must be an array of requirement objects"))
    return version, title


def _normalise_template(path: str) -> str:
    return re.sub(r"\{[^}]*\}", "{}", path)


def _validate_paths(paths: dict[str, Any], minor: int, errors: list[Issue], warnings: list[Issue]) -> None:
    if len(paths) > MAX_PATHS:
        errors.append(Issue("/paths", f"more than {MAX_PATHS} paths"))
        return
    seen_templates: dict[str, str] = {}
    operation_ids: dict[str, str] = {}
    operations = 0
    for path, item in paths.items():
        where = f"/paths/{_escape(path)}"
        if path.startswith("x-"):
            continue
        if not path.startswith("/"):
            errors.append(Issue(where, "path must begin with '/'"))
            continue
        if any(c.isspace() for c in path) or len(path) > 500:
            errors.append(Issue(where, "path contains whitespace or is longer than 500 characters"))
            continue
        template = _normalise_template(path)
        if template in seen_templates and seen_templates[template] != path:
            errors.append(Issue(where, f"path is ambiguous with '{seen_templates[template]}' (same template shape)"))
        seen_templates.setdefault(template, path)
        if not _is_obj(item):
            errors.append(Issue(where, "path item must be an object"))
            continue
        for key, value in item.items():
            if key.startswith("x-"):
                continue
            if key not in PATH_ITEM_KEYS:
                errors.append(Issue(f"{where}/{_escape(key)}", f"'{key}' is not a valid path item field or HTTP method"))
                continue
            if key in HTTP_METHODS:
                operations += 1
                if operations > MAX_OPERATIONS:
                    errors.append(Issue("/paths", f"more than {MAX_OPERATIONS} operations"))
                    return
                _validate_operation(value, f"{where}/{key}", minor, operation_ids, errors, warnings)
        if len(errors) >= MAX_ERRORS:
            errors.append(Issue("/paths", f"validation stopped after {MAX_ERRORS} errors"))
            return


def _validate_operation(op: Any, where: str, minor: int, operation_ids: dict[str, str], errors: list[Issue], warnings: list[Issue]) -> None:
    if not _is_obj(op):
        errors.append(Issue(where, "operation must be an object"))
        return
    oid = op.get("operationId")
    if oid is not None:
        if not isinstance(oid, str) or not _OPERATION_ID_RE.match(oid):
            errors.append(Issue(f"{where}/operationId", "operationId must be a short identifier string"))
        elif oid in operation_ids:
            errors.append(Issue(f"{where}/operationId", f"duplicate operationId '{oid}' (also at {operation_ids[oid]})"))
        else:
            operation_ids[oid] = where
    responses = op.get("responses")
    if responses is None:
        (warnings if minor == 1 else errors).append(Issue(f"{where}/responses", "responses object is required" if minor == 0 else "no responses declared"))
    elif not _is_obj(responses):
        errors.append(Issue(f"{where}/responses", "responses must be an object"))
    else:
        for code in responses:
            if not (code == "default" or re.fullmatch(r"[1-5](\d\d|XX)", str(code)) or str(code).startswith("x-")):
                errors.append(Issue(f"{where}/responses/{_escape(str(code))}", "response key must be an HTTP status code, a range like 2XX, or 'default'"))
    params = op.get("parameters")
    if params is not None:
        if not isinstance(params, list):
            errors.append(Issue(f"{where}/parameters", "parameters must be an array"))
        else:
            for i, p in enumerate(params):
                if not _is_obj(p):
                    errors.append(Issue(f"{where}/parameters/{i}", "parameter must be an object"))
                elif "$ref" not in p and (not isinstance(p.get("name"), str) or p.get("in") not in ("query", "header", "path", "cookie")):
                    errors.append(Issue(f"{where}/parameters/{i}", "parameter requires a name and in ∈ {query, header, path, cookie}"))
    for key in ("tags",):
        if key in op and not isinstance(op[key], list):
            errors.append(Issue(f"{where}/{key}", f"{key} must be an array"))
    if "security" in op and not isinstance(op["security"], list):
        errors.append(Issue(f"{where}/security", "security must be an array"))
    if "requestBody" in op and not _is_obj(op["requestBody"]):
        errors.append(Issue(f"{where}/requestBody", "requestBody must be an object"))
    if "deprecated" in op and not isinstance(op["deprecated"], bool):
        errors.append(Issue(f"{where}/deprecated", "deprecated must be a boolean"))


# ---------------------------------------------------------------- servers
def _origin(url: str) -> str | None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    host = parts.hostname.lower()
    default = 443 if parts.scheme == "https" else 80
    port = parts.port or default
    if port == default:
        return f"{parts.scheme}://{host}"
    return f"{parts.scheme}://{host}:{port}"


def extract_servers(doc: dict[str, Any]) -> list[ServerInfo]:
    out: list[ServerInfo] = []
    for s in doc.get("servers") or []:
        if not _is_obj(s) or not isinstance(s.get("url"), str):
            continue
        url = s["url"].strip()[:500]
        desc = redact_text(" ".join(str(s.get("description") or "").split()))
        desc = desc[:300] if desc else None
        variables = s.get("variables") if _is_obj(s.get("variables")) else {}
        substituted = url
        unresolved = False
        for name in re.findall(r"\{([^}]+)\}", url):
            var = variables.get(name) if isinstance(variables, dict) else None
            default = var.get("default") if _is_obj(var) else None
            if isinstance(default, (str, int)):
                substituted = substituted.replace("{" + name + "}", str(default))
            else:
                unresolved = True
        if unresolved:
            out.append(ServerInfo(url, desc, "template", None))
        elif "://" in substituted:
            origin = _origin(substituted)
            out.append(ServerInfo(url, desc, "absolute" if origin else "invalid", origin))
        elif substituted.startswith("/") or substituted == "":
            out.append(ServerInfo(url, desc, "relative", None))
        else:
            out.append(ServerInfo(url, desc, "invalid", None))
    return out


def compare_servers(servers: list[ServerInfo], asset_target: str) -> list[ServerInfo]:
    """Informational only: label each declared server against the asset's origin.
    Never changes assets, scope or targets."""
    asset_origin = _origin(asset_target)
    for s in servers:
        if s.kind == "absolute":
            s.comparison = "match" if asset_origin and s.origin == asset_origin else "mismatch"
        elif s.kind == "relative":
            s.comparison = "relative"      # resolves against the asset's own URL by OpenAPI rules
        elif s.kind == "template":
            s.comparison = "unresolved"
        else:
            s.comparison = "invalid"
    return servers


# ---------------------------------------------------------------- inventory
def _security_state(op: dict[str, Any], root_has_security: bool) -> str:
    if "security" in op:
        return "declared" if isinstance(op["security"], list) and len(op["security"]) > 0 else "none"
    return "inherited" if root_has_security else "undeclared"


def extract_inventory(doc: dict[str, Any]) -> tuple[list[dict[str, Any]], int, int]:
    """Endpoint rows: documentation only. Examples and bodies are never copied."""
    paths = doc.get("paths") if _is_obj(doc.get("paths")) else {}
    root_security = isinstance(doc.get("security"), list) and len(doc["security"]) > 0
    rows: list[dict[str, Any]] = []
    path_count = 0
    for path, item in paths.items():
        if not isinstance(path, str) or path.startswith("x-") or not _is_obj(item):
            continue
        path_count += 1
        shared_params = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        for method in HTTP_METHODS:
            op = item.get(method)
            if not _is_obj(op):
                continue
            params = []
            for p in list(shared_params) + (op.get("parameters") if isinstance(op.get("parameters"), list) else []):
                if not _is_obj(p):
                    continue
                if "$ref" in p and isinstance(p["$ref"], str):
                    params.append({"ref": p["$ref"][:200]})
                else:
                    params.append({"name": str(p.get("name", ""))[:100], "in": str(p.get("in", ""))[:10], "required": bool(p.get("required", False))})
                if len(params) >= MAX_PARAMETERS_PER_OPERATION:
                    break
            responses = op.get("responses") if _is_obj(op.get("responses")) else {}
            tags = [str(t)[:50] for t in op.get("tags", []) if isinstance(t, (str, int))][:MAX_TAGS_PER_OPERATION] if isinstance(op.get("tags"), list) else []
            summary = redact_text(" ".join(str(op.get("summary") or "").split()))
            rows.append({
                "path": path[:500], "method": method.upper(),
                "operation_id": str(op["operationId"])[:200] if isinstance(op.get("operationId"), str) else None,
                "summary": summary[:200] if summary else None,
                "tags": tags, "parameters": params, "parameter_count": len(params),
                "request_body": _is_obj(op.get("requestBody")),
                "responses": sorted(str(c) for c in list(responses)[:MAX_RESPONSES_PER_OPERATION]),
                "security": _security_state(op, root_security),
                "deprecated": op.get("deprecated") is True,
            })
    return rows, path_count, len(rows)


# ---------------------------------------------------------------- redaction
def _looks_secret(value: str) -> bool:
    if _TOKEN_SHAPES.match(value.strip()):
        return True
    return (redact_text(value) or "") != value


def redact_document(doc: Any) -> tuple[Any, int]:
    """Return a deep copy with sensitive scalars replaced. Best effort:
    key-based (secret-like keys anywhere; example/default/value holders) and
    shape-based (token-like strings, redaction patterns in any string)."""
    count = 0

    def visit(node: Any, under_sensitive: bool, key: str | None) -> Any:
        nonlocal count
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                if k == "$ref":
                    out[k] = v
                    continue
                secret_key = is_secret_key(k) or k.lower() in ("authorization", "x-api-key", "cookie", "set-cookie")
                if secret_key and isinstance(v, (str, int, float)) and str(v).strip():
                    # Only values are redacted; structural keys such as securitySchemes names stay.
                    out[k] = REDACTED
                    count += 1
                    continue
                out[k] = visit(v, under_sensitive or k in _SENSITIVE_VALUE_KEYS or secret_key, k)
            return out
        if isinstance(node, list):
            return [visit(v, under_sensitive, key) for v in node]
        if isinstance(node, str):
            if under_sensitive and key not in ("description", "summary", "type", "format", "in", "name", "scheme", "bearerFormat"):
                if len(node) >= 8 and _looks_secret(node):
                    count += 1
                    return REDACTED
            if key in ("description", "summary", "title") or not under_sensitive:
                red = redact_text(node)
                if red is not None and red != node:
                    count += 1
                    return red
            return node
        return node

    return visit(doc, False, None), count


# ---------------------------------------------------------------- entry point
def parse_specification(text: str, *, source_format: str | None, asset_target: str) -> ParsedSpecification:
    """Full pipeline. Raises SpecificationError only for unparseable input;
    structural problems are returned as `errors` so the caller can show them."""
    fmt = detect_format(text, source_format)
    submitted_sha = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    data = load_document(text, fmt)
    errors: list[Issue] = []
    warnings: list[Issue] = []
    version, title = validate_structure(data, errors, warnings)
    if _is_obj(data):
        check_references(data, errors, warnings)
    redacted, redactions = redact_document(data) if _is_obj(data) else (data, 0)
    canonical_text = json.dumps(redacted, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    canonical = redacted if _is_obj(redacted) else {}
    servers = compare_servers(extract_servers(canonical), asset_target) if _is_obj(redacted) else []
    inventory, path_count, op_count = extract_inventory(canonical) if _is_obj(redacted) and not errors else ([], 0, 0)
    if not servers and _is_obj(redacted) and not errors:
        warnings.append(Issue("/servers", "no servers declared; OpenAPI treats this as the relative server '/', i.e. the asset's own URL"))
    return ParsedSpecification(
        spec_version=version, title=title, canonical=canonical, canonical_text=canonical_text,
        content_sha256=hashlib.sha256(canonical_text.encode("utf-8")).hexdigest(), submitted_sha256=submitted_sha,
        size_bytes=len(text.encode("utf-8", "replace")), source_format=fmt, errors=errors[:MAX_ERRORS], warnings=warnings[:MAX_ERRORS],
        servers=servers, inventory=inventory, path_count=path_count, operation_count=op_count, redaction_count=redactions,
    )
