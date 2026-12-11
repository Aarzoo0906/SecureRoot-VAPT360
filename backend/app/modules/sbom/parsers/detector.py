"""Content-based SBOM format detection (Phase 1, checkpoint 3A).

Only the content decides; file names and declared media types are never
consulted (the engine does not even receive them).

1. Serialization from the first significant character / lines:
   `{` -> JSON, `<` -> XML, a tag-value header containing `SPDXVersion:` ->
   SPDX tag-value. A YAML-looking SBOM is recognised only to be refused
   with a precise message (YAML is deferred, see the checkpoint report).
2. Format and version from structure, never from a single loose string:
   * JSON: `bomFormat` + `specVersion` (CycloneDX), `spdxVersion` (SPDX 2.x),
     `@context` / `@graph` naming spdx.org (SPDX 3, refused as unsupported).
     A document carrying markers of more than one format is ambiguous and
     refused.
   * XML: root element `bom` in namespace http://cyclonedx.org/schema/bom/<v>
     (CycloneDX); `rdf:RDF` (SPDX RDF/XML, refused as unsupported).
   * tag-value: the `SPDXVersion` value.

Resource use (P1-1, 2026-12-11): text that is neither JSON nor XML is
checked against the line-count limit (C-speed counting, no allocation)
before any per-line work; the tag-value header scan walks lines lazily and
stops at the first section; the YAML probe regex is linear (its leading
whitespace class can no longer run across line breaks, which made it
quadratic on blank-line-heavy input).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from app.modules.sbom.normalization.models import SbomFormat, Serialization
from app.modules.sbom.parsers.safe_json import load_json
from app.modules.sbom.parsers.safe_xml import XmlElement, parse_xml
from app.modules.sbom.validation.errors import SbomParseError, UnsupportedDocument, quote
from app.modules.sbom.validation.limits import ParseDeadline, ParserLimits, check_line_count

CYCLONEDX_NAMESPACE_PREFIX = "http://cyclonedx.org/schema/bom/"
RDF_NAMESPACE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"

_SPDX_VERSION = re.compile(r"^SPDX-(\d+\.\d+)$")
_CDX_VERSION = re.compile(r"^\d+\.\d+$")
_TV_LINE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)\s*:")
_TV_SECTION_TAGS = frozenset({"PackageName", "FileName", "SnippetSPDXID", "LicenseID", "Relationship"})
# `[^\S\n]*` (whitespace except a line feed) instead of `\s*` after `^`: with
# `\s*` every line start rescanned all following blank lines (quadratic).
# Matches the same documents: a match whose `\s*` crossed a line feed also
# matches from the start of the key's own line.
_YAML_SBOM = re.compile(r"(?m)^[^\S\n]*['\"]?(spdxVersion|bomFormat|specVersion)['\"]?\s*:\s*\S")
_YAML_PROBE_CHARS = 65536
# Exactly the boundaries of str.splitlines(), for lazy line iteration.
_LINE_BREAK = re.compile("\r\n|[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")


@dataclass(frozen=True)
class Detection:
    format: SbomFormat
    serialization: Serialization
    specification_version: str
    payload: Any          # JSON data, XmlElement root, or tag-value text


def detect(text: str, limits: ParserLimits, deadline: ParseDeadline | None = None) -> Detection:
    deadline = deadline if deadline is not None else ParseDeadline.unlimited()
    head = text.lstrip()
    first = head[:1]
    if first in ("{", "["):
        return _identify_json(load_json(text, limits, deadline))
    if first == "<":
        return _identify_xml(parse_xml(text, limits, deadline))
    check_line_count(text, limits)
    version = _tag_value_version(text, deadline)
    if version is not None:
        return Detection("spdx", "tag_value", version, text)
    if _YAML_SBOM.search(text, 0, _YAML_PROBE_CHARS):
        raise UnsupportedDocument("unsupported_serialization",
                                  "YAML SBOM documents are not supported in this release; use JSON, XML or SPDX tag-value")
    raise UnsupportedDocument("unrecognised_format",
                              "the document is not a CycloneDX (JSON or XML) or SPDX (JSON or tag-value) SBOM")


def _identify_json(data: Any) -> Detection:
    if not isinstance(data, dict):
        raise UnsupportedDocument("unrecognised_format", "the JSON document is not an object, so it is not an SBOM")
    context = data.get("@context")
    markers = {
        "cyclonedx": "bomFormat" in data,
        "spdx2": "spdxVersion" in data,
        "spdx3": ("@graph" in data or context is not None) and "spdx.org" in repr(context or "")[:2000],
    }
    found = [name for name, present in markers.items() if present]
    if len(found) > 1:
        raise SbomParseError("ambiguous_document", "the document carries markers of more than one SBOM format")
    if not found:
        raise UnsupportedDocument("unrecognised_format", "the JSON document is neither CycloneDX nor SPDX")
    kind = found[0]
    if kind == "spdx3":
        raise UnsupportedDocument("unsupported_version", "SPDX 3 (JSON-LD) documents are not supported in this release")
    if kind == "cyclonedx":
        if data.get("bomFormat") != "CycloneDX":
            raise SbomParseError("invalid_format_marker", f"bomFormat must be 'CycloneDX', found {quote(data.get('bomFormat'))}", "/bomFormat")
        version = data.get("specVersion")
        if not isinstance(version, str) or not _CDX_VERSION.match(version):
            raise SbomParseError("invalid_specification_version", "specVersion is missing or not a version such as '1.6'", "/specVersion")
        return Detection("cyclonedx", "json", version, data)
    version = data.get("spdxVersion")
    match = _SPDX_VERSION.match(version) if isinstance(version, str) else None
    if match is None:
        raise SbomParseError("invalid_specification_version", "spdxVersion must look like 'SPDX-2.3'", "/spdxVersion")
    return Detection("spdx", "json", match.group(1), data)


def _identify_xml(root: XmlElement) -> Detection:
    if root.ns.startswith(CYCLONEDX_NAMESPACE_PREFIX):
        if root.local != "bom":
            raise SbomParseError("invalid_root_element", f"a CycloneDX document's root element must be 'bom', found {quote(root.local)}")
        version = root.ns[len(CYCLONEDX_NAMESPACE_PREFIX):]
        if not _CDX_VERSION.match(version):
            raise SbomParseError("invalid_specification_version", f"unrecognised CycloneDX namespace {quote(root.ns)}")
        return Detection("cyclonedx", "xml", version, root)
    if root.ns == RDF_NAMESPACE and root.local == "RDF":
        raise UnsupportedDocument("unsupported_serialization", "SPDX RDF/XML documents are not supported in this release")
    raise UnsupportedDocument("unrecognised_format",
                              f"the XML root element {quote(root.local)} is not a CycloneDX bom (namespace {quote(root.ns or 'none')})")


def iter_lines(text: str):
    """The lines of str.splitlines(text), produced lazily (no full list)."""
    start = 0
    for match in _LINE_BREAK.finditer(text):
        yield text[start:match.start()]
        start = match.end()
    if start < len(text):
        yield text[start:]


def _tag_value_version(text: str, deadline: ParseDeadline) -> str | None:
    """The SPDXVersion of a tag-value document's header, or None if the text
    does not start like one (every significant line before the first section
    must be `Tag: value`)."""
    version = None
    seen = 0
    in_text = False
    for line in iter_lines(text):
        deadline.check()
        stripped = line.strip()
        if in_text:
            in_text = "</text>" not in stripped
            continue
        if not stripped or stripped.startswith("#"):
            continue
        match = _TV_LINE.match(line)
        if match is None:
            # A header that already named its SPDX version is tag-value; the
            # parser then reports this line. Anything else is not tag-value.
            return version
        tag = match.group(1)
        if tag in _TV_SECTION_TAGS:
            break
        if tag == "SPDXVersion":
            value = line.split(":", 1)[1].strip()
            spdx = _SPDX_VERSION.match(value)
            if spdx is None:
                raise SbomParseError("invalid_specification_version", "SPDXVersion must look like 'SPDX-2.3'", "line 1")
            version = spdx.group(1)
        if "<text>" in line and "</text>" not in line:
            in_text = True
        seen += 1
        if seen > 200:
            break
    return version
