"""Hardened XML loading for SBOM documents, on the standard library's expat.

The same protections as `defusedxml` (which is not installed), applied
inside the parser rather than by pattern matching:

* any DOCTYPE, entity, unparsed-entity or notation declaration aborts
  parsing (XXE, billion laughs and external DTDs are therefore impossible;
  expat 2.4+ also has its own amplification limits);
* external entity references abort parsing and parameter entities are never
  parsed, so nothing is ever opened or fetched;
* depth and element count are enforced in the start-element callback, so a
  deep or huge document stops before it is built;
* only UTF-8 is accepted (the bytes were already decoded strictly); an XML
  declaration naming another encoding is refused rather than reinterpreted.

The result is a small immutable-by-convention tree (`XmlElement`) with
namespace-split names; no ElementTree, no XPath, no XInclude, no XSLT.
"""
from __future__ import annotations

import re
from xml.parsers import expat

from app.modules.sbom.validation.errors import LimitExceeded, SbomParseError, quote
from app.modules.sbom.validation.limits import ParseDeadline, ParserLimits

_SEP = "\x1f"
_DECLARATION = re.compile(r"^\s*<\?xml\s[^>]*?\?>")
_ENCODING = re.compile(r"""\bencoding\s*=\s*(["'])([A-Za-z0-9._-]+)\1""")


class XmlElement:
    __slots__ = ("ns", "local", "attrib", "_text", "children", "line")

    def __init__(self, ns: str, local: str, attrib: dict[str, str], line: int) -> None:
        self.ns, self.local, self.attrib, self.line = ns, local, attrib, line
        self._text: list[str] | None = None
        self.children: list[XmlElement] = []

    @property
    def text(self) -> str | None:
        if not self._text:
            return None
        value = "".join(self._text).strip()
        return value or None

    def child(self, local: str) -> XmlElement | None:
        return next((c for c in self.children if c.local == local), None)

    def all(self, local: str) -> list[XmlElement]:
        return [c for c in self.children if c.local == local]


def _split(name: str) -> tuple[str, str]:
    if _SEP in name:
        ns, local = name.split(_SEP, 1)
        return ns, local
    return "", name


def _refuse(what: str):
    def handler(*_args):
        raise SbomParseError("forbidden_xml_declaration", f"{what} are not accepted in SBOM documents")
    return handler


def parse_xml(text: str, limits: ParserLimits, deadline: ParseDeadline | None = None) -> XmlElement:
    deadline = deadline if deadline is not None else ParseDeadline.unlimited()
    declaration = _DECLARATION.match(text)
    if declaration:
        enc = _ENCODING.search(declaration.group(0))
        if enc and enc.group(2).lower() not in ("utf-8", "utf8"):
            raise SbomParseError("unsupported_encoding", f"only UTF-8 is accepted (declared encoding {quote(enc.group(2)[:20])})")

    parser = expat.ParserCreate(encoding="utf-8", namespace_separator=_SEP)
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.buffer_text = True
    parser.StartDoctypeDeclHandler = _refuse("DOCTYPE declarations")
    parser.EntityDeclHandler = _refuse("entity declarations")
    parser.UnparsedEntityDeclHandler = _refuse("unparsed entity declarations")
    parser.NotationDeclHandler = _refuse("notation declarations")
    parser.ExternalEntityRefHandler = _refuse("external entity references")

    stack: list[XmlElement] = []
    root: list[XmlElement] = []
    count = 0

    def start(name: str, attrs: dict[str, str]) -> None:
        nonlocal count
        deadline.check()        # raising here aborts expat: the parse really stops
        count += 1
        if count > limits.max_xml_elements:
            raise LimitExceeded("too_many_elements", f"the XML document has more than {limits.max_xml_elements} elements")
        if len(stack) >= limits.max_xml_depth:
            raise LimitExceeded("too_deep", f"the XML document nests deeper than {limits.max_xml_depth} levels")
        ns, local = _split(name)
        attrib = {(_split(k)[1] if _split(k)[0] == "" else k): v for k, v in attrs.items()}
        element = XmlElement(ns, local, attrib, parser.CurrentLineNumber)
        if stack:
            stack[-1].children.append(element)
        else:
            root.append(element)
        stack.append(element)

    def end(_name: str) -> None:
        stack.pop()

    def chars(data: str) -> None:
        deadline.check()
        if stack:
            element = stack[-1]
            if element._text is None:
                element._text = []
            element._text.append(data)

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    try:
        parser.Parse(text.encode("utf-8"), True)
    except expat.ExpatError as exc:
        raise SbomParseError("malformed_xml",
                             f"invalid XML at line {exc.lineno}, column {exc.offset}: {expat.ErrorString(exc.code)}") from None
    except RecursionError:
        raise LimitExceeded("too_deep", f"the XML document nests deeper than {limits.max_xml_depth} levels") from None
    if not root:
        raise SbomParseError("malformed_xml", "the XML document has no root element")
    return root[0]
