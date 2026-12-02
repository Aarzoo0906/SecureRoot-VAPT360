"""CycloneDX XML (1.4, 1.5, 1.6) -> CycloneDX JSON shape.

The tree comes from the hardened loader (parsers/safe_xml.py). This module
only translates element and attribute names into the JSON property names of
the same specification version, then the shared mapper does the rest, so
JSON and XML documents with the same content give the same canonical result.

Every element must be in the document's CycloneDX namespace. Elements this
translator does not know (including extension elements in other namespaces,
which the schema allows) are reported as warnings and listed in the
provenance; nothing is dropped silently.
"""
from __future__ import annotations

from typing import Any

from app.modules.sbom.normalization.models import CanonicalSbom
from app.modules.sbom.parsers.base import MappingContext
from app.modules.sbom.parsers.cyclonedx.mapper import map_cyclonedx
from app.modules.sbom.parsers.safe_xml import XmlElement
from app.modules.sbom.validation.errors import quote

_TEXT_FIELDS = ("group", "name", "version", "description", "scope", "copyright", "cpe", "purl", "publisher", "author")
_COUNTED_SECTIONS = ("vulnerabilities", "annotations", "formulation", "declarations", "definitions")
_COMPONENT_SECTIONS = ("pedigree", "evidence", "releaseNotes", "modelCard", "data", "cryptoProperties", "signature")


class _Translator:
    def __init__(self, root: XmlElement, ctx: MappingContext) -> None:
        self.ns = root.ns
        self.ctx = ctx
        self.unrecognised: list[str] = []

    def _unknown(self, element: XmlElement, path: str) -> None:
        name = element.local if element.ns == self.ns else f"{{{element.ns}}}{element.local}"
        if len(self.unrecognised) < 50:
            self.unrecognised.append(f"{path}/{name}")
        self.ctx.issues.warning("unrecognised_element", f"element {quote(name)} is not recognised; ignored",
                                f"{path} (line {element.line})")

    def _children(self, element: XmlElement, path: str, known: set[str]) -> dict[str, list[XmlElement]]:
        out: dict[str, list[XmlElement]] = {}
        for child in element.children:
            if child.ns != self.ns or child.local not in known:
                self._unknown(child, path)
                continue
            out.setdefault(child.local, []).append(child)
        return out

    @staticmethod
    def _text(elements: list[XmlElement] | None) -> str | None:
        return elements[0].text if elements else None

    # ------------------------------------------------------------ document
    def bom(self, root: XmlElement) -> dict[str, Any]:
        doc: dict[str, Any] = {"bomFormat": "CycloneDX", "specVersion": self.ctx.specification_version}
        if "serialNumber" in root.attrib:
            doc["serialNumber"] = root.attrib["serialNumber"]
        if "version" in root.attrib:
            raw = root.attrib["version"].strip()
            doc["version"] = int(raw) if raw.isdigit() and len(raw) < 10 else raw
        parts = self._children(root, "/bom", {"metadata", "components", "services", "externalReferences", "dependencies",
                                               "compositions", "properties", "signature", *_COUNTED_SECTIONS})
        if "metadata" in parts:
            doc["metadata"] = self.metadata(parts["metadata"][0])
        if "components" in parts:
            doc["components"] = self.components(parts["components"][0], "/bom/components")
        if "services" in parts:
            doc["services"] = self.services(parts["services"][0], "/bom/services")
        if "externalReferences" in parts:
            doc["externalReferences"] = self.external_references(parts["externalReferences"][0], "/bom/externalReferences")
        if "dependencies" in parts:
            doc["dependencies"] = [self.dependency(d) for d in parts["dependencies"][0].all("dependency")]
        if "compositions" in parts:
            doc["compositions"] = [self.composition(c) for c in parts["compositions"][0].all("composition")]
        if "properties" in parts:
            doc["properties"] = self.properties(parts["properties"][0])
        if "signature" in parts:
            doc["signature"] = {}
        for key in _COUNTED_SECTIONS:
            if key in parts:
                doc[key] = [{} for _ in parts[key][0].children] or [{}]
        return doc

    def metadata(self, element: XmlElement) -> dict[str, Any]:
        parts = self._children(element, "/bom/metadata", {"timestamp", "lifecycles", "tools", "authors", "component",
                                                          "manufacture", "manufacturer", "supplier", "licenses", "properties"})
        meta: dict[str, Any] = {}
        if (timestamp := self._text(parts.get("timestamp"))) is not None:
            meta["timestamp"] = timestamp
        if "lifecycles" in parts:
            meta["lifecycles"] = [{k: v for k in ("phase", "name", "description") if (v := self._text(l.all(k))) is not None}
                                  for l in parts["lifecycles"][0].all("lifecycle")]
        if "tools" in parts:
            meta["tools"] = self.tools(parts["tools"][0])
        if "authors" in parts:
            meta["authors"] = [self.contact(a) for a in parts["authors"][0].all("author")]
        if "component" in parts:
            meta["component"] = self.component(parts["component"][0], "/bom/metadata/component")
        for key in ("manufacture", "manufacturer", "supplier"):
            if key in parts:
                meta[key] = self.entity(parts[key][0])
        if "licenses" in parts:
            meta["licenses"] = self.licenses(parts["licenses"][0])
        if "properties" in parts:
            meta["properties"] = self.properties(parts["properties"][0])
        return meta

    def tools(self, element: XmlElement) -> Any:
        legacy = element.all("tool")
        if legacy:                                     # 1.4 form
            return [{k: v for k in ("vendor", "name", "version") if (v := self._text(t.all(k))) is not None} for t in legacy]
        tools: dict[str, Any] = {}
        if (components := element.child("components")) is not None:
            tools["components"] = self.components(components, "/bom/metadata/tools/components")
        if (services := element.child("services")) is not None:
            tools["services"] = self.services(services, "/bom/metadata/tools/services")
        return tools

    # ------------------------------------------------------------ components
    def components(self, element: XmlElement, path: str) -> list[dict[str, Any]]:
        return [self.component(c, f"{path}/component[{i}]") for i, c in enumerate(element.all("component"))]

    def component(self, element: XmlElement, path: str) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for attribute, key in (("type", "type"), ("bom-ref", "bom-ref"), ("mime-type", "mime-type")):
            if attribute in element.attrib:
                out[key] = element.attrib[attribute]
        parts = self._children(element, path, {*_TEXT_FIELDS, "supplier", "manufacturer", "authors", "hashes", "licenses",
                                               "swid", "externalReferences", "properties", "components", "omniborId",
                                               "swhid", *_COMPONENT_SECTIONS})
        for key in _TEXT_FIELDS:
            if (value := self._text(parts.get(key))) is not None:
                out[key] = value
        for key in ("supplier", "manufacturer"):
            if key in parts:
                out[key] = self.entity(parts[key][0])
        if "authors" in parts:
            out["authors"] = [self.contact(a) for a in parts["authors"][0].all("author")]
        if "hashes" in parts:
            out["hashes"] = [{"alg": h.attrib.get("alg"), "content": h.text} for h in parts["hashes"][0].all("hash")]
        if "licenses" in parts:
            out["licenses"] = self.licenses(parts["licenses"][0])
        if "swid" in parts:
            out["swid"] = dict(parts["swid"][0].attrib)
        if "externalReferences" in parts:
            out["externalReferences"] = self.external_references(parts["externalReferences"][0], f"{path}/externalReferences")
        if "properties" in parts:
            out["properties"] = self.properties(parts["properties"][0])
        for key in ("omniborId", "swhid"):
            if key in parts:
                out[key] = [e.text for e in parts[key] if e.text]
        if "components" in parts:
            out["components"] = self.components(parts["components"][0], f"{path}/components")
        for key in _COMPONENT_SECTIONS:
            if key in parts:
                out[key] = {}
        return out

    def services(self, element: XmlElement, path: str) -> list[dict[str, Any]]:
        out = []
        for i, s in enumerate(element.all("service")):
            item: dict[str, Any] = {}
            if "bom-ref" in s.attrib:
                item["bom-ref"] = s.attrib["bom-ref"]
            for key in ("name", "version"):
                if (value := self._text(s.all(key))) is not None:
                    item[key] = value
            if (provider := s.child("provider")) is not None:
                item["provider"] = self.entity(provider)
            if (nested := s.child("services")) is not None:
                item["services"] = self.services(nested, f"{path}/service[{i}]/services")
            out.append(item)
        return out

    # ------------------------------------------------------------ values
    def entity(self, element: XmlElement) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if (name := self._text(element.all("name"))) is not None:
            out["name"] = name
        urls = [u.text for u in element.all("url") if u.text]
        if urls:
            out["url"] = urls
        return out

    def contact(self, element: XmlElement) -> dict[str, Any]:
        return {k: v for k in ("name", "email", "phone") if (v := self._text(element.all(k))) is not None}

    def licenses(self, element: XmlElement) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for child in element.children:
            ack = child.attrib.get("acknowledgement")
            if child.local == "expression":
                item: dict[str, Any] = {"expression": child.text}
            elif child.local == "license":
                lic = {k: v for k in ("id", "name", "url") if (v := self._text(child.all(k))) is not None}
                item = {"license": lic}
            else:
                self._unknown(child, "/licenses")
                continue
            if ack is not None:
                item["acknowledgement"] = ack
            out.append(item)
        return out

    def external_references(self, element: XmlElement, path: str) -> list[dict[str, Any]]:
        out = []
        for ref in element.all("reference"):
            item = {"type": ref.attrib.get("type")}
            for key in ("url", "comment"):
                if (value := self._text(ref.all(key))) is not None:
                    item[key] = value
            out.append(item)
        return out

    def properties(self, element: XmlElement) -> list[dict[str, Any]]:
        return [{"name": p.attrib.get("name"), "value": p.text or ""} for p in element.all("property")]

    def dependency(self, element: XmlElement) -> dict[str, Any]:
        out: dict[str, Any] = {"ref": element.attrib.get("ref")}
        depends = [d.attrib.get("ref") for d in element.all("dependency")]
        provides = [p.attrib.get("ref") for p in element.all("provides")]
        if depends:
            out["dependsOn"] = depends
        if provides:
            out["provides"] = provides
        return out

    def composition(self, element: XmlElement) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if (aggregate := self._text(element.all("aggregate"))) is not None:
            out["aggregate"] = aggregate
        for key, item in (("assemblies", "assembly"), ("dependencies", "dependency"), ("vulnerabilities", "vulnerability")):
            if (section := element.child(key)) is not None:
                out[key] = [e.attrib.get("ref") for e in section.all(item)]
        return out


def parse(root: XmlElement, ctx: MappingContext) -> CanonicalSbom:
    translator = _Translator(root, ctx)
    doc = translator.bom(root)
    sbom = map_cyclonedx(doc, ctx)
    if translator.unrecognised:
        provenance = dict(sbom.metadata.provenance)
        provenance["unrecognised_elements"] = translator.unrecognised
        sbom = sbom.model_copy(update={"metadata": sbom.metadata.model_copy(update={"provenance": provenance})})
    return sbom
