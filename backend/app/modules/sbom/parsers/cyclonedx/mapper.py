"""CycloneDX (1.4, 1.5, 1.6) document -> canonical SBOM.

Input is a CycloneDX document in its JSON shape: parsed JSON as is, or the
JSON-shaped dict produced from XML by cyclonedx/xml_parser.py. Both
serializations therefore share every mapping rule.

Imported: BOM metadata (serial number, version, timestamp, authors, tools,
supplier, manufacturer, licences, lifecycles, properties), metadata.component
(as the primary component), components (nested ones in pre-order, with their
parent recorded in metadata), identifiers (bom-ref, purl, CPE, SWID, OmniBOR,
SWHID), licences, hashes, external references, properties, dependencies
(dependsOn, provides) and compositions.

Recorded but not imported (warning + counts in provenance): services as
components, vulnerabilities, annotations, formulation, declarations,
definitions, and component pedigree / evidence / release notes / model card /
data / crypto properties.
"""
from __future__ import annotations

import re
from typing import Any

from app.modules.sbom.normalization.components import (
    CYCLONEDX_COMPONENT_TYPES, ComponentAccumulator, is_cpe, normalise_checksum, normalise_component_type,
    normalise_purl, unique_checksums,
)
from app.modules.sbom.normalization.dependencies import CYCLONEDX_RELATIONSHIP_TYPES, DependencyAccumulator
from app.modules.sbom.normalization.models import (
    CanonicalSbom, DocumentMetadata, ExternalReference, License, Party, Tool,
)
from app.modules.sbom.normalization.values import parse_timestamp
from app.modules.sbom.parsers.base import MappingContext
from app.modules.sbom.validation.errors import quote

SUPPORTED_VERSIONS = ("1.4", "1.5", "1.6")

_TOP_LEVEL = frozenset({"$schema", "bomFormat", "specVersion", "serialNumber", "version", "metadata", "components",
                        "services", "externalReferences", "dependencies", "compositions", "properties",
                        "vulnerabilities", "annotations", "formulation", "declarations", "definitions", "signature"})
_NOT_IMPORTED = ("vulnerabilities", "annotations", "formulation", "declarations", "definitions")
_COMPONENT_SECTIONS_NOT_IMPORTED = ("pedigree", "evidence", "releaseNotes", "modelCard", "data", "cryptoProperties",
                                    "signature")
_SERIAL = re.compile(r"^urn:uuid:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_MAX_LISTED = 1000


class _CycloneDxMapper:
    def __init__(self, doc: dict[str, Any], ctx: MappingContext) -> None:
        self.doc, self.ctx, self.r = doc, ctx, ctx.reader
        self.components = ComponentAccumulator(self.r)
        self.service_refs: set[str] = set()
        self.provenance: dict[str, Any] = {}

    # ------------------------------------------------------------ entry
    def run(self) -> CanonicalSbom:
        r, doc = self.r, self.doc
        unknown = sorted(k for k in doc if k not in _TOP_LEVEL)
        if unknown:
            self.ctx.issues.warning("unrecognised_field", f"{len(unknown)} top-level field(s) are not part of CycloneDX; ignored")
            self.provenance["unrecognised_fields"] = unknown[:50]

        serial = r.text(doc.get("serialNumber"), "/serialNumber", field="document_serial_number")
        if serial is not None and not _SERIAL.match(serial):
            self.ctx.issues.warning("invalid_serial_number", "serialNumber is not a urn:uuid; kept as written", "/serialNumber")
        document_version = r.integer(doc.get("version"), "/version", minimum=1)

        meta = r.as_dict(doc.get("metadata"), "/metadata")
        created_text = r.text(meta.get("timestamp"), "/metadata/timestamp")
        created = parse_timestamp(created_text, "/metadata/timestamp", self.ctx.issues)
        if created_text is not None:
            self.provenance["timestamp"] = created_text
        authors = [p for i, a in enumerate(r.as_list(meta.get("authors"), "/metadata/authors"))
                   if (p := self._contact(a, f"/metadata/authors/{i}")) is not None]
        tools = self._tools(meta.get("tools"))
        suppliers = []
        if (supplier := self._entity(meta.get("supplier"), "/metadata/supplier")) is not None:
            suppliers.append(supplier)
        for key in ("manufacturer", "manufacture"):
            if (entity := self._entity(meta.get(key), f"/metadata/{key}")) is not None:
                self.provenance[key] = entity.model_dump(exclude_none=True)
        if meta.get("licenses") is not None:
            self.provenance["licenses"] = [x.model_dump(exclude_none=True) for x in self._licenses(meta.get("licenses"), "/metadata/licenses")]
        if (lifecycles := self._lifecycles(meta.get("lifecycles"))):
            self.provenance["lifecycles"] = lifecycles
        if (props := self._properties(meta.get("properties"), "/metadata/properties")):
            self.provenance["properties"] = props

        document_name = None
        primary = meta.get("component")
        if primary is not None:
            component = self._component(primary, "/metadata/component", parent=None, primary=True)
            if component is not None:
                document_name = component.name if len(component.name) <= 500 else None
                self.provenance["primary_component_reference"] = component.source_reference
                self.provenance["primary_component_ordinal"] = component.ordinal
        for i, c in enumerate(r.as_list(doc.get("components"), "/components")):
            self._component(c, f"/components/{i}", parent=None)

        self._services(doc.get("services"), "/services")
        if (refs := self._external_references(doc.get("externalReferences"), "/externalReferences")):
            self.provenance["external_references"] = [x.model_dump(exclude_none=True) for x in refs]
        if (props := self._properties(doc.get("properties"), "/properties")):
            self.provenance["properties_bom"] = props

        dependencies = DependencyAccumulator(r, self._classify)
        for i, entry in enumerate(r.as_list(doc.get("dependencies"), "/dependencies")):
            entry = r.as_dict(entry, f"/dependencies/{i}")
            source = r.reference(entry.get("ref"), f"/dependencies/{i}/ref", required=True)
            if source is None:
                continue                    # reported once by the reader
            for key in ("dependsOn", "provides"):
                for j, target in enumerate(r.as_list(entry.get(key), f"/dependencies/{i}/{key}")):
                    path = f"/dependencies/{i}/{key}/{j}"
                    dependencies.add(source=source, target=r.reference(target, path, required=True), original_type=key,
                                     vocabulary=CYCLONEDX_RELATIONSHIP_TYPES, path=path)
        if dependencies.skipped:
            self.provenance["relationships_not_stored"] = dependencies.skipped
        if (compositions := self._compositions(doc.get("compositions"))):
            self.provenance["compositions"] = compositions

        not_imported = {}
        for key in _NOT_IMPORTED:
            value = doc.get(key)
            if value:
                not_imported[key] = len(value) if isinstance(value, (list, dict)) else 1
        if not_imported:
            self.ctx.issues.warning("section_not_imported",
                                    f"section(s) {', '.join(sorted(not_imported))} are present but not imported in this release")
            self.provenance["sections_not_imported"] = not_imported
        if doc.get("signature") is not None:
            self.provenance["signed"] = True      # signatures are not verified in this release

        r.json_size_ok(self.provenance, self.ctx.limits.max_document_metadata_bytes, "/metadata", "document metadata")
        self.provenance["unresolved_reference_count"] = dependencies.unresolved_references
        return CanonicalSbom(
            metadata=DocumentMetadata(
                original_format="cyclonedx", serialization=self.ctx.serialization,
                specification_version=self.ctx.specification_version, document_name=document_name,
                document_serial_number=serial, document_version=document_version, source_created_at=created,
                authors=authors, tools=tools, suppliers=suppliers, provenance=self.provenance,
            ),
            components=self.components.components,
            dependencies=dependencies.dependencies,
        )

    def _classify(self, ref: str) -> str:
        if ref in self.components.references:
            return "component"
        if ref in self.service_refs:
            return "service"
        return "unknown"

    # ------------------------------------------------------------ components
    def _component(self, raw: Any, path: str, *, parent: tuple[str | None, int] | None, primary: bool = False):
        r = self.r
        c = r.as_dict(raw, path)
        if not c:
            if isinstance(raw, dict):
                r.issues.error("component_without_name", "component has no name", path)
            return None
        metadata: dict[str, Any] = {}
        if primary:
            metadata["primary"] = True
        if parent is not None:
            metadata["parent_reference"], metadata["parent_ordinal"] = parent
        ref = r.reference(c.get("bom-ref"), f"{path}/bom-ref")
        name = r.text(c.get("name"), f"{path}/name", field="name", required=True)
        raw_type = r.text(c.get("type"), f"{path}/type")
        if raw_type is None:
            r.issues.warning("missing_component_type", "component has no type", path)
        component_type, type_original = normalise_component_type(raw_type, CYCLONEDX_COMPONENT_TYPES, r, f"{path}/type")
        if type_original is not None:
            metadata["type_original"] = type_original

        purl_text = r.text(c.get("purl"), f"{path}/purl")
        purl = normalise_purl(purl_text)
        if purl_text is not None and purl is None:
            r.issues.warning("invalid_purl", "purl is not a valid package URL; kept in metadata only", f"{path}/purl")
        if purl_text is not None and purl != purl_text:
            metadata["purl_original"] = purl_text
        cpe = r.text(c.get("cpe"), f"{path}/cpe", field="cpe")
        if cpe is not None and not is_cpe(cpe):
            r.issues.warning("invalid_cpe", "cpe is not a CPE 2.2 or 2.3 name; kept in metadata only", f"{path}/cpe")
            metadata["cpe_original"], cpe = cpe, None

        supplier = self._entity(c.get("supplier"), f"{path}/supplier")
        if supplier is not None:
            metadata["supplier"] = supplier.model_dump(exclude_none=True)
        if (manufacturer := self._entity(c.get("manufacturer"), f"{path}/manufacturer")) is not None:
            metadata["manufacturer"] = manufacturer.model_dump(exclude_none=True)
        if (author := r.text(c.get("author"), f"{path}/author")) is not None:
            metadata["author"] = author            # deprecated in 1.6; kept as written
        authors = [p.model_dump(exclude_none=True) for i, a in enumerate(r.as_list(c.get("authors"), f"{path}/authors"))
                   if (p := self._contact(a, f"{path}/authors/{i}")) is not None]
        if authors:
            metadata["authors"] = authors
        for key in ("scope", "copyright", "mime-type"):
            if (value := r.text(c.get(key), f"{path}/{key}")) is not None:
                metadata[key.replace("-", "_")] = value
        for key in ("omniborId", "swhid"):
            values = [v for i, x in enumerate(r.as_list(c.get(key), f"{path}/{key}"))
                      if (v := r.text(x, f"{path}/{key}/{i}")) is not None]
            if values:
                metadata[key] = values
        swid = r.as_dict(c.get("swid"), f"{path}/swid")
        if swid:
            metadata["swid"] = {k: v for k in ("tagId", "name", "version", "tagVersion", "patch")
                                if (v := swid.get(k)) is not None and isinstance(v, (str, int, bool))}
        if (props := self._properties(c.get("properties"), f"{path}/properties")):
            metadata["properties"] = props
        present = [k for k in _COMPONENT_SECTIONS_NOT_IMPORTED if c.get(k) is not None]
        if present:
            metadata["sections_not_imported"] = present

        checksums = unique_checksums([
            normalise_checksum(r.text(h.get("alg"), f"{path}/hashes/{i}/alg"), r.text(h.get("content"), f"{path}/hashes/{i}/content"),
                               r, f"{path}/hashes/{i}")
            for i, h in enumerate(r.as_list(c.get("hashes"), f"{path}/hashes")) if isinstance(h, dict)
        ])
        component = self.components.add(
            path=path, name=name, source_reference=ref,
            version=r.text(c.get("version"), f"{path}/version", field="version"),
            group=r.text(c.get("group"), f"{path}/group", field="group"),
            component_type=component_type, purl=purl, cpe=cpe,
            supplier=supplier.name if supplier is not None and supplier.name and len(supplier.name) <= 500 else None,
            publisher=r.text(c.get("publisher"), f"{path}/publisher", field="publisher"),
            description=r.text(c.get("description"), f"{path}/description"),
            licenses=self._licenses(c.get("licenses"), f"{path}/licenses"),
            checksums=checksums,
            external_references=self._external_references(c.get("externalReferences"), f"{path}/externalReferences"),
            metadata=metadata,
        )
        position = (ref, component.ordinal) if component is not None else (ref, None)
        for i, child in enumerate(r.as_list(c.get("components"), f"{path}/components")):
            self._component(child, f"{path}/components/{i}", parent=position)
        return component

    def _services(self, raw: Any, path: str) -> None:
        services = self.r.as_list(raw, path)
        listed: list[dict[str, Any]] = self.provenance.setdefault("services", []) if services else []
        for i, s in enumerate(services):
            s = self.r.as_dict(s, f"{path}/{i}")
            ref = self.r.reference(s.get("bom-ref"), f"{path}/{i}/bom-ref")
            if ref is not None:
                self.service_refs.add(ref)
            if len(listed) < _MAX_LISTED:
                listed.append({k: v for k, v in (("bom_ref", ref), ("name", self.r.text(s.get("name"), f"{path}/{i}/name")),
                                                 ("version", self.r.text(s.get("version"), f"{path}/{i}/version")))
                               if v is not None})
            self._services(s.get("services"), f"{path}/{i}/services")
        if services and path == "/services":
            self.ctx.issues.warning("services_not_components", f"{len(services)} service(s) are recorded in document metadata, not as components")

    # ------------------------------------------------------------ values
    def _licenses(self, raw: Any, path: str) -> list[License]:
        r, out = self.r, []
        for i, entry in enumerate(r.as_list(raw, path)):
            entry = r.as_dict(entry, f"{path}/{i}")
            ack = entry.get("acknowledgement")
            source = ack if ack in ("declared", "concluded") else "unspecified"
            if "expression" in entry:
                value = r.text(entry.get("expression"), f"{path}/{i}/expression")
                if value is not None:
                    out.append(License(kind="expression", value=value, source=source))
                continue
            lic = r.as_dict(entry.get("license"), f"{path}/{i}/license")
            ack = lic.get("acknowledgement", ack)
            source = ack if ack in ("declared", "concluded") else "unspecified"
            url = r.text(lic.get("url"), f"{path}/{i}/license/url")
            if (value := r.text(lic.get("id"), f"{path}/{i}/license/id")) is not None:
                out.append(License(kind="id", value=value, source=source, url=url))
            elif (value := r.text(lic.get("name"), f"{path}/{i}/license/name")) is not None:
                out.append(License(kind="name", value=value, source=source, url=url))
            elif entry:
                r.issues.warning("incomplete_license", "licence entry without an id, name or expression; ignored", f"{path}/{i}")
        return out

    def _external_references(self, raw: Any, path: str) -> list[ExternalReference]:
        r, out = self.r, []
        for i, entry in enumerate(r.as_list(raw, path)):
            entry = r.as_dict(entry, f"{path}/{i}")
            kind = r.text(entry.get("type"), f"{path}/{i}/type")
            url = r.text(entry.get("url"), f"{path}/{i}/url")
            if kind is None or url is None:
                r.issues.warning("incomplete_external_reference", "external reference without a type or url; ignored", f"{path}/{i}")
                continue
            out.append(ExternalReference(type=kind, locator=url, comment=r.text(entry.get("comment"), f"{path}/{i}/comment")))
        return out

    def _properties(self, raw: Any, path: str) -> list[dict[str, str]]:
        out = []
        for i, entry in enumerate(self.r.as_list(raw, path)):
            entry = self.r.as_dict(entry, f"{path}/{i}")
            name = self.r.text(entry.get("name"), f"{path}/{i}/name")
            if name is not None:
                out.append({"name": name, "value": self.r.text(entry.get("value"), f"{path}/{i}/value") or ""})
        return out

    def _contact(self, raw: Any, path: str) -> Party | None:
        c = self.r.as_dict(raw, path)
        name, email = self.r.text(c.get("name"), f"{path}/name"), self.r.text(c.get("email"), f"{path}/email")
        return Party(name=name, email=email, kind="person") if name or email else None

    def _entity(self, raw: Any, path: str) -> Party | None:
        if raw is None:
            return None
        e = self.r.as_dict(raw, path)
        name = self.r.text(e.get("name"), f"{path}/name")
        urls = [u for i, x in enumerate(self.r.as_list(e.get("url"), f"{path}/url")) if (u := self.r.text(x, f"{path}/url/{i}"))]
        return Party(name=name, url=urls[0] if urls else None, kind="organization") if name or urls else None

    def _tools(self, raw: Any) -> list[Tool]:
        r, tools = self.r, []
        if raw is None:
            return tools
        if isinstance(raw, list):           # 1.4 form (deprecated from 1.5)
            for i, t in enumerate(raw):
                t = r.as_dict(t, f"/metadata/tools/{i}")
                tool = Tool(name=r.text(t.get("name"), f"/metadata/tools/{i}/name"),
                            version=r.text(t.get("version"), f"/metadata/tools/{i}/version"),
                            vendor=r.text(t.get("vendor"), f"/metadata/tools/{i}/vendor"))
                if tool.name or tool.vendor:
                    tools.append(tool)
            return tools
        obj = r.as_dict(raw, "/metadata/tools")       # 1.5+ form: {components: [...], services: [...]}
        for kind in ("components", "services"):
            for i, t in enumerate(r.as_list(obj.get(kind), f"/metadata/tools/{kind}")):
                path = f"/metadata/tools/{kind}/{i}"
                t = r.as_dict(t, path)
                vendor = r.text(t.get("group"), f"{path}/group") or r.text(t.get("publisher"), f"{path}/publisher")
                if vendor is None:
                    organisation = t.get("provider") if kind == "services" else (t.get("supplier") or t.get("manufacturer"))
                    if isinstance(organisation, dict):
                        vendor = r.text(organisation.get("name"), f"{path}/vendor")
                tool = Tool(name=r.text(t.get("name"), f"{path}/name"), version=r.text(t.get("version"), f"{path}/version"),
                            vendor=vendor)
                if tool.name:
                    tools.append(tool)
        return tools

    def _lifecycles(self, raw: Any) -> list[dict[str, str]]:
        out = []
        for i, entry in enumerate(self.r.as_list(raw, "/metadata/lifecycles")):
            entry = self.r.as_dict(entry, f"/metadata/lifecycles/{i}")
            item = {k: v for k in ("phase", "name", "description")
                    if (v := self.r.text(entry.get(k), f"/metadata/lifecycles/{i}/{k}")) is not None}
            if item:
                out.append(item)
        return out

    def _compositions(self, raw: Any) -> list[dict[str, Any]]:
        out = []
        for i, entry in enumerate(self.r.as_list(raw, "/compositions")):
            entry = self.r.as_dict(entry, f"/compositions/{i}")
            item: dict[str, Any] = {}
            if (aggregate := self.r.text(entry.get("aggregate"), f"/compositions/{i}/aggregate")) is not None:
                item["aggregate"] = aggregate
            for key in ("assemblies", "dependencies", "vulnerabilities"):
                refs = [ref for j, x in enumerate(self.r.as_list(entry.get(key), f"/compositions/{i}/{key}"))
                        if (ref := self.r.reference(x, f"/compositions/{i}/{key}/{j}")) is not None]
                if refs:
                    item[key] = refs[:_MAX_LISTED]
                    if len(refs) > _MAX_LISTED:
                        item[f"{key}_total"] = len(refs)
            if item:
                out.append(item)
        return out


def map_cyclonedx(doc: dict[str, Any], ctx: MappingContext) -> CanonicalSbom:
    if ctx.specification_version not in SUPPORTED_VERSIONS:   # the registry checks first; defence in depth
        raise ValueError(f"unsupported CycloneDX version {quote(ctx.specification_version)}")
    return _CycloneDxMapper(doc, ctx).run()
