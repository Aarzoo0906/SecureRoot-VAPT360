"""SPDX 2.2 / 2.3 document -> canonical SBOM.

Input is an SPDX document in its JSON shape: parsed SPDX JSON as is, or the
JSON-shaped dict built from tag-value by spdx/tag_value_parser.py, so both
serializations share every mapping rule.

* Packages become components (type from primaryPackagePurpose; no purpose
  -> no type, nothing guessed). Files become components of type "file".
  Snippets are recorded in the provenance, not as components.
* purl / CPE come from externalRefs (PACKAGE-MANAGER purl; SECURITY
  cpe23Type / cpe22Type). Every external reference is also kept as is.
* Supplier: the name from "Organization: X (mail)" / "Person: ..."; the
  original text is kept; NOASSERTION means "no supplier stated".
* Relationships: every entry of `relationships`, plus `documentDescribes`
  (DESCRIBES from the document) and a package's `hasFiles` (CONTAINS), each
  marked with its origin. Endpoints that are the document, an external
  document (DocumentRef-...), a snippet, NONE or NOASSERTION are classified,
  not treated as errors.
"""
from __future__ import annotations

from typing import Any

from app.modules.sbom.normalization.components import (
    SPDX_PACKAGE_PURPOSES, ComponentAccumulator, is_cpe, normalise_checksum, normalise_component_type, normalise_purl,
    spdx_license, unique_checksums,
)
from app.modules.sbom.normalization.dependencies import SPDX_RELATIONSHIP_TYPES, DependencyAccumulator
from app.modules.sbom.normalization.models import CanonicalSbom, DocumentMetadata, ExternalReference, License, Tool
from app.modules.sbom.normalization.values import SPDX_SPECIAL, parse_spdx_actor, parse_timestamp, party_from_spdx
from app.modules.sbom.parsers.base import MappingContext
from app.modules.sbom.validation.errors import quote

SUPPORTED_VERSIONS = ("2.2", "2.3")
DOCUMENT_ID = "SPDXRef-DOCUMENT"

_TOP_LEVEL = frozenset({"spdxVersion", "dataLicense", "SPDXID", "name", "documentNamespace", "creationInfo",
                        "externalDocumentRefs", "comment", "packages", "files", "snippets", "relationships",
                        "documentDescribes", "hasExtractedLicensingInfos", "annotations", "reviewers", "revieweds",
                        "$schema"})
_PACKAGE_META_TEXT = ("packageFileName", "downloadLocation", "homepage", "sourceInfo", "copyrightText", "summary",
                      "comment", "licenseComments", "releaseDate", "builtDate", "validUntilDate")
_FILE_META_TEXT = ("copyrightText", "comment", "noticeText", "licenseComments")
_MAX_LISTED = 1000


def _category(raw: str | None) -> str | None:
    return raw.strip().upper().replace("_", "-") if raw else None


class _SpdxMapper:
    def __init__(self, doc: dict[str, Any], ctx: MappingContext) -> None:
        self.doc, self.ctx, self.r = doc, ctx, ctx.reader
        self.components = ComponentAccumulator(self.r)
        self.document_id = DOCUMENT_ID
        self.snippet_refs: set[str] = set()
        self.provenance: dict[str, Any] = {}

    def p(self, path: str) -> str:
        return self.ctx.at(path)

    def run(self) -> CanonicalSbom:
        r, doc, issues = self.r, self.doc, self.ctx.issues
        unknown = sorted(k for k in doc if k not in _TOP_LEVEL)
        if unknown:
            issues.warning("unrecognised_field", f"{len(unknown)} top-level field(s) are not part of SPDX 2.x; ignored")
            self.provenance["unrecognised_fields"] = unknown[:50]

        self.document_id = r.reference(doc.get("SPDXID"), self.p("/SPDXID"), required=True) or DOCUMENT_ID
        if self.document_id != DOCUMENT_ID:
            issues.warning("unexpected_document_id", f"the document SPDXID should be {DOCUMENT_ID}", self.p("/SPDXID"))
        name = r.text(doc.get("name"), self.p("/name"), field="document_name", required=True)
        namespace = r.text(doc.get("documentNamespace"), self.p("/documentNamespace"), field="document_namespace", required=True)
        data_license = r.text(doc.get("dataLicense"), self.p("/dataLicense"))
        if data_license != "CC0-1.0":
            issues.warning("unexpected_data_license", "SPDX documents must use the CC0-1.0 data licence", self.p("/dataLicense"))
        if data_license is not None:
            self.provenance["data_license"] = data_license
        if (comment := r.text(doc.get("comment"), self.p("/comment"))) is not None:
            self.provenance["document_comment"] = comment

        creation = r.as_dict(doc.get("creationInfo"), self.p("/creationInfo"))
        if "creationInfo" not in doc:
            issues.error("missing_field", "creationInfo is missing", self.p("/creationInfo"))
        created_text = r.text(creation.get("created"), self.p("/creationInfo/created"), required="creationInfo" in doc)
        created = parse_timestamp(created_text, self.p("/creationInfo/created"), issues)
        if created_text is not None:
            self.provenance["created"] = created_text
        authors, tools, creators = [], [], []
        for i, raw in enumerate(r.as_list(creation.get("creators"), self.p("/creationInfo/creators"))):
            creator = r.text(raw, self.p(f"/creationInfo/creators/{i}"))
            if creator is None:
                continue
            creators.append(creator)
            kind, actor, _email = parse_spdx_actor(creator)
            if kind == "tool":
                tools.append(Tool(name=actor))
            elif (party := party_from_spdx(creator)) is not None:
                authors.append(party)
            else:
                issues.warning("unrecognised_creator", "creator is not 'Person:', 'Organization:' or 'Tool:'; kept as text",
                               self.p(f"/creationInfo/creators/{i}"))
        if "creationInfo" in doc and not creators:
            issues.error("missing_field", "creationInfo.creators must name at least one creator", self.p("/creationInfo/creators"))
        if creators:
            self.provenance["creators"] = creators
        for key, target in (("licenseListVersion", "license_list_version"), ("comment", "creator_comment")):
            if (value := r.text(creation.get(key), self.p(f"/creationInfo/{key}"))) is not None:
                self.provenance[target] = value

        external_docs = []
        for i, ref in enumerate(r.as_list(doc.get("externalDocumentRefs"), self.p("/externalDocumentRefs"))):
            ref = r.as_dict(ref, self.p(f"/externalDocumentRefs/{i}"))
            checksum = r.as_dict(ref.get("checksum"), self.p(f"/externalDocumentRefs/{i}/checksum"))
            entry = {k: v for k, v in (
                ("id", r.reference(ref.get("externalDocumentId"), self.p(f"/externalDocumentRefs/{i}/externalDocumentId"))),
                ("document", r.text(ref.get("spdxDocument"), self.p(f"/externalDocumentRefs/{i}/spdxDocument"))),
                ("checksum_algorithm", r.text(checksum.get("algorithm"), self.p(f"/externalDocumentRefs/{i}/checksum/algorithm"))),
                ("checksum_value", r.text(checksum.get("checksumValue"), self.p(f"/externalDocumentRefs/{i}/checksum/checksumValue"))),
            ) if v is not None}
            if entry:
                external_docs.append(entry)
        if external_docs:
            self.provenance["external_document_refs"] = external_docs

        package_files: list[tuple[str, list[Any], str]] = []
        for i, package in enumerate(r.as_list(doc.get("packages"), self.p("/packages"))):
            ref = self._package(package, f"/packages/{i}")
            if ref is not None and isinstance(package, dict) and package.get("hasFiles") is not None:
                package_files.append((ref, r.as_list(package.get("hasFiles"), self.p(f"/packages/{i}/hasFiles")), f"/packages/{i}/hasFiles"))
        for i, file in enumerate(r.as_list(doc.get("files"), self.p("/files"))):
            self._file(file, f"/files/{i}")
        self._snippets(doc.get("snippets"))
        self._extracted_licences(doc.get("hasExtractedLicensingInfos"))
        for key in ("annotations", "reviewers", "revieweds"):
            if isinstance(doc.get(key), list) and doc[key]:
                self.provenance[f"{key}_count"] = len(doc[key])

        dependencies = DependencyAccumulator(r, self._classify)
        for i, target in enumerate(r.as_list(doc.get("documentDescribes"), self.p("/documentDescribes"))):
            path = self.p(f"/documentDescribes/{i}")
            dependencies.add(source=self.document_id, target=r.reference(target, path, required=True), original_type="DESCRIBES",
                             vocabulary=SPDX_RELATIONSHIP_TYPES, path=path, metadata={"origin": "documentDescribes"})
        for source, files, base in package_files:
            for j, target in enumerate(files):
                path = self.p(f"{base}/{j}")
                dependencies.add(source=source, target=r.reference(target, path, required=True), original_type="CONTAINS",
                                 vocabulary=SPDX_RELATIONSHIP_TYPES, path=path, metadata={"origin": "hasFiles"})
        for i, rel in enumerate(r.as_list(doc.get("relationships"), self.p("/relationships"))):
            base = f"/relationships/{i}"
            rel = r.as_dict(rel, self.p(base))
            kind = r.text(rel.get("relationshipType"), self.p(f"{base}/relationshipType"), required=True)
            if kind is None:
                continue
            meta = {"origin": "relationships"}
            if (comment := r.text(rel.get("comment"), self.p(f"{base}/comment"))) is not None:
                meta["comment"] = comment
            dependencies.add(source=r.reference(rel.get("spdxElementId"), self.p(f"{base}/spdxElementId"), required=True),
                             target=r.reference(rel.get("relatedSpdxElement"), self.p(f"{base}/relatedSpdxElement"), required=True),
                             original_type=kind, vocabulary=SPDX_RELATIONSHIP_TYPES, path=self.p(base), metadata=meta)
        if dependencies.skipped:
            self.provenance["relationships_not_stored"] = dependencies.skipped
        # Set by the tag-value parser only (never taken from the document itself).
        self.provenance.update(self.ctx.extra_provenance)

        r.json_size_ok(self.provenance, self.ctx.limits.max_document_metadata_bytes, "/", "document metadata")
        self.provenance["unresolved_reference_count"] = dependencies.unresolved_references
        return CanonicalSbom(
            metadata=DocumentMetadata(
                original_format="spdx", serialization=self.ctx.serialization,
                specification_version=self.ctx.specification_version, document_name=name, document_namespace=namespace,
                source_created_at=created, authors=authors, tools=tools, suppliers=[], provenance=self.provenance,
            ),
            components=self.components.components,
            dependencies=dependencies.dependencies,
        )

    def _classify(self, ref: str) -> str:
        if ref in self.components.references:
            return "component"
        if ref == self.document_id:
            return "document"
        if ref.startswith("DocumentRef-"):
            return "external_document"
        if ref in self.snippet_refs:
            return "snippet"
        if ref == "NONE":
            return "none"
        if ref == "NOASSERTION":
            return "noassertion"
        return "unknown"

    # ------------------------------------------------------------ elements
    def _common(self, item: dict[str, Any], base: str, metadata: dict[str, Any], fields: tuple[str, ...]) -> None:
        for key in fields:
            if (value := self.r.text(item.get(key), self.p(f"{base}/{key}"))) is not None:
                metadata[key] = value
        for key in ("attributionTexts",):
            values = [v for i, x in enumerate(self.r.as_list(item.get(key), self.p(f"{base}/{key}")))
                      if (v := self.r.text(x, self.p(f"{base}/{key}/{i}"))) is not None]
            if values:
                metadata[key] = values
        if isinstance(item.get("annotations"), list) and item["annotations"]:
            metadata["annotations_count"] = len(item["annotations"])

    def _checksums(self, item: dict[str, Any], base: str):
        return unique_checksums([
            normalise_checksum(self.r.text(c.get("algorithm"), self.p(f"{base}/checksums/{i}/algorithm")),
                               self.r.text(c.get("checksumValue"), self.p(f"{base}/checksums/{i}/checksumValue")),
                               self.r, self.p(f"{base}/checksums/{i}"))
            for i, c in enumerate(self.r.as_list(item.get("checksums"), self.p(f"{base}/checksums"))) if isinstance(c, dict)
        ])

    def _licences(self, item: dict[str, Any], base: str, fields: tuple[tuple[str, str], ...]) -> list[License]:
        out: list[License] = []
        for key, source in fields:
            raw = item.get(key)
            values = raw if isinstance(raw, list) else [raw]
            for i, value in enumerate(values):
                text = self.r.text(value, self.p(f"{base}/{key}" + (f"/{i}" if isinstance(raw, list) else "")))
                if (lic := spdx_license(text, source)) is not None:
                    out.append(lic)
        return out

    def _actor(self, raw: str | None, metadata: dict[str, Any], key: str, path: str) -> str | None:
        """Supplier / originator: the original text is always kept; the name
        is returned for 'Person:' / 'Organization:' values, None otherwise."""
        if raw is None:
            return None
        metadata[f"{key}_original"] = raw
        if raw in SPDX_SPECIAL:
            return None
        kind, name, email = parse_spdx_actor(raw)
        if kind not in ("person", "organization"):
            self.ctx.issues.warning("unrecognised_actor", f"{key} is not 'Person:' or 'Organization:'; kept as text", path)
            return None
        metadata[f"{key}_kind"] = kind
        if email:
            metadata[f"{key}_email"] = email
        return name if name and len(name) <= 500 else None

    def _package(self, raw: Any, base: str) -> str | None:
        r = self.r
        package = r.as_dict(raw, self.p(base))
        if not package:
            return None
        metadata: dict[str, Any] = {"element": "package"}
        ref = r.reference(package.get("SPDXID"), self.p(f"{base}/SPDXID"), required=True)
        purpose = r.text(package.get("primaryPackagePurpose"), self.p(f"{base}/primaryPackagePurpose"))
        component_type, original = normalise_component_type(purpose, SPDX_PACKAGE_PURPOSES, r, self.p(f"{base}/primaryPackagePurpose"))
        if original is not None:
            metadata["type_original"] = original
        supplier = self._actor(r.text(package.get("supplier"), self.p(f"{base}/supplier")), metadata, "supplier",
                               self.p(f"{base}/supplier"))
        self._actor(r.text(package.get("originator"), self.p(f"{base}/originator")), metadata, "originator",
                    self.p(f"{base}/originator"))
        if isinstance(package.get("filesAnalyzed"), bool):
            metadata["files_analyzed"] = package["filesAnalyzed"]
        verification = r.as_dict(package.get("packageVerificationCode"), self.p(f"{base}/packageVerificationCode"))
        if verification:
            excluded = [v for i, x in enumerate(r.as_list(verification.get("packageVerificationCodeExcludedFiles"),
                                                         self.p(f"{base}/packageVerificationCode/excluded")))
                        if (v := r.text(x, self.p(f"{base}/packageVerificationCode/excluded/{i}")))]
            metadata["verification_code"] = {"value": r.text(verification.get("packageVerificationCodeValue"),
                                                             self.p(f"{base}/packageVerificationCode/value")),
                                             **({"excluded_files": excluded} if excluded else {})}
        self._common(package, base, metadata, _PACKAGE_META_TEXT)
        if package.get("downloadLocation") is None:
            self.ctx.issues.warning("missing_download_location", "package has no downloadLocation", self.p(base))

        references, purl, cpe, purls = [], None, None, 0
        for i, ext in enumerate(r.as_list(package.get("externalRefs"), self.p(f"{base}/externalRefs"))):
            path = self.p(f"{base}/externalRefs/{i}")
            ext = r.as_dict(ext, path)
            category = _category(r.text(ext.get("referenceCategory"), f"{path}/referenceCategory"))
            kind = r.text(ext.get("referenceType"), f"{path}/referenceType")
            locator = r.text(ext.get("referenceLocator"), f"{path}/referenceLocator")
            if kind is None or locator is None:
                self.ctx.issues.warning("incomplete_external_reference", "external reference without a type or locator; ignored", path)
                continue
            references.append(ExternalReference(type=kind, locator=locator, category=category,
                                                comment=r.text(ext.get("comment"), f"{path}/comment")))
            if category == "PACKAGE-MANAGER" and kind == "purl":
                purls += 1
                canonical = normalise_purl(locator)
                if canonical is None:
                    self.ctx.issues.warning("invalid_purl", "purl is not a valid package URL; kept as an external reference", path)
                elif purl is None:
                    purl = canonical
            elif category == "SECURITY" and kind in ("cpe23Type", "cpe22Type") and cpe is None:
                if is_cpe(locator) and len(locator) <= 1000:
                    cpe = locator
                else:
                    self.ctx.issues.warning("invalid_cpe", "CPE reference is not a CPE name; kept as an external reference", path)
        if purls > 1:
            self.ctx.issues.warning("multiple_purls", "package has several purls; the first valid one is used, all are kept", self.p(base))

        component = self.components.add(
            path=self.p(base), name=r.text(package.get("name"), self.p(f"{base}/name"), field="name", required=True),
            source_reference=ref, version=r.text(package.get("versionInfo"), self.p(f"{base}/versionInfo"), field="version"),
            component_type=component_type, purl=purl, cpe=cpe, supplier=supplier,
            description=r.text(package.get("description"), self.p(f"{base}/description")),
            licenses=self._licences(package, base, (("licenseDeclared", "declared"), ("licenseConcluded", "concluded"),
                                                    ("licenseInfoFromFiles", "info_from_files"))),
            checksums=self._checksums(package, base), external_references=references, metadata=metadata,
        )
        return component.source_reference if component is not None else None

    def _file(self, raw: Any, base: str) -> None:
        r = self.r
        item = r.as_dict(raw, self.p(base))
        if not item:
            return
        metadata: dict[str, Any] = {"element": "file"}
        types = [v for i, x in enumerate(r.as_list(item.get("fileTypes"), self.p(f"{base}/fileTypes")))
                 if (v := r.text(x, self.p(f"{base}/fileTypes/{i}")))]
        if types:
            metadata["file_types"] = types
        contributors = [v for i, x in enumerate(r.as_list(item.get("fileContributors"), self.p(f"{base}/fileContributors")))
                        if (v := r.text(x, self.p(f"{base}/fileContributors/{i}")))]
        if contributors:
            metadata["file_contributors"] = contributors
        self._common(item, base, metadata, _FILE_META_TEXT)
        self.components.add(
            path=self.p(base), name=r.text(item.get("fileName"), self.p(f"{base}/fileName"), field="name", required=True),
            source_reference=r.reference(item.get("SPDXID"), self.p(f"{base}/SPDXID"), required=True),
            component_type="file",
            licenses=self._licences(item, base, (("licenseConcluded", "concluded"), ("licenseInfoInFiles", "info_from_files"))),
            checksums=self._checksums(item, base), metadata=metadata,
        )

    def _snippets(self, raw: Any) -> None:
        snippets = self.r.as_list(raw, self.p("/snippets"))
        listed = []
        for i, s in enumerate(snippets):
            s = self.r.as_dict(s, self.p(f"/snippets/{i}"))
            ref = self.r.reference(s.get("SPDXID"), self.p(f"/snippets/{i}/SPDXID"))
            if ref is not None:
                self.snippet_refs.add(ref)
                if len(listed) < _MAX_LISTED:
                    listed.append({"id": ref, "file": self.r.text(s.get("snippetFromFile"), self.p(f"/snippets/{i}/snippetFromFile"))})
        if snippets:
            self.provenance["snippets"] = {"count": len(snippets), "items": listed}
            self.ctx.issues.warning("snippets_not_components", f"{len(snippets)} snippet(s) are recorded in document metadata, not as components")

    def _extracted_licences(self, raw: Any) -> None:
        out = []
        for i, item in enumerate(self.r.as_list(raw, self.p("/hasExtractedLicensingInfos"))):
            item = self.r.as_dict(item, self.p(f"/hasExtractedLicensingInfos/{i}"))
            entry = {k: v for k, v in (("id", self.r.text(item.get("licenseId"), self.p(f"/hasExtractedLicensingInfos/{i}/licenseId"))),
                                       ("name", self.r.text(item.get("name"), self.p(f"/hasExtractedLicensingInfos/{i}/name"))))
                     if v is not None}
            text = item.get("extractedText")
            if isinstance(text, str):
                entry["text_length"] = len(text)
            if entry and len(out) < _MAX_LISTED:
                out.append(entry)
        if out:
            self.provenance["extracted_licences"] = out


def map_spdx(doc: dict[str, Any], ctx: MappingContext) -> CanonicalSbom:
    if ctx.specification_version not in SUPPORTED_VERSIONS:   # the registry checks first; defence in depth
        raise ValueError(f"unsupported SPDX version {quote(ctx.specification_version)}")
    return _SpdxMapper(doc, ctx).run()


__all__ = ["DOCUMENT_ID", "SUPPORTED_VERSIONS", "map_spdx"]
