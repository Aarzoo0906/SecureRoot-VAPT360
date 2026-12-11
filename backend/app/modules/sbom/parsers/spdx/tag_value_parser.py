"""SPDX tag-value (2.2, 2.3) -> SPDX JSON shape.

Grammar handled (SPDX 2.x tag-value): one `Tag: value` per line; values may
span lines inside <text>...</text>; `#` lines are comments. The document
creation section comes first; `PackageName`, `FileName`, `SnippetSPDXID`
and `LicenseID` each start a new element whose tags follow it;
`Relationship`, `Annotator` and `Reviewer` entries may appear anywhere and do
not end the current element.

The result uses the SPDX JSON property names, so the shared mapper applies
the same rules to both serializations. Line numbers are kept per element so
issues point at the source line. No implicit relationships are created: a
file listed after a package is NOT assumed to belong to it (SPDX 2.3 states
containment with explicit relationships).

Structural problems (a line that is not `Tag: value`, an unterminated
<text>, a tag outside the section it belongs to, a repeated single-valued
tag) are errors; unknown tags are kept in the provenance with a warning.

Resource use (P1-1, 2026-12-11): the line count and the longest line are
checked before any per-line work; a multi-line <text> value is collected in
a list and joined once, and only each newly read line is searched for
</text> (the former loop rescanned and copied the growing value for every
line: quadratic on an unterminated <text>); PackageVerificationCode is split
by hand instead of by a backtracking regex; the parse budget (ctx.deadline)
is checked for every line.
"""
from __future__ import annotations

import re
from typing import Any

from app.modules.sbom.normalization.models import CanonicalSbom
from app.modules.sbom.parsers.base import MappingContext
from app.modules.sbom.parsers.spdx.mapper import map_spdx
from app.modules.sbom.validation.errors import quote
from app.modules.sbom.validation.limits import check_line_count, check_line_lengths

_LINE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)\s*:\s?(.*)$", re.S)
_CHECKSUM = re.compile(r"^\s*([A-Za-z0-9-]+)\s*:\s*(\S+)\s*$")
# The "(excludes:" opener of a PackageVerificationCode, matched anchored at
# one position (linear); see _verification_code.
_EXCLUDES_OPEN = re.compile(r"\s*\(\s*excludes\s*:", re.I)
_TEXT_OPEN, _TEXT_CLOSE = "<text>", "</text>"
_MAX_UNRECOGNISED = 100

# tag -> (JSON property, kind) with kind "one" (single value) or "many" (list).
_DOCUMENT = {
    "SPDXVersion": ("spdxVersion", "one"), "DataLicense": ("dataLicense", "one"), "SPDXID": ("SPDXID", "one"),
    "DocumentName": ("name", "one"), "DocumentNamespace": ("documentNamespace", "one"),
    "DocumentComment": ("comment", "one"),
}
_CREATION = {"Creator": ("creators", "many"), "Created": ("created", "one"), "CreatorComment": ("comment", "one"),
             "LicenseListVersion": ("licenseListVersion", "one")}
_PACKAGE = {
    "SPDXID": ("SPDXID", "one"), "PackageVersion": ("versionInfo", "one"), "PackageFileName": ("packageFileName", "one"),
    "PackageSupplier": ("supplier", "one"), "PackageOriginator": ("originator", "one"),
    "PackageDownloadLocation": ("downloadLocation", "one"), "FilesAnalyzed": ("filesAnalyzed", "one"),
    "PackageHomePage": ("homepage", "one"), "PackageSourceInfo": ("sourceInfo", "one"),
    "PackageLicenseConcluded": ("licenseConcluded", "one"), "PackageLicenseInfoFromFiles": ("licenseInfoFromFiles", "many"),
    "PackageLicenseDeclared": ("licenseDeclared", "one"), "PackageLicenseComments": ("licenseComments", "one"),
    "PackageCopyrightText": ("copyrightText", "one"), "PackageSummary": ("summary", "one"),
    "PackageDescription": ("description", "one"), "PackageComment": ("comment", "one"),
    "PackageAttributionText": ("attributionTexts", "many"), "PrimaryPackagePurpose": ("primaryPackagePurpose", "one"),
    "ReleaseDate": ("releaseDate", "one"), "BuiltDate": ("builtDate", "one"), "ValidUntilDate": ("validUntilDate", "one"),
}
_FILE = {
    "SPDXID": ("SPDXID", "one"), "FileType": ("fileTypes", "many"), "LicenseConcluded": ("licenseConcluded", "one"),
    "LicenseInfoInFile": ("licenseInfoInFiles", "many"), "LicenseComments": ("licenseComments", "one"),
    "FileCopyrightText": ("copyrightText", "one"), "FileComment": ("comment", "one"), "FileNotice": ("noticeText", "one"),
    "FileContributor": ("fileContributors", "many"), "FileAttributionText": ("attributionTexts", "many"),
}
_LICENSE = {"ExtractedText": ("extractedText", "one"), "LicenseName": ("name", "one"),
            "LicenseCrossReference": ("seeAlsos", "many"), "LicenseComment": ("comment", "one")}
_ANNOTATION = {"AnnotationDate": "annotationDate", "AnnotationType": "annotationType", "SPDXREF": "spdxElementId",
               "AnnotationComment": "comment"}
_REVIEW = {"ReviewDate": "reviewDate", "ReviewComment": "comment"}
_SECTION_STARTS = {"PackageName": "packages", "FileName": "files", "SnippetSPDXID": "snippets", "LicenseID": "hasExtractedLicensingInfos"}


def _tokens(text: str, ctx: MappingContext):
    """(tag, value, line number) for every entry; multi-line <text> values joined.

    Linear in the document: every line is read once. "</text>" cannot span
    two lines (lines never contain a line break), so only the line just
    read has to be searched; the pieces are joined once at the end."""
    check_line_count(text, ctx.limits)          # C-speed, before splitting
    lines = text.splitlines()
    check_line_lengths(lines, ctx.limits)       # before any per-line regex
    deadline = ctx.deadline
    total = len(lines)
    i = 0
    while i < total:
        deadline.check()
        line, number = lines[i], i + 1
        i += 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _LINE.match(line)
        if match is None:
            ctx.issues.error("malformed_line", "line is not 'Tag: value'", f"line {number}")
            continue
        tag, value = match.group(1), match.group(2)
        opened = value.lstrip()
        if opened.startswith(_TEXT_OPEN):
            first = opened[len(_TEXT_OPEN):]
            parts = [first]
            closed = _TEXT_CLOSE in first
            while not closed:
                if i >= total:
                    ctx.issues.error("unterminated_text", f"<text> value of {quote(tag)} is never closed", f"line {number}")
                    return
                deadline.check()
                part = lines[i]
                i += 1
                parts.append(part)
                closed = _TEXT_CLOSE in part
            body = parts[0] if len(parts) == 1 else "\n".join(parts)
            value, _, trailing = body.partition(_TEXT_CLOSE)
            if trailing.strip():
                ctx.issues.error("malformed_line", "unexpected content after </text>", f"line {number}")
        yield tag, value.strip(), number


def _verification_code(value: str) -> tuple[str, str | None] | None:
    r"""PackageVerificationCode 'value [(excludes: files)]' -> (value, excludes).

    Same result as the former regex
    `^\s*(\S+)(?:\s*\(\s*excludes\s*:\s*(.*?)\s*\))?\s*$` (re.I | re.S),
    which backtracked cubically on long whitespace runs, computed in linear
    time: the code is the longest prefix of the first non-space run after
    which the rest is empty or an "(excludes: ...)" group closing at the end."""
    text = value.strip()
    if not text:
        return None
    run_end = len(text)
    for index, ch in enumerate(text):
        if ch.isspace():
            run_end = index
            break
    if run_end == len(text):
        return text, None            # one token: the excludes group cannot follow
    if not text.endswith(")"):
        return None
    # Candidate split points, longest code first: the end of the run, then
    # every "(" inside the run (the group must start right there).
    candidates = [run_end] + [k for k in range(run_end - 1, 0, -1) if text[k] == "("]
    for k in candidates:
        opener = _EXCLUDES_OPEN.match(text, k)
        if opener is not None and opener.end() <= len(text) - 1:
            return text[:k], text[opener.end():-1].strip()
    return None


def _checksum(value: str, ctx: MappingContext, where: str) -> dict[str, str] | None:
    match = _CHECKSUM.match(value)
    if match is None:
        ctx.issues.error("malformed_checksum", "checksum must be 'ALGORITHM: value'", where)
        return None
    return {"algorithm": match.group(1), "checksumValue": match.group(2)}


class _Builder:
    def __init__(self, ctx: MappingContext) -> None:
        self.ctx = ctx
        self.doc: dict[str, Any] = {}
        self.creation: dict[str, Any] = {}
        self.section: str | None = None           # None = document creation section
        self.current: dict[str, Any] | None = None
        self.current_path = ""
        self.relationship: dict[str, Any] | None = None
        self.annotation: dict[str, Any] | None = None
        self.review: dict[str, Any] | None = None
        self.last_external_ref: dict[str, Any] | None = None
        self.unrecognised: list[dict[str, Any]] = []
        self.unrecognised_total = 0

    def _set(self, target: dict[str, Any], key: str, kind: str, value: Any, tag: str, where: str) -> None:
        if kind == "many":
            target.setdefault(key, []).append(value)
        elif key in target:
            self.ctx.issues.error("duplicate_tag", f"{quote(tag)} may appear only once here", where)
        else:
            target[key] = value

    def _start(self, collection: str, key: str, value: str, number: int) -> None:
        items = self.doc.setdefault(collection, [])
        self.current = {key: value}
        items.append(self.current)
        self.current_path = f"/{collection}/{len(items) - 1}"
        self.ctx.locations[self.current_path] = number
        self.section = collection
        self.last_external_ref = None

    def feed(self, tag: str, value: str, number: int) -> None:
        where = f"line {number}"
        if tag in _SECTION_STARTS:
            collection = _SECTION_STARTS[tag]
            key = {"packages": "name", "files": "fileName", "snippets": "SPDXID", "hasExtractedLicensingInfos": "licenseId"}[collection]
            self._start(collection, key, value, number)
            return
        if tag == "Relationship":
            parts = value.split()
            if len(parts) != 3:
                self.ctx.issues.error("malformed_relationship", "Relationship must be 'element TYPE element'", where)
                self.relationship = None
                return
            self.relationship = {"spdxElementId": parts[0], "relationshipType": parts[1], "relatedSpdxElement": parts[2]}
            relationships = self.doc.setdefault("relationships", [])
            relationships.append(self.relationship)
            self.ctx.locations[f"/relationships/{len(relationships) - 1}"] = number
            return
        if tag == "RelationshipComment":
            if self.relationship is None:
                self.ctx.issues.error("tag_out_of_place", "RelationshipComment without a preceding Relationship", where)
            else:
                self._set(self.relationship, "comment", "one", value, tag, where)
            return
        if tag == "Annotator":
            self.annotation = {"annotator": value}
            self.doc.setdefault("annotations", []).append(self.annotation)
            return
        if tag in _ANNOTATION:
            if self.annotation is None:
                self.ctx.issues.error("tag_out_of_place", f"{quote(tag)} without a preceding Annotator", where)
            else:
                self._set(self.annotation, _ANNOTATION[tag], "one", value, tag, where)
            return
        if tag == "Reviewer":
            self.review = {"reviewer": value}
            self.doc.setdefault("revieweds", []).append(self.review)
            return
        if tag in _REVIEW:
            if self.review is None:
                self.ctx.issues.error("tag_out_of_place", f"{quote(tag)} without a preceding Reviewer", where)
            else:
                self._set(self.review, _REVIEW[tag], "one", value, tag, where)
            return

        if self.section is None:
            if tag in _DOCUMENT:
                key, kind = _DOCUMENT[tag]
                self._set(self.doc, key, kind, value, tag, where)
                self.ctx.locations.setdefault(f"/{key}", number)
            elif tag in _CREATION:
                key, kind = _CREATION[tag]
                self._set(self.creation, key, kind, value, tag, where)
                self.ctx.locations.setdefault(f"/creationInfo/{key}", number)
            elif tag == "ExternalDocumentRef":
                self._external_document(value, where)
            else:
                self._out_of_place_or_unknown(tag, value, number)
            return

        assert self.current is not None
        table = {"packages": _PACKAGE, "files": _FILE, "hasExtractedLicensingInfos": _LICENSE}.get(self.section)
        if self.section == "snippets":
            if tag.startswith("Snippet") or tag in ("LicenseConcluded", "LicenseInfoInSnippet", "LicenseComments"):
                self.current.setdefault("_tags", []).append(tag)
                if tag == "SnippetFromFileSPDXID":
                    self._set(self.current, "snippetFromFile", "one", value, tag, where)
                return
        elif table is not None and tag in table:
            key, kind = table[tag]
            if key == "filesAnalyzed":
                lowered = value.lower()
                if lowered not in ("true", "false"):
                    self.ctx.issues.error("invalid_value", "FilesAnalyzed must be true or false", where)
                    return
                value = lowered == "true"   # type: ignore[assignment]
            self._set(self.current, key, kind, value, tag, where)
            return
        elif self.section == "packages" and tag == "PackageChecksum" or self.section == "files" and tag == "FileChecksum":
            if (checksum := _checksum(value, self.ctx, where)) is not None:
                self.current.setdefault("checksums", []).append(checksum)
            return
        elif self.section == "packages" and tag == "PackageVerificationCode":
            parsed = _verification_code(value)
            if parsed is None:
                self.ctx.issues.error("invalid_value", "PackageVerificationCode is not 'value [(excludes: files)]'", where)
                return
            code: dict[str, Any] = {"packageVerificationCodeValue": parsed[0]}
            if parsed[1]:
                code["packageVerificationCodeExcludedFiles"] = [f.strip() for f in parsed[1].split(",") if f.strip()]
            self._set(self.current, "packageVerificationCode", "one", code, tag, where)
            return
        elif self.section == "packages" and tag == "ExternalRef":
            parts = value.split(None, 2)
            if len(parts) != 3:
                self.ctx.issues.error("malformed_external_ref", "ExternalRef must be 'CATEGORY TYPE LOCATOR'", where)
                return
            self.last_external_ref = {"referenceCategory": parts[0], "referenceType": parts[1], "referenceLocator": parts[2]}
            self.current.setdefault("externalRefs", []).append(self.last_external_ref)
            return
        elif self.section == "packages" and tag == "ExternalRefComment":
            if self.last_external_ref is None:
                self.ctx.issues.error("tag_out_of_place", "ExternalRefComment without a preceding ExternalRef", where)
            else:
                self._set(self.last_external_ref, "comment", "one", value, tag, where)
            return
        self._out_of_place_or_unknown(tag, value, number)

    def _external_document(self, value: str, where: str) -> None:
        parts = value.split(None, 2)
        if len(parts) != 3:
            self.ctx.issues.error("malformed_external_document_ref", "ExternalDocumentRef must be 'DocumentRef-id URI ALGORITHM: value'", where)
            return
        checksum = _checksum(parts[2], self.ctx, where)
        entry: dict[str, Any] = {"externalDocumentId": parts[0], "spdxDocument": parts[1]}
        if checksum is not None:
            entry["checksum"] = checksum
        self.doc.setdefault("externalDocumentRefs", []).append(entry)

    def _out_of_place_or_unknown(self, tag: str, value: str, number: int) -> None:
        where = f"line {number}"
        known_elsewhere = any(tag in table for table in (_DOCUMENT, _CREATION, _PACKAGE, _FILE, _LICENSE)) or tag in (
            "ExternalDocumentRef", "PackageChecksum", "FileChecksum", "PackageVerificationCode", "ExternalRef", "ExternalRefComment")
        if known_elsewhere:
            section = self.section or "document creation"
            self.ctx.issues.error("tag_out_of_place", f"{quote(tag)} is not valid in the {section} section", where)
            return
        self.unrecognised_total += 1
        if len(self.unrecognised) < _MAX_UNRECOGNISED:
            self.unrecognised.append({"tag": tag, "line": number, "value_length": len(value)})
        self.ctx.issues.warning("unrecognised_tag", f"tag {quote(tag)} is not part of SPDX 2.x tag-value; ignored", where)

    def result(self) -> dict[str, Any]:
        if self.creation:
            self.doc["creationInfo"] = self.creation
        extra: dict[str, Any] = {}
        if self.unrecognised:
            extra["unrecognised_tags"] = {"count": self.unrecognised_total, "items": self.unrecognised}
        self.ctx.extra_provenance.update(extra)
        return self.doc


def parse(text: str, ctx: MappingContext) -> CanonicalSbom:
    builder = _Builder(ctx)
    for tag, value, number in _tokens(text, ctx):
        builder.feed(tag, value, number)
    doc = builder.result()
    return map_spdx(doc, ctx)
