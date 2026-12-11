"""SBOM import pipeline (checkpoint 3B): parse -> map -> store, atomically.

Transaction boundaries (each is exactly one commit, or one rollback):

1. Completed import (parser status valid / valid_with_warnings): document
   row (with the original bytes), every component, every dependency and the
   `sbom.imported` audit event are written in ONE transaction. Any failure
   (including the duplicate unique index firing for a concurrent upload)
   rolls the whole transaction back: no document without its children, no
   children without their document, no audit event for an import that did
   not happen.
2. Failed import (parser status invalid / unsupported, or an unexpected
   parser error): one transaction with a `failed` document row (metadata
   and errors, never the bytes, never components) and the
   `sbom.import_failed` audit event. Failed rows never block a retry.
3. Duplicate (detected before parsing, or by the unique index at insert):
   the import transaction is rolled back, then one transaction records the
   `sbom.import_duplicate` audit event.

Status mapping (CHECK constraints of sbom_documents):
    valid               -> import_status completed, validation_status valid
    valid_with_warnings -> import_status completed, validation_status valid_with_warnings
    invalid             -> import_status failed,    validation_status invalid
    unsupported         -> import_status failed,    validation_status not_validated
"""
from __future__ import annotations

import logging
import re
import uuid
from dataclasses import dataclass
from typing import Any

from app.models.sbom import SbomDocument
from app.models.user import User
from app.modules.sbom.normalization.models import CanonicalSbom, Issue, ParseOutcome, ValidationResult
from app.modules.sbom.parsers import parse_sbom
from app.modules.sbom.repository import DuplicateDocument, SbomRepository
from app.modules.sbom.validation.limits import ParserLimits

log = logging.getLogger("vapt360.sbom")

_FILE_NAME_UNSAFE = re.compile(r"[^A-Za-z0-9._ ()+-]")
_MEDIA_TYPE = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$")
_MAX_ERROR_CODES_IN_AUDIT = 5


@dataclass(frozen=True)
class UploadedFile:
    file_name: str        # display label only (sanitised); never a path, never used for detection
    media_type: str | None  # as declared by the client; informational only
    content: bytes
    sha256: str

    @property
    def size(self) -> int:
        return len(self.content)


@dataclass(frozen=True)
class ImportResult:
    document: SbomDocument
    outcome: ParseOutcome

    @property
    def failed(self) -> bool:
        return self.document.import_status == "failed"


def clean_file_name(raw: str | None) -> str:
    """A short, ASCII-only display label: the basename of whatever the client
    sent, with every other character replaced. Safe in a Content-Disposition
    header as is."""
    name = (raw or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
    name = _FILE_NAME_UNSAFE.sub("_", name).strip(" .")[:200]
    return name or "sbom"


def clean_media_type(raw: str | None) -> str | None:
    value = (raw or "").split(";", 1)[0].strip().lower()
    return value if _MEDIA_TYPE.match(value) else None


def _issues(items: list[Issue]) -> list[dict[str, Any]]:
    return [i.model_dump(exclude_none=True) for i in items]


# ---------------------------------------------------------------- canonical -> rows

def document_for(sbom: CanonicalSbom, result: ValidationResult, *, document_id: uuid.UUID, project_id: uuid.UUID,
                 asset_id: uuid.UUID | None, user: User, upload: UploadedFile) -> SbomDocument:
    meta = sbom.metadata
    provenance = dict(meta.provenance)
    for key, values in (("authors", meta.authors), ("tools", meta.tools), ("suppliers", meta.suppliers)):
        if values and key not in provenance:
            provenance[key] = [v.model_dump(mode="json", exclude_none=True) for v in values]
    return SbomDocument(
        id=document_id, project_id=project_id, asset_id=asset_id, imported_by_id=user.id,
        file_name=upload.file_name, media_type=upload.media_type, file_size=upload.size,
        document_sha256=upload.sha256, content=upload.content,
        original_format=meta.original_format, serialization=meta.serialization,
        specification_version=meta.specification_version, document_name=meta.document_name,
        document_serial_number=meta.document_serial_number, document_namespace=meta.document_namespace,
        document_version=meta.document_version, source_created_at=meta.source_created_at, provenance=provenance,
        import_status="completed", validation_status=result.status,
        validation_errors=[], validation_warnings=_issues(result.warnings),
        component_count=len(sbom.components), dependency_count=len(sbom.dependencies),
    )


def component_rows(document: SbomDocument, sbom: CanonicalSbom) -> tuple[list[dict[str, Any]], dict[str, uuid.UUID]]:
    """Rows for sbom_components in source order, and source_reference -> id."""
    rows, ids = [], {}
    for c in sbom.components:
        component_id = uuid.uuid4()
        if c.source_reference is not None:
            ids[c.source_reference] = component_id
        rows.append({
            "id": component_id, "sbom_document_id": document.id, "project_id": document.project_id,
            "ordinal": c.ordinal, "source_reference": c.source_reference, "identity_key": c.identity_key,
            "name": c.name, "version": c.version, "group_name": c.group, "component_type": c.component_type,
            "purl": c.purl, "cpe": c.cpe, "supplier": c.supplier, "publisher": c.publisher, "description": c.description,
            "licenses": [x.model_dump(mode="json", exclude_none=True) for x in c.licenses],
            "checksums": [x.model_dump(mode="json", exclude_none=True) for x in c.checksums],
            "external_references": [x.model_dump(mode="json", exclude_none=True) for x in c.external_references],
            "component_metadata": c.metadata,
        })
    return rows, ids


class InconsistentResolution(RuntimeError):
    """A dependency's resolution status does not match the stored components
    (a parser defect). The import is rolled back rather than storing it."""


def dependency_rows(document: SbomDocument, sbom: CanonicalSbom, ids: dict[str, uuid.UUID]) -> list[dict[str, Any]]:
    rows = []
    for d in sbom.dependencies:
        source_resolved = d.resolution_status in ("resolved", "unresolved_target")
        target_resolved = d.resolution_status in ("resolved", "unresolved_source")
        source_id = ids.get(d.source_reference) if source_resolved else None
        target_id = ids.get(d.target_reference) if target_resolved else None
        if (source_id is None) == source_resolved or (target_id is None) == target_resolved:
            raise InconsistentResolution("dependency resolution does not match the document's components")
        rows.append({
            "id": uuid.uuid4(), "sbom_document_id": document.id, "project_id": document.project_id,
            "source_component_id": source_id, "target_component_id": target_id,
            "source_reference": d.source_reference, "target_reference": d.target_reference,
            "relationship_type": d.relationship_type, "resolution_status": d.resolution_status,
            "dependency_metadata": d.metadata,
        })
    return rows


# ---------------------------------------------------------------- pipeline

def parse_and_store(repo: SbomRepository, *, user: User, project_id: uuid.UUID, asset_id: uuid.UUID | None,
                    upload: UploadedFile, limits: ParserLimits) -> ImportResult:
    """Runs in a worker thread (execution.BoundedExecutor). Raises
    DuplicateDocument for a concurrent duplicate; everything else ends as a
    completed or failed document."""
    outcome = _parse(upload.content, limits)
    if outcome.result.is_valid and outcome.sbom is not None:
        return ImportResult(store_completed(repo, user=user, project_id=project_id, asset_id=asset_id,
                                            upload=upload, outcome=outcome), outcome)
    return ImportResult(store_failed(repo, user=user, project_id=project_id, asset_id=asset_id,
                                     upload=upload, outcome=outcome), outcome)


def _parse(content: bytes, limits: ParserLimits) -> ParseOutcome:
    try:
        return parse_sbom(content, limits=limits)
    except Exception as exc:    # a parser defect must not leak content or become a 500 with details
        log.error("SBOM parser raised %s; recorded as a failed import", type(exc).__name__)
        return ParseOutcome(result=ValidationResult(status="invalid", errors=[
            Issue(code="parser_error", message="the document could not be processed")]))


def store_completed(repo: SbomRepository, *, user: User, project_id: uuid.UUID, asset_id: uuid.UUID | None,
                    upload: UploadedFile, outcome: ParseOutcome) -> SbomDocument:
    sbom, result = outcome.sbom, outcome.result
    assert sbom is not None and result.is_valid
    document = document_for(sbom, result, document_id=uuid.uuid4(), project_id=project_id, asset_id=asset_id,
                            user=user, upload=upload)
    try:
        repo.add_document(document)                       # DuplicateDocument on the partial unique index
        components, ids = component_rows(document, sbom)
        dependencies = dependency_rows(document, sbom, ids)
        repo.insert_components(components)
        repo.insert_dependencies(dependencies)
        repo.record_audit(
            "sbom.imported", outcome="success", actor=user, project_id=project_id, asset_id=asset_id,
            detail=f"SBOM imported ({sbom.metadata.original_format} {sbom.metadata.specification_version}, "
                   f"{len(components)} components)",
            metadata={"document_id": str(document.id), "format": sbom.metadata.original_format,
                      "serialization": sbom.metadata.serialization,
                      "specification_version": sbom.metadata.specification_version,
                      "sha256": upload.sha256, "size_bytes": upload.size, "component_count": len(components),
                      "dependency_count": len(dependencies), "warning_count": len(result.warnings),
                      "unresolved_references": result.unresolved_reference_count, "validation_status": result.status},
        )
        repo.commit()
    except BaseException:
        repo.rollback()
        raise
    return document


def store_failed(repo: SbomRepository, *, user: User, project_id: uuid.UUID, asset_id: uuid.UUID | None,
                 upload: UploadedFile, outcome: ParseOutcome) -> SbomDocument:
    result = outcome.result
    document = SbomDocument(
        id=uuid.uuid4(), project_id=project_id, asset_id=asset_id, imported_by_id=user.id,
        file_name=upload.file_name, media_type=upload.media_type, file_size=upload.size, document_sha256=upload.sha256,
        content=None,                                   # failed imports never keep the file
        original_format=result.detected_format, serialization=result.serialization,
        specification_version=result.specification_version[:20] if result.specification_version else None,
        provenance={}, import_status="failed",
        validation_status="not_validated" if result.status == "unsupported" else "invalid",
        validation_errors=_issues(result.errors), validation_warnings=_issues(result.warnings),
        component_count=0, dependency_count=0,
    )
    try:
        repo.add_document(document)
        repo.record_audit(
            "sbom.import_failed", outcome="failure", actor=user, project_id=project_id, asset_id=asset_id,
            detail=f"SBOM import failed ({result.status})",
            metadata={"document_id": str(document.id), "result": result.status, "format": result.detected_format,
                      "specification_version": document.specification_version, "sha256": upload.sha256,
                      "size_bytes": upload.size,
                      "error_codes": ",".join(e.code for e in result.errors[:_MAX_ERROR_CODES_IN_AUDIT])},
        )
        repo.commit()
    except BaseException:
        repo.rollback()
        raise
    return document


def record_duplicate(repo: SbomRepository, *, user: User, project_id: uuid.UUID, asset_id: uuid.UUID | None,
                     upload: UploadedFile, existing_id: uuid.UUID | None) -> None:
    try:
        repo.record_audit(
            "sbom.import_duplicate", outcome="denied", actor=user, project_id=project_id, asset_id=asset_id,
            detail="SBOM upload refused: the same document is already imported in this project",
            metadata={"sha256": upload.sha256, "size_bytes": upload.size,
                      "existing_document_id": str(existing_id) if existing_id else None},
        )
        repo.commit()
    except BaseException:
        repo.rollback()
        raise


def record_download(repo: SbomRepository, *, user: User, document: SbomDocument) -> None:
    try:
        repo.record_audit("sbom.downloaded", outcome="success", actor=user, project_id=document.project_id,
                          asset_id=document.asset_id, detail="SBOM document downloaded",
                          metadata={"document_id": str(document.id), "sha256": document.document_sha256})
        repo.commit()
    except BaseException:
        repo.rollback()
        raise


__all__ = ["DuplicateDocument", "ImportResult", "UploadedFile", "clean_file_name", "clean_media_type", "parse_and_store",
           "record_download", "record_duplicate", "store_completed", "store_failed"]
