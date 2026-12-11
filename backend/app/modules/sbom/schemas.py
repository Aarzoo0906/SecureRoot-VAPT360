"""SBOM API response models (checkpoint 3B).

None of them has a `content` field: the original bytes are only ever
returned by the download endpoint, never inside JSON.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class _FromRow(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class SbomDocumentSummary(_FromRow):
    id: uuid.UUID
    project_id: uuid.UUID
    asset_id: uuid.UUID | None
    file_name: str
    media_type: str | None
    file_size: int
    document_sha256: str
    original_format: str | None
    serialization: str | None
    specification_version: str | None
    document_name: str | None
    import_status: str
    validation_status: str
    component_count: int
    dependency_count: int
    imported_by_id: uuid.UUID | None
    imported_at: datetime
    archived_at: datetime | None


class SbomDocumentDetail(SbomDocumentSummary):
    document_serial_number: str | None
    document_namespace: str | None
    document_version: int | None
    source_created_at: datetime | None
    provenance: dict[str, Any]
    validation_errors: list[dict[str, Any]]
    validation_warnings: list[dict[str, Any]]
    created_at: datetime
    updated_at: datetime


class SbomDocumentPage(BaseModel):
    items: list[SbomDocumentSummary]
    total: int
    limit: int
    offset: int


class SbomComponentResponse(_FromRow):
    id: uuid.UUID
    sbom_document_id: uuid.UUID
    ordinal: int
    source_reference: str | None
    identity_key: str
    name: str
    version: str | None
    group_name: str | None
    component_type: str | None
    purl: str | None
    cpe: str | None
    supplier: str | None
    publisher: str | None
    description: str | None
    licenses: list[Any]
    checksums: list[Any]
    external_references: list[Any]
    component_metadata: dict[str, Any]


class SbomComponentPage(BaseModel):
    items: list[SbomComponentResponse]
    total: int
    limit: int
    offset: int


class SbomDependencyResponse(_FromRow):
    id: uuid.UUID
    sbom_document_id: uuid.UUID
    source_component_id: uuid.UUID | None
    target_component_id: uuid.UUID | None
    source_reference: str
    target_reference: str
    relationship_type: str
    resolution_status: str
    dependency_metadata: dict[str, Any]


class SbomDependencyPage(BaseModel):
    items: list[SbomDependencyResponse]
    total: int
    limit: int
    offset: int


# ---------------------------------------------------------------- project-wide inventory (checkpoint 5A)
# One entry per identity_key (a component at one version) over the project's
# active documents; display fields come from the most recent occurrence.

class SbomInventoryLicense(BaseModel):
    kind: str
    value: str


class SbomInventoryChecksum(BaseModel):
    algorithm: str
    value: str


class SbomInventoryItem(BaseModel):
    identity_key: str
    name: str
    group_name: str | None
    version: str | None
    component_type: str | None
    purl: str | None
    document_count: int
    occurrence_count: int
    licenses: list[SbomInventoryLicense]
    licenses_truncated: bool
    first_seen_at: datetime
    last_seen_at: datetime


class SbomInventoryPage(BaseModel):
    items: list[SbomInventoryItem]
    total: int
    limit: int
    offset: int


class SbomComponentVersion(BaseModel):
    identity_key: str
    version: str | None
    purl: str | None
    document_count: int
    last_seen_at: datetime


class SbomComponentOccurrence(BaseModel):
    component_id: uuid.UUID
    sbom_document_id: uuid.UUID
    document_name: str | None
    file_name: str
    original_format: str | None
    serialization: str | None
    specification_version: str | None
    asset_id: uuid.UUID | None
    asset_name: str | None
    imported_at: datetime
    ordinal: int
    source_reference: str | None
    name: str
    version: str | None
    group_name: str | None
    component_type: str | None
    purl: str | None
    cpe: str | None
    licenses: list[Any]
    checksums: list[Any]


class SbomComponentOccurrencePage(BaseModel):
    items: list[SbomComponentOccurrence]
    total: int
    limit: int
    offset: int


class SbomInventoryComponentDetail(SbomInventoryItem):
    cpe: str | None
    supplier: str | None
    publisher: str | None
    description: str | None
    checksums: list[SbomInventoryChecksum]
    checksums_truncated: bool
    other_versions: list[SbomComponentVersion]
    other_versions_truncated: bool
    occurrences: SbomComponentOccurrencePage


class SbomInventoryRelationship(BaseModel):
    relationship_type: str
    # "unresolved": the related end is not a component of its document; only the raw reference is known.
    resolution: str
    related_identity_key: str | None
    related_reference: str
    related_name: str | None
    related_version: str | None
    related_group_name: str | None
    related_component_type: str | None
    related_purl: str | None
    document_count: int


class SbomInventoryRelationshipPage(BaseModel):
    direction: str
    items: list[SbomInventoryRelationship]
    total: int
    limit: int
    offset: int
