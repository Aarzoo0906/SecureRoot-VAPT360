"""Request/response schemas for OpenAPI specification import (Day 23)."""
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator



class SpecificationValidateRequest(BaseModel):
    """The document travels as a JSON text field: no multipart, no filenames,
    no filesystem. `format` may be omitted (detected from the first character)."""

    model_config = ConfigDict(extra="forbid")

    # No max_length here on purpose: a Pydantic length error would echo the
    # submitted document in the 422 body. The parser enforces MAX_DOCUMENT_BYTES
    # and reports it as a structured error without any content.
    content: str = Field(min_length=1)
    format: Literal["json", "yaml"] | None = None
    # Free-text note shown in the version history; never a path.
    label: str | None = Field(default=None, max_length=100)

    @field_validator("label")
    @classmethod
    def _clean_label(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = " ".join(value.split())
        return value or None


class SpecificationImportRequest(SpecificationValidateRequest):
    # The analyst confirms having reviewed servers/inventory/warnings; the server still re-validates everything.
    acknowledged: bool = False


class SpecificationArchiveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=3, max_length=200)

    @field_validator("reason")
    @classmethod
    def _clean(cls, value: str) -> str:
        value = " ".join(value.split())
        if len(value) < 3:
            raise ValueError("reason is required")
        return value


class IssueResponse(BaseModel):
    path: str
    message: str


class ServerResponse(BaseModel):
    url: str
    description: str | None
    kind: Literal["absolute", "relative", "template", "invalid"]
    origin: str | None
    comparison: str


class ValidationResultResponse(BaseModel):
    """Answer of the validate endpoint; nothing was stored."""

    valid: bool
    status: Literal["valid", "valid_with_warnings", "invalid"]
    spec_version: str
    title: str | None
    source_format: Literal["json", "yaml"]
    errors: list[IssueResponse]
    warnings: list[IssueResponse]
    summary: dict[str, Any]
    servers: list[ServerResponse]
    asset_target: str
    inventory_preview: list[dict[str, Any]]
    operation_count: int
    path_count: int
    redaction_count: int
    content_sha256: str
    submitted_sha256: str
    size_bytes: int


class SpecificationResponse(BaseModel):
    """Metadata of one stored version (never the document itself)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    asset_id: uuid.UUID
    project_id: uuid.UUID
    version: int
    source_format: str
    spec_version: str
    title: str | None
    label: str | None
    content_sha256: str
    submitted_sha256: str
    size_bytes: int
    validation_status: str
    validation_summary: dict[str, Any]
    servers: list[dict[str, Any]]
    path_count: int
    operation_count: int
    redaction_count: int
    created_by_id: uuid.UUID | None
    created_at: datetime
    superseded_at: datetime | None
    archived_at: datetime | None
    archived_by_id: uuid.UUID | None
    archive_reason: str | None
    is_current: bool


class SpecificationDocumentResponse(BaseModel):
    id: uuid.UUID
    version: int
    content_sha256: str
    redaction_count: int
    # The canonical, redacted document. The submitted text is never retained.
    document: dict[str, Any]


class InventoryPage(BaseModel):
    items: list[dict[str, Any]]
    total: int
    limit: int
    offset: int
