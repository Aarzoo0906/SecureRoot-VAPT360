"""Container scanning API schemas (Phase 3). Requests are closed (extra="forbid"); responses never carry a credential,
a token, SBOM bytes or a file path."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.modules.container.credentials import CREDENTIAL_REF
from app.modules.container.reference import InvalidReference, normalise_registry

AuthMode = Literal["anonymous", "secret_ref"]
RegistryStatus = Literal["ok", "not_registered", "disabled", "not_allowed_by_operator", "invalid_reference"]


def _host(value: str) -> str:
    try:
        return normalise_registry(value)
    except InvalidReference as exc:
        raise ValueError(str(exc)) from None


def _ref(value: str | None) -> str | None:
    if value is not None and not CREDENTIAL_REF.match(value):
        raise ValueError("credential_ref must be a secret NAME: 1-64 of a-z, 0-9, '_' and '-' (never the credential)")
    return value


class RegistryCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    host: str = Field(min_length=1, max_length=260)
    auth_mode: AuthMode = "anonymous"
    credential_ref: str | None = Field(default=None, max_length=64)
    is_enabled: bool = True

    _h = field_validator("host")(lambda cls, v: _host(v))
    _r = field_validator("credential_ref")(lambda cls, v: _ref(v))

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value:
            raise ValueError("name must not be blank")
        return value

    @model_validator(mode="after")
    def _auth(self) -> "RegistryCreate":
        if self.auth_mode == "anonymous" and self.credential_ref is not None:
            raise ValueError("an anonymous registry takes no credential_ref")
        if self.auth_mode == "secret_ref" and self.credential_ref is None:
            raise ValueError("auth_mode secret_ref needs credential_ref (the name of the operator's secret file)")
        return self


class RegistryUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=100)
    auth_mode: AuthMode | None = None
    credential_ref: str | None = Field(default=None, max_length=64)
    is_enabled: bool | None = None

    _r = field_validator("credential_ref")(lambda cls, v: _ref(v))


class RegistryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    host: str
    auth_mode: AuthMode
    credential_ref: str | None
    is_enabled: bool
    operator_allowed: bool = False
    created_at: datetime
    updated_at: datetime


class RegistryActivityJob(BaseModel):
    """A container scan job against this registry, as the registry detail shows it (sanitised message only)."""
    id: uuid.UUID
    project_id: uuid.UUID
    image_reference: str
    status: str
    outcome: str | None
    error_message: str | None
    created_at: datetime
    finished_at: datetime | None


class RegistryDetail(RegistryOut):
    """2026-12-10: one registry with ownership, effective status and derived activity (no credential material)."""
    organization_id: uuid.UUID
    status: Literal["ok", "disabled", "not_allowed_by_operator"]
    image_count: int = 0
    successful_scan_count: int = 0
    # The newest scan result stored for this host in the organisation: a result exists only after a verified pull.
    last_successful_access_at: datetime | None = None
    latest_job: RegistryActivityJob | None = None
    latest_failure: RegistryActivityJob | None = None


class ScanResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_job_id: uuid.UUID
    image_reference: str
    tag: str | None
    requested_digest: str | None
    resolved_digest: str
    index_digest: str | None
    manifest_digest: str
    config_digest: str
    manifest_media_type: str
    platform: str
    layer_count: int
    compressed_bytes: int
    uncompressed_bytes: int
    scanner: str
    scanner_version: str | None
    sbom_format: str
    sbom_sha256: str
    sbom_size: int
    import_status: Literal["pending", "imported", "failed"]
    import_error_code: str | None
    sbom_document_id: uuid.UUID | None
    imported_at: datetime | None
    created_at: datetime
    digest_changed: bool = False               # tag drift against the previous result of this image


class ImageDigestOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    digest: str
    platform: str
    tag: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    sbom_document_id: uuid.UUID | None
    component_count: int | None
    current: bool = False


class JobOut(BaseModel):
    id: uuid.UUID
    status: str
    outcome: str | None
    error_message: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ImageFindings(BaseModel):
    """Active findings (open, confirmed, in progress) of the image asset in Finding Management, by severity."""
    open: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0


class ImageSummary(BaseModel):
    asset_id: uuid.UUID
    name: str
    reference: str
    registry: str | None
    repository: str | None
    tag: str | None
    pinned_digest: str | None
    registry_status: RegistryStatus
    criticality: str | None
    exposure: str | None
    current_digest: str | None
    sbom_document_id: uuid.UUID | None
    component_count: int | None
    latest_result: ScanResultOut | None
    latest_job: JobOut | None
    findings: ImageFindings | None = None


class ImageDetail(ImageSummary):
    results: list[ScanResultOut]
    digests: list[ImageDigestOut]
    jobs: list[JobOut]


class ImageList(BaseModel):
    items: list[ImageSummary]
    total: int
    limit: int
    offset: int
    feature: dict[str, bool]


class AnalysisStart(BaseModel):
    started: bool
    analysis_id: uuid.UUID | None = None
    code: str | None = None


class ImportOut(BaseModel):
    result: ScanResultOut
    document_id: uuid.UUID | None
    archived_document_ids: list[uuid.UUID]
    analysis: AnalysisStart | None
