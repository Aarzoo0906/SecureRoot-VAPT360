"""Request / response schemas for VEX (Phase 2B). Source text is returned as plain strings (never HTML)."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.sbom_vex import JUSTIFICATIONS

VexStatus = Literal["affected", "not_affected", "fixed", "under_investigation"]
Justification = Literal[JUSTIFICATIONS]  # type: ignore[valid-type]


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class DocumentOut(_Out):
    id: uuid.UUID
    project_id: uuid.UUID
    file_name: str
    media_type: str | None
    file_size: int
    document_sha256: str
    # queued/processing: asynchronous import in progress (Phase 2 completion, F); poll GET /documents/{id}.
    import_status: Literal["queued", "processing", "completed", "failed"]
    format: str | None
    spec_version: str | None
    source_document_id: str | None
    source_version: int | None
    author: str | None
    author_role: str | None
    publisher: str | None
    issued_at: datetime | None
    source_updated_at: datetime | None
    provenance: Literal["unverified"]
    lifecycle_status: Literal["active", "superseded", "withdrawn"]
    superseded_by_id: uuid.UUID | None
    withdrawn_at: datetime | None
    withdrawal_reason: str | None
    statement_count: int
    correlated_at: datetime | None
    uploaded_by_id: uuid.UUID | None
    created_at: datetime
    processing_started_at: datetime | None = None
    processing_finished_at: datetime | None = None
    error_code: str | None = None            # fixed code of a failed import (validation code, abandoned, import_failed)
    reimport_of_id: uuid.UUID | None = None  # the withdrawn document whose bytes this document re-imports (H)
    stalled: bool = False                    # queued/processing for longer than the abandonment limit (process restarted)


class DocumentDetail(DocumentOut):
    validation_errors: list[dict[str, Any]]
    validation_warnings: list[dict[str, Any]]
    correlation: dict[str, int] = {}


class DocumentPage(BaseModel):
    items: list[DocumentOut]
    total: int
    limit: int
    offset: int


class ComponentRef(BaseModel):
    identity_key: str
    match_method: str | None = None
    name: str | None = None
    version: str | None = None
    purl: str | None = None
    cpe: str | None = None


class StatementOut(_Out):
    id: uuid.UUID
    document_id: uuid.UUID
    ordinal: int
    vulnerability_id: str
    vulnerability_aliases: list[str]
    canonical_id: str
    vulnerability_resolution: str
    product_ref: str
    product_purl: str | None
    product_cpe: str | None
    status: str
    status_source: str
    justification: str | None
    justification_source: str | None
    impact_statement: str | None
    action_statement: str | None
    detail: str | None
    responses: list[str]
    statement_timestamp: datetime | None
    correlation_status: str
    correlation_reason: str | None
    document_format: str | None = None
    document_author: str | None = None
    document_lifecycle: str | None = None
    components: list[ComponentRef] = []


class StatementDetail(StatementOut):
    source_statement: dict[str, Any]


class StatementPage(BaseModel):
    items: list[StatementOut]
    total: int
    limit: int
    offset: int


class DecisionOut(_Out):
    id: uuid.UUID
    canonical_id: str
    identity_key: str
    status: str
    justification: str | None
    state: Literal["decided", "reopened"]
    comment: str | None
    evidence_refs: list[str]
    remediation: str | None
    statement_id: uuid.UUID | None
    statement_verdict: str | None
    decided_by_id: uuid.UUID | None
    version: int
    created_at: datetime
    updated_at: datetime


class DecisionEventOut(_Out):
    version: int
    action: str
    status: str
    justification: str | None
    state: str
    comment: str | None
    evidence_refs: list[str]
    remediation: str | None
    statement_id: uuid.UUID | None
    statement_verdict: str | None
    actor_id: uuid.UUID | None
    created_at: datetime


class DecisionHistory(BaseModel):
    decision: DecisionOut
    events: list[DecisionEventOut]


class PairStatement(BaseModel):
    id: str
    document_id: str
    status: str
    justification: str | None
    publisher: str
    effective_at: datetime | None
    imported_at: datetime
    superseded_by_newer: bool
    review: Literal["unreviewed", "accepted", "rejected"] = "unreviewed"     # by the current analyst decision


class PairOut(BaseModel):
    canonical_id: str
    identity_key: str
    component: ComponentRef | None = None
    match_class: str | None
    match_sources: list[str]
    statements: list[PairStatement]
    vex_status: str | None
    conflict: bool
    effective_status: str | None
    effective_source: Literal["analyst", "none"]            # M1: only an analyst decision is ever effective
    review_state: Literal["no_statement", "awaiting_review", "conflicting", "accepted", "rejected", "decided", "stale", "reopened"]
    decision: DecisionOut | None
    review_required: bool
    review_reasons: list[str]
    explanation: str


class ReconciliationPage(BaseModel):
    analysis_id: uuid.UUID | None
    analysis_completed_at: datetime | None
    items: list[PairOut]
    total: int
    limit: int
    offset: int
    counts: dict[str, int]


class Intelligence(BaseModel):
    canonical_id: str
    identifiers: dict[str, list[str]]
    sources: list[dict[str, Any]]
    latest_source_import_at: datetime | None
    catalogue_snapshot_at: datetime | None
    conflicts: list[dict[str, Any]]


class VulnerabilityVex(BaseModel):
    canonical_id: str
    pairs: list[PairOut]
    statements: list[StatementOut]
    intelligence: Intelligence


class ComponentVex(BaseModel):
    identity_key: str
    component: ComponentRef | None
    pairs: list[PairOut]
    statements: list[StatementOut]


class Overview(BaseModel):
    documents: dict[str, int]
    statements_by_status: dict[str, int]
    correlation: dict[str, int]
    components_by_status: dict[str, int]
    conflicts: int
    review_required: int
    unreviewed_matches: int
    awaiting_review: int = 0
    review_states: dict[str, int] = {}
    recent_documents: list[DocumentOut]
    correlation_stale: bool
    analysis_completed_at: datetime | None


class VexStatusOut(BaseModel):
    supported_formats: list[dict[str, str]]
    provenance: Literal["unverified"]
    signature_verification: bool
    documents: dict[str, int]
    latest_import_at: datetime | None
    latest_inventory_import_at: datetime | None
    correlation_stale: bool


# ---------------------------------------------------------------- requests

_TEXT = 4000


def _clean_refs(refs: list[str]) -> list[str]:
    out = []
    for r in refs:
        r = r.strip()
        if not r:
            continue
        if len(r) > 500:
            raise ValueError("an evidence reference is at most 500 characters")
        if "://" in r and not r.lower().startswith(("https://", "http://")):
            raise ValueError("evidence links must be http(s)")
        out.append(r)
    return out


class _DecisionFields(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: VexStatus
    justification: Justification | None = None
    comment: str | None = Field(default=None, max_length=_TEXT)
    evidence_refs: list[str] = Field(default_factory=list, max_length=20)
    remediation: str | None = Field(default=None, max_length=_TEXT)
    statement_id: uuid.UUID | None = None
    statement_verdict: Literal["accepted", "rejected"] | None = None

    @field_validator("evidence_refs")
    @classmethod
    def _refs(cls, v: list[str]) -> list[str]:
        return _clean_refs(v)

    @model_validator(mode="after")
    def _consistent(self):
        if self.status == "not_affected" and not self.justification and not (self.comment or "").strip():
            raise ValueError("not_affected needs a justification or a comment")
        if (self.statement_verdict is None) != (self.statement_id is None):
            raise ValueError("statement_id and statement_verdict go together")
        return self


class DecisionCreate(_DecisionFields):
    canonical_id: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9]{1,15}-[A-Za-z0-9._:-]{1,80}$", max_length=100)
    identity_key: str = Field(pattern=r"^[0-9a-f]{64}$")


class DecisionUpdate(_DecisionFields):
    expected_version: int = Field(ge=1)


class DecisionReopen(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1)
    comment: str | None = Field(default=None, max_length=_TEXT)


class WithdrawRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str | None = Field(default=None, max_length=500)
