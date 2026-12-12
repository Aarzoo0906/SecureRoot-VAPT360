"""Request and response models of the AI assistant routes (2026-12-11)."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

Feature = Literal["explain", "remediation", "finding_summary", "executive_summary", "attack_path"]


class ScopeRequest(BaseModel):
    """Summaries: one project, or (null) every project the caller can read."""

    model_config = ConfigDict(extra="forbid")
    project_id: uuid.UUID | None = None


class AiUsage(BaseModel):
    input_tokens: int | None = None
    output_tokens: int | None = None


class AiScope(BaseModel):
    finding_id: uuid.UUID | None = None
    project_id: uuid.UUID | None = None
    findings_total: int | None = None
    findings_sent: int | None = None


class AiAnswer(BaseModel):
    feature: Feature
    # Plain text. The browser renders it as text, never as HTML.
    content: str
    # False only for the deterministic "nothing recorded" answer, which is produced without calling the model.
    ai_generated: bool
    empty: bool = False
    disclaimer: str
    model: str | None = None
    generated_at: datetime
    # The model stopped at the output limit; the answer is incomplete.
    truncated: bool = False
    # CVE/CWE identifiers in the answer that were not present in the data sent (possible model invention).
    unverified_identifiers: list[str] = []
    scope: AiScope
    usage: AiUsage | None = None


class AiStatus(BaseModel):
    enabled: bool = True
    configured: bool
    model: str | None
    reason: str | None = None


class AiModelCheck(BaseModel):
    model: str
    available: bool
    display_name: str | None = None
