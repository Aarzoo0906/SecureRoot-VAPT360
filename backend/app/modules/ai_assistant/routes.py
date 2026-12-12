"""AI assistant routes (2026-12-11). Mounted only when FEATURE_AI_ASSISTANT_ENABLED is true.

    GET  /ai/status                          any organisation role: is the assistant configured? (no network call)
    POST /ai/status/verify                   organisation admin: does the configured model exist for the key?
    POST /ai/findings/{finding_id}/explain        analyst/admin with read access to the finding's project
    POST /ai/findings/{finding_id}/remediation    analyst/admin with read access to the finding's project
    POST /ai/findings/summary      {project_id?}  analyst/admin; one project or every visible project
    POST /ai/executive-summary     {project_id?}  analyst/admin; one project or every visible project
    POST /ai/attack-paths          {project_id?}  analyst/admin; attack-path and vulnerability analysis (2026-12-12)

Order of checks on every generating route: role -> project access (404 hides existence) -> configuration (503,
consumes no budget) -> "nothing recorded" short-circuit (no model call, no budget) -> per-user and per-organisation
rate limits (429) -> one model call. The database transaction is closed before the outbound call so a slow model
never holds a pooled connection. Each call is audited (feature, model, token counts; never prompt or answer text).

The routes only read. Nothing here can change a finding, a status, a role or a scan, whatever the model writes.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session, joinedload

from app.api.access import ensure_project, ensure_resource
from app.api.deps import require_admin, require_analyst_or_admin, require_tenant_member
from app.core import rate_limit
from app.core.config import get_settings
from app.db.session import get_db
from app.models.finding import Finding
from app.models.user import User
from app.modules.ai_assistant import prompts, service
from app.modules.ai_assistant import schemas as s
from app.modules.ai_assistant.gateway import AiError, configuration_state, gateway, resolve_api_key, resolve_config
from app.services import audit_service

router = APIRouter(prefix="/ai", tags=["ai-assistant"])


def _http(error: AiError) -> HTTPException:
    headers = {"Retry-After": str(error.retry_after)} if error.retry_after else None
    return HTTPException(error.status, {"code": error.code, "message": error.message}, headers=headers)


def _require_configured() -> None:
    settings = get_settings()
    try:
        resolve_config(settings)
        resolve_api_key(settings)
    except AiError as exc:
        raise _http(exc) from None


def _budget(user: User) -> None:
    rate_limit.enforce(rate_limit.AI_REQUEST, str(user.id))
    if user.organization_id is not None:
        rate_limit.enforce(rate_limit.AI_ORGANIZATION, str(user.organization_id))


def _audit(db: Session, user: User, feature: str, *, outcome: str, project_id: uuid.UUID | None,
           metadata: dict[str, Any]) -> None:
    audit_service.record(db, f"ai.{feature}", outcome=outcome, actor=user, project_id=project_id,
                         detail=f"AI {feature.replace('_', ' ')} {'generated' if outcome == 'success' else 'failed'}",
                         metadata={"feature": feature, **metadata})
    db.commit()


def _generate(db: Session, user: User, feature: s.Feature, data: dict[str, Any], scope: s.AiScope,
              audit_project: uuid.UUID | None) -> s.AiAnswer:
    user_content = prompts.build_user_content(feature, data)
    # End the (read-only) transaction so the pooled connection is released during the outbound call. The session
    # uses expire_on_commit=False, so loaded objects stay usable; RLS context is re-applied on the next transaction.
    db.commit()
    try:
        result = gateway.complete(feature=feature, system=prompts.SYSTEM_PROMPT, user_content=user_content)
    except AiError as exc:
        _audit(db, user, feature, outcome="failure", project_id=audit_project, metadata={"error_code": exc.code})
        raise _http(exc) from None
    content = prompts.clean_answer(result.text)
    unverified = prompts.unverified_identifiers(content, user_content)
    _audit(db, user, feature, outcome="success", project_id=audit_project, metadata={
        "model": result.model, "usage_input": result.input_tokens, "usage_output": result.output_tokens,
        "truncated": result.truncated, "unverified_identifiers": len(unverified), "request_id": result.request_id,
    })
    return s.AiAnswer(feature=feature, content=content, ai_generated=True, disclaimer=prompts.DISCLAIMER,
                      model=result.model, generated_at=datetime.now(UTC), truncated=result.truncated,
                      unverified_identifiers=unverified, scope=scope,
                      usage=s.AiUsage(input_tokens=result.input_tokens, output_tokens=result.output_tokens))


def _nothing_recorded(feature: s.Feature, scope: s.AiScope, scans: dict[str, Any] | None = None) -> s.AiAnswer:
    return s.AiAnswer(feature=feature, content=service.nothing_recorded_text(feature, scans), ai_generated=False,
                      empty=True, disclaimer=prompts.DISCLAIMER, generated_at=datetime.now(UTC), scope=scope)


@router.get("/status", response_model=s.AiStatus)
def ai_status(_: User = Depends(require_tenant_member)):
    configured, reason = configuration_state()
    return s.AiStatus(configured=configured, model=get_settings().anthropic_model, reason=reason)


@router.post("/status/verify", response_model=s.AiModelCheck)
def verify_model(current_user: User = Depends(require_admin)):
    _require_configured()
    _budget(current_user)
    try:
        return s.AiModelCheck(**gateway.verify_model())
    except AiError as exc:
        raise _http(exc) from None


def _finding_feature(feature: s.Feature, finding_id: uuid.UUID, user: User, db: Session) -> s.AiAnswer:
    ensure_resource(db, user, Finding, finding_id, not_found="Finding not found")
    _require_configured()
    finding = db.get(Finding, finding_id, options=[joinedload(Finding.asset)])
    if finding is None:  # pragma: no cover - ensure_resource already checked
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    data = service.finding_context(db, finding)
    project_id = finding.project_id
    _budget(user)
    return _generate(db, user, feature, data, s.AiScope(finding_id=finding_id, project_id=project_id,
                                                        findings_total=1, findings_sent=1), project_id)


@router.post("/findings/{finding_id}/explain", response_model=s.AiAnswer)
def explain_finding(finding_id: uuid.UUID, current_user: User = Depends(require_analyst_or_admin),
                    db: Session = Depends(get_db)):
    return _finding_feature("explain", finding_id, current_user, db)


@router.post("/findings/{finding_id}/remediation", response_model=s.AiAnswer)
def remediation_guidance(finding_id: uuid.UUID, current_user: User = Depends(require_analyst_or_admin),
                         db: Session = Depends(get_db)):
    return _finding_feature("remediation", finding_id, current_user, db)


@router.post("/findings/summary", response_model=s.AiAnswer)
def findings_summary(body: s.ScopeRequest, current_user: User = Depends(require_analyst_or_admin),
                     db: Session = Depends(get_db)):
    if body.project_id is not None:
        ensure_project(db, current_user, body.project_id)
    _require_configured()
    data, total, sent = service.summary_context(db, current_user, body.project_id)
    scope = s.AiScope(project_id=body.project_id, findings_total=total, findings_sent=sent)
    if total == 0:
        return _nothing_recorded("finding_summary", scope)
    _budget(current_user)
    return _generate(db, current_user, "finding_summary", data, scope, body.project_id)


@router.post("/executive-summary", response_model=s.AiAnswer)
def executive_summary(body: s.ScopeRequest, current_user: User = Depends(require_analyst_or_admin),
                      db: Session = Depends(get_db)):
    if body.project_id is not None:
        ensure_project(db, current_user, body.project_id)
    _require_configured()
    data, total, sent = service.executive_context(db, current_user, body.project_id)
    scope = s.AiScope(project_id=body.project_id, findings_total=total, findings_sent=sent)
    if total == 0:
        return _nothing_recorded("executive_summary", scope, data.get("assessment_activity"))
    _budget(current_user)
    return _generate(db, current_user, "executive_summary", data, scope, body.project_id)


@router.post("/attack-paths", response_model=s.AiAnswer)
def attack_path_analysis(body: s.ScopeRequest, current_user: User = Depends(require_analyst_or_admin),
                         db: Session = Depends(get_db)):
    if body.project_id is not None:
        ensure_project(db, current_user, body.project_id)
    _require_configured()
    data, total, sent = service.attack_path_context(db, current_user, body.project_id)
    scope = s.AiScope(project_id=body.project_id, findings_total=total, findings_sent=sent)
    if total == 0:
        return _nothing_recorded("attack_path", scope)
    _budget(current_user)
    return _generate(db, current_user, "attack_path", data, scope, body.project_id)
