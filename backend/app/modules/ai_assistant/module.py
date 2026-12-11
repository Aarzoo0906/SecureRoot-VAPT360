"""AI assistant module definition (2026-12-11).

Enabled only when FEATURE_AI_ASSISTANT_ENABLED is true (default false). A disabled module mounts no routes, so
the API, its OpenAPI document and the browser are unchanged. Enabling it without an Anthropic key or model is
safe: the routes answer 503 "not configured" and the rest of the platform works as before. No migration.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from app.modules import FeatureModule

if TYPE_CHECKING:
    from fastapi import APIRouter

    from app.core.config import Settings


def _enabled(settings: "Settings") -> bool:
    return bool(settings.feature_ai_assistant_enabled)


def _load_routers() -> "tuple[APIRouter, ...]":
    from app.modules.ai_assistant.routes import router
    return (router,)


MODULE = FeatureModule(
    key="ai-assistant",
    name="AI Assistant",
    description="Advisory AI explanations, remediation guidance and summaries of recorded findings (Anthropic Claude)",
    version="0.1.0",
    is_enabled=_enabled,
    load_routers=_load_routers,
)
