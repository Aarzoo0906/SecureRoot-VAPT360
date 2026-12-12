"""Notifications module definition (2026-12-12).

Enabled only when FEATURE_NOTIFICATIONS_ENABLED is true (default false). A disabled module mounts no routes and the
dispatcher command refuses to run, so nothing is ever sent. Needs migration f2c4e6a8b0d3.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from app.modules import FeatureModule

if TYPE_CHECKING:
    from fastapi import APIRouter

    from app.core.config import Settings


def _enabled(settings: "Settings") -> bool:
    return bool(settings.feature_notifications_enabled)


def _load_routers() -> "tuple[APIRouter, ...]":
    from app.modules.notifications.routes import router
    return (router,)


MODULE = FeatureModule(
    key="notifications",
    name="Notifications",
    description="Outbound notifications of findings, scans, reports and authorisations to email, Slack, Teams, Zoho Cliq and Jira",
    version="0.1.0",
    is_enabled=_enabled,
    load_routers=_load_routers,
)
