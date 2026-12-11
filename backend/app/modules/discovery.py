"""Module discovery endpoint (mounted only while at least one module is enabled).

    GET /api/v1/modules   any signed-in user   {"modules": [{key, name, description, version}]}

Authentication is the platform's own (`get_current_user`: valid, unrevoked
token of an active user in an active organisation); no other mechanism is
added. The answer is the same for every caller: it describes the deployment's
configuration, never tenant data, and lists enabled modules only. It is
built once when the router is mounted, from the same list that decided which
routers were mounted, so it can never advertise a module whose routes are
absent.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict

from app.api.deps import get_current_user
from app.models.user import User
from app.modules import FeatureModule


class ModuleInfo(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    key: str
    name: str
    description: str
    version: str


class ModuleList(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    modules: list[ModuleInfo]


def build_discovery_router(enabled: list[FeatureModule]) -> APIRouter:
    payload = ModuleList(modules=[ModuleInfo(**m.public_info()) for m in enabled])
    router = APIRouter(prefix="/modules", tags=["modules"])

    @router.get("", response_model=ModuleList)
    def list_modules(_current_user: User = Depends(get_current_user)) -> ModuleList:
        return payload

    return router
