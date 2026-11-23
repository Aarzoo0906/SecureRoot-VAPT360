"""Tenant ownership consistency (2026-11-23).

A project ALWAYS belongs to its client's organisation; this is enforced in the
database by the composite FK projects(client_id, organization_id) ->
clients(id, organization_id) and set here automatically on flush, so no code
path can create a project in the wrong tenant. A client created without an
explicit organisation takes its creator's organisation (services always pass
it explicitly; this only removes a footgun).
"""
from __future__ import annotations

from sqlalchemy import event
from sqlalchemy.orm import Session

_installed = False


def _apply(session: Session, flush_context, instances) -> None:  # noqa: ARG001
    from app.models.client import Client
    from app.models.project import Project
    from app.models.user import User

    for obj in list(session.new) + list(session.dirty):
        if isinstance(obj, Client) and obj.organization_id is None and obj.created_by_id is not None:
            creator = session.get(User, obj.created_by_id)
            if creator is not None:
                obj.organization_id = creator.organization_id
        elif isinstance(obj, Project) and obj.client_id is not None:
            client = session.get(Client, obj.client_id)
            if client is not None and obj.organization_id != client.organization_id:
                obj.organization_id = client.organization_id


def install() -> None:
    global _installed
    if not _installed:
        event.listen(Session, "before_flush", _apply)
        _installed = True
