"""Channel adapters: one pure ``build_request`` per service, and ``deliver`` which applies the egress policy and sends.

A ``Note`` carries a subject, a few plain-text lines and a link back to the platform. It never carries evidence,
request/response data or credentials. Nothing here logs a URL, a header or a body.
"""
from __future__ import annotations

import base64
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import httpx

from app.modules.notifications import egress
from app.modules.notifications.secrets import WEBHOOK_KINDS, ChannelSecret, SecretUnavailable, load_secret
from app.services import email_service

if TYPE_CHECKING:
    from app.core.config import Settings

MAX_SUBJECT = 200
MAX_LINES = 14


class ChannelError(Exception):
    """Fixed code only (never a URL, a status body or a token)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Note:
    event_key: str
    subject: str
    lines: tuple[str, ...] = ()
    link: str | None = None

    def text(self) -> str:
        parts = [self.subject[:MAX_SUBJECT], *self.lines[:MAX_LINES]]
        if self.link:
            parts.append(self.link)
        return "\n".join(parts)


@dataclass(frozen=True)
class HttpRequest:
    url: str = field(repr=False)
    json: dict[str, Any] = field(repr=False)
    headers: dict[str, str] = field(default_factory=dict, repr=False)


def _teams_card(note: Note) -> dict[str, Any]:
    body: list[dict[str, Any]] = [{"type": "TextBlock", "text": note.subject[:MAX_SUBJECT], "weight": "Bolder", "wrap": True}]
    body += [{"type": "TextBlock", "text": line, "wrap": True} for line in note.lines[:MAX_LINES]]
    card: dict[str, Any] = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                            "version": "1.4", "body": body}
    if note.link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in AutoInspect", "url": note.link}]
    return {"type": "message", "attachments": [
        {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}


def build_request(kind: str, secret: ChannelSecret, config: dict[str, Any], note: Note) -> HttpRequest:
    if secret.kind != kind:
        raise ChannelError("secret_kind_mismatch")
    if kind in ("slack", "zoho_cliq"):
        return HttpRequest(url=secret.url, json={"text": note.text()})
    if kind == "teams":
        return HttpRequest(url=secret.url, json=_teams_card(note))
    if kind == "jira":
        token = base64.b64encode(f"{secret.email}:{secret.api_token}".encode()).decode()
        fields = {"project": {"key": config.get("project_key")}, "summary": note.subject[:MAX_SUBJECT],
                  "description": note.text(), "issuetype": {"name": config.get("issue_type") or "Task"}}
        return HttpRequest(url=f"https://{secret.site}/rest/api/2/issue", json={"fields": fields},
                           headers={"Authorization": f"Basic {token}", "Accept": "application/json"})
    raise ChannelError("unsupported_kind")


def send_http(request: HttpRequest, *, allowed: tuple[str, ...], timeout: float,
              resolver: egress.Resolver = egress.system_resolver, transport: httpx.BaseTransport | None = None) -> None:
    try:
        egress.check_url(request.url, allowed, resolver)
    except egress.EgressRefused as exc:
        raise ChannelError(exc.code) from None
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, transport=transport) as client:
            response = client.post(request.url, json=request.json, headers=request.headers)
    except httpx.TimeoutException:
        raise ChannelError("timeout") from None
    except httpx.HTTPError:
        raise ChannelError("connection_failed") from None
    if not 200 <= response.status_code < 300:
        raise ChannelError(f"http_{response.status_code}")


Mailer = Callable[[str, str, str], None]


def deliver(*, kind: str, config: dict[str, Any], secret_ref: str | None, organization_id: uuid.UUID, note: Note,
            settings: "Settings", resolver: egress.Resolver = egress.system_resolver,
            transport: httpx.BaseTransport | None = None, mailer: Mailer | None = None) -> None:
    """Send one note through one channel. Raises ChannelError with a fixed code."""
    if kind == "email":
        recipients = [r for r in config.get("recipients", []) if isinstance(r, str)]
        if not recipients:
            raise ChannelError("no_recipients")
        send = mailer or email_service.deliver
        try:
            for recipient in recipients:
                send(recipient, f"[AutoInspect] {note.subject[:MAX_SUBJECT]}", note.text())
        except email_service.EmailNotConfigured:
            raise ChannelError("email_not_configured") from None
        except email_service.EmailDeliveryFailed:
            raise ChannelError("email_delivery_failed") from None
        return
    if kind not in WEBHOOK_KINDS and kind != "jira":
        raise ChannelError("unsupported_kind")
    try:
        secret = load_secret(settings.notification_secrets_dir, secret_ref, organization_id=organization_id, kind=kind)
    except SecretUnavailable as exc:
        raise ChannelError(exc.code) from None
    send_http(build_request(kind, secret, config, note), allowed=egress.parse_allowed_hosts(settings.notification_allowed_hosts),
              timeout=float(settings.notification_http_timeout_seconds), resolver=resolver, transport=transport)
