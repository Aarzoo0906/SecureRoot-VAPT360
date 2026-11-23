"""Minimal client for the OWASP ZAP JSON API.

Standard library only (`urllib`), so no new dependency. Every call is a GET
to `<base>/JSON/<component>/<view|action>/<name>/` with the API key in the
`X-ZAP-API-Key` header, a hard timeout, and a bounded response size. The
client never builds commands and never touches the target itself; the ZAP
daemon does the crawling on its own network.

The API key is registered with the redaction layer the moment the client is
created, so it can never appear in error details, audit metadata or logs.
"""
from __future__ import annotations

import http.client
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from app.scanners.errors import (
    AdapterUnavailable,
    OutputParsingFailure,
    ScannerExecutionFailure,
)
from app.workers.redaction import register_secret

MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_ALLOWED_COMPONENTS = frozenset({"core", "context", "spider", "pscan", "alert"})
_FORBIDDEN_COMPONENTS = frozenset({"ascan", "script", "break", "replacer", "users", "forcedUser", "authentication"})


class ZapClient:
    def __init__(self, base_url: str, api_key: str, *, timeout_seconds: int = 30) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise AdapterUnavailable("ZAP API URL must be http(s)")
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self.timeout = timeout_seconds
        register_secret(api_key)

    def call(self, component: str, kind: str, name: str, /, **params: Any) -> dict[str, Any]:
        """One JSON API request. `kind` is "view" or "action"."""
        if component in _FORBIDDEN_COMPONENTS or component not in _ALLOWED_COMPONENTS:
            # Active scanning, scripting and auth components are unreachable by
            # construction, not just by convention.
            raise ScannerExecutionFailure(f"ZAP component '{component}' is not permitted by the baseline policy")
        if kind not in ("view", "action"):
            raise ScannerExecutionFailure("ZAP call kind must be view or action")
        query = urllib.parse.urlencode({k: str(v) for k, v in params.items() if v is not None})
        url = f"{self.base_url}/JSON/{component}/{kind}/{name}/"
        if query:
            url += "?" + query
        request = urllib.request.Request(url, headers={"X-ZAP-API-Key": self._api_key, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310 - fixed internal base URL
                body = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise ScannerExecutionFailure("ZAP rejected the API key") from None
            raise ScannerExecutionFailure(f"ZAP API returned HTTP {exc.code} for {component}/{name}") from None
        except http.client.RemoteDisconnected:
            # Verified against ZAP 2.17: a wrong or missing API key (or a
            # caller outside api.addrs) gets the connection closed without any
            # response. That is a rejection, not an outage.
            raise ScannerExecutionFailure("ZAP closed the connection without a response: API key rejected or caller address not permitted") from None
        except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise AdapterUnavailable(f"ZAP API unreachable at {self.base_url}: {type(reason).__name__}") from None
        if len(body) > MAX_RESPONSE_BYTES:
            raise OutputParsingFailure(f"ZAP response for {component}/{name} exceeds {MAX_RESPONSE_BYTES} bytes")
        try:
            payload = json.loads(body.decode("utf-8", "replace"))
        except json.JSONDecodeError as exc:
            raise OutputParsingFailure(f"ZAP returned invalid JSON for {component}/{name} at position {exc.pos}") from None
        if not isinstance(payload, dict):
            raise OutputParsingFailure(f"ZAP returned a non-object JSON body for {component}/{name}")
        if "code" in payload and "message" in payload and len(payload) <= 3:
            # ZAP's own error envelope: {"code": "...", "message": "...", "detail": "..."}
            raise ScannerExecutionFailure(f"ZAP error {payload.get('code')}: {payload.get('message')}")
        return payload
