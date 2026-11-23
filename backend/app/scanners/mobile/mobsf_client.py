"""Minimal client for the MobSF v4.6.4 REST API (Day 2 mobile module).

Only the four calls the static workflow needs, against the internal service
(MOBSF_API_URL, reachable only from the worker on mobsf_control):

    POST /api/v1/upload       multipart `file`          -> {hash, scan_type, file_name}
    POST /api/v1/scan         form `hash`                -> full static report (JSON)
    POST /api/v1/scan_logs    form `hash`                -> {logs: [{timestamp, status, exception}]}
    POST /api/v1/delete_scan  form `hash`                -> {deleted: "yes"}

Behaviour verified in the Phase A2 lab (docs/mobsf-phase-a2-lab-report.md):
`re_scan` is NOT sent (re_scan=1 on a new hash persists nothing), `delete_scan`
is judged by its body (200 is returned even when nothing was deleted), and
the API key travels in `X-Mobsf-Api-Key` only. The key is never logged or
echoed in errors.

Long calls run in a helper thread so the worker's cancel token is observed
every second; a cancelled job closes the connection and stops waiting.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

import httpx

from app.scanners.errors import (
    AdapterUnavailable,
    ExecutionInterrupted,
    ExecutionTimeout,
    InvalidScannerOutput,
    ScannerExecutionFailure,
)
from app.workers.cancellation import current_token

MAX_RESPONSE_BYTES = 64 * 1024 * 1024   # a full static report is a few MiB; refuse absurd bodies


class MobsfClient:
    def __init__(self, base_url: str, api_key: str, *, transport: httpx.BaseTransport | None = None) -> None:
        self._base = base_url.rstrip("/")
        self._headers = {"X-Mobsf-Api-Key": api_key}
        self._transport = transport

    # ---- plumbing ------------------------------------------------------------
    def _post(self, path: str, *, timeout: float, data: dict[str, str] | None = None,
              files: dict[str, tuple[str, bytes, str]] | None = None, cancellable: bool = True) -> dict[str, Any]:
        """One POST, cancellable. Errors are mapped to adapter categories with
        user-safe text (never the key, never the response body)."""
        box: dict[str, Any] = {}
        client = httpx.Client(transport=self._transport, timeout=httpx.Timeout(timeout, connect=10.0))

        def call() -> None:
            try:
                box["response"] = client.post(f"{self._base}{path}", headers=self._headers, data=data, files=files)
            except BaseException as exc:   # handed back to the waiting thread below
                box["error"] = exc

        thread = threading.Thread(target=call, name=f"mobsf{path.replace('/', '-')}", daemon=True)
        thread.start()
        # Cleanup calls ignore cancellation: a cancelled job must still delete its scan.
        token = current_token() if cancellable else None
        deadline = time.monotonic() + timeout + 15
        try:
            while thread.is_alive():
                if token is not None and token.wait(1.0):
                    raise ExecutionInterrupted(f"execution interrupted: {token.reason or 'cancelled'}")
                if token is None:
                    thread.join(1.0)
                if time.monotonic() > deadline:
                    raise ExecutionTimeout(f"MobSF did not answer {path} in time")
        finally:
            if thread.is_alive():
                client.close()   # abandons the in-flight request; the thread ends with an error
            thread.join(5.0)
            client.close()

        error = box.get("error")
        if isinstance(error, httpx.TimeoutException):
            raise ExecutionTimeout(f"MobSF did not answer {path} in time")
        if isinstance(error, httpx.ConnectError):
            raise AdapterUnavailable("MobSF service is not reachable (is the mobsf container running?)")
        if isinstance(error, httpx.HTTPError):
            raise ScannerExecutionFailure(f"MobSF request {path} failed: {type(error).__name__}")
        if error is not None:
            raise error
        response: httpx.Response = box["response"]
        if response.status_code in (401, 403):
            raise AdapterUnavailable("MobSF rejected the API key (MOBSF_API_KEY does not match the service)")
        if response.status_code >= 500:
            raise ScannerExecutionFailure(f"MobSF returned HTTP {response.status_code} for {path}")
        if len(response.content) > MAX_RESPONSE_BYTES:
            raise InvalidScannerOutput(f"MobSF response to {path} exceeds the size limit")
        try:
            body = response.json()
        except ValueError:
            raise InvalidScannerOutput(f"MobSF returned non-JSON for {path} (HTTP {response.status_code})") from None
        if response.status_code >= 400:
            message = str(body.get("error") or body.get("message") or "") if isinstance(body, dict) else ""
            raise ScannerExecutionFailure(f"MobSF refused {path} (HTTP {response.status_code}){': ' + message[:150] if message else ''}")
        if not isinstance(body, dict):
            raise InvalidScannerOutput(f"MobSF returned an unexpected document for {path}")
        return body

    # ---- API -------------------------------------------------------------------
    def upload(self, file_name: str, content: bytes, *, timeout: float) -> dict[str, Any]:
        return self._post("/api/v1/upload", timeout=timeout,
                          files={"file": (file_name, content, "application/octet-stream")})

    def scan(self, md5: str, *, timeout: float) -> dict[str, Any]:
        return self._post("/api/v1/scan", timeout=timeout, data={"hash": md5})

    def scan_logs(self, md5: str, *, timeout: float = 60) -> list[dict[str, Any]]:
        body = self._post("/api/v1/scan_logs", timeout=timeout, data={"hash": md5})
        logs = body.get("logs")
        return [entry for entry in logs if isinstance(entry, dict)] if isinstance(logs, list) else []

    def delete_scan(self, md5: str, *, timeout: float = 60) -> bool:
        body = self._post("/api/v1/delete_scan", timeout=timeout, data={"hash": md5}, cancellable=False)
        return body.get("deleted") == "yes"


ClientFactory = Callable[[str, str], MobsfClient]
