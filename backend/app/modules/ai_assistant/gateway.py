"""The single gateway to the Anthropic Messages API (2026-12-11).

Every AI feature calls `gateway.complete()`; no route builds its own client. The gateway:

* resolves the API key at request time from ANTHROPIC_API_KEY or ANTHROPIC_API_KEY_FILE (never at import, never
  logged, never returned) and the model from ANTHROPIC_MODEL (no built-in default);
* keeps one SDK client per key (rebuilt only when the key changes, e.g. after rotation);
* maps every SDK failure to an `AiError` with a stable code, an HTTP status for the route and a message that is
  safe to show in the browser (no key, no upstream response body);
* refuses empty, refused or malformed answers instead of passing them on.

Logging records the feature, model, outcome, latency, token usage and Anthropic request id only: never prompts,
answers, finding data or credentials.
"""
from __future__ import annotations

import hashlib
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.core.config import Settings, get_settings
from app.workers.redaction import register_secret

log = logging.getLogger("vapt360.ai")

# Models for which the skill-documented server-side refusal fallback is requested ("default" routing by refusal
# category, beta server-side-fallback-2026-07-01). Other models are called on the stable endpoint unchanged.
FALLBACK_MODELS = frozenset({"claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5",
                             "claude-sonnet-5-5"})
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AiError(Exception):
    """A failure the routes turn into an HTTP error. `message` is safe for the browser."""

    def __init__(self, code: str, status: int, message: str, *, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.message = message
        self.retry_after = retry_after


def not_configured(message: str) -> AiError:
    return AiError("ai_not_configured", 503, message)


@dataclass(frozen=True)
class AiResult:
    text: str
    model: str
    stop_reason: str | None
    truncated: bool
    input_tokens: int | None
    output_tokens: int | None
    request_id: str | None
    latency_ms: int


@dataclass(frozen=True)
class AiConfig:
    model: str
    effort: str | None
    max_tokens: int


def resolve_api_key(settings: Settings) -> str:
    if settings.anthropic_api_key:
        return settings.anthropic_api_key
    path = settings.anthropic_api_key_file
    if not path:
        raise not_configured("The AI assistant is not configured: no Anthropic API key is set on the server.")
    try:
        value = Path(path).read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        raise not_configured("The AI assistant is not configured: ANTHROPIC_API_KEY_FILE cannot be read.") from None
    if not value:
        raise not_configured("The AI assistant is not configured: ANTHROPIC_API_KEY_FILE is empty.")
    return value


def resolve_config(settings: Settings) -> AiConfig:
    if not settings.anthropic_model:
        raise not_configured("The AI assistant is not configured: ANTHROPIC_MODEL is not set.")
    return AiConfig(model=settings.anthropic_model, effort=settings.anthropic_effort,
                    max_tokens=settings.anthropic_max_tokens)


def configuration_state(settings: Settings | None = None) -> tuple[bool, str | None]:
    """(configured, reason). Checks presence and readability only; no network call."""
    settings = settings or get_settings()
    try:
        resolve_api_key(settings)
        resolve_config(settings)
    except AiError as exc:
        return False, exc.message
    return True, None


def _default_factory(api_key: str, settings: Settings) -> Any:
    try:
        import anthropic
    except ImportError:  # pragma: no cover - the dependency is pinned in requirements.txt
        raise not_configured("The AI assistant is not available: the Anthropic SDK is not installed.") from None
    # The key is passed explicitly so the server never falls back to a developer's local `ant auth login`
    # profile or any other ambient credential.
    return anthropic.Anthropic(api_key=api_key, timeout=float(settings.anthropic_timeout_seconds),
                               max_retries=settings.anthropic_max_retries)


def _retry_after(exc: Any) -> int | None:
    try:
        value = exc.response.headers.get("retry-after")
        return max(1, int(float(value))) if value else None
    except Exception:  # noqa: BLE001 - a missing or odd header only loses the hint
        return None


def map_sdk_error(exc: BaseException) -> AiError:
    """Most specific first: several SDK classes inherit from each other (see the SDK error table)."""
    if isinstance(exc, AiError):
        return exc
    try:
        import anthropic
    except ImportError:  # pragma: no cover
        return AiError("ai_upstream_error", 502, "The AI request failed unexpectedly.")
    if isinstance(exc, anthropic.AuthenticationError):
        return AiError("ai_auth_failed", 502, "The Anthropic API rejected the server's API key (invalid, revoked "
                       "or expired). An administrator must update the key.")
    if isinstance(exc, anthropic.PermissionDeniedError):
        return AiError("ai_permission_denied", 502, "The server's Anthropic API key is not permitted to use the "
                       "configured model or feature.")
    if isinstance(exc, anthropic.NotFoundError):
        return AiError("ai_model_unavailable", 502, "The configured AI model was not found or is not available "
                       "to this Anthropic account. An administrator must check ANTHROPIC_MODEL.")
    if isinstance(exc, getattr(anthropic, "EnforcedSpendLimitReachedError", ())):
        return AiError("ai_billing", 502, "The Anthropic account has reached its spend limit. AI features are "
                       "unavailable until an administrator raises the limit.")
    if isinstance(exc, anthropic.RateLimitError):
        return AiError("ai_upstream_rate_limited", 503, "The AI service is rate limiting this account. Try again "
                       "shortly.", retry_after=_retry_after(exc))
    if isinstance(exc, anthropic.APITimeoutError):      # subclass of APIConnectionError: before it
        return AiError("ai_timeout", 504, "The AI service did not answer in time. Try again.")
    if isinstance(exc, anthropic.APIConnectionError):
        return AiError("ai_unreachable", 503, "The AI service could not be reached from the server.")
    if isinstance(exc, anthropic.APIStatusError):
        status = getattr(exc, "status_code", None) or 0
        kind = getattr(exc, "type", None)
        text = str(getattr(exc, "message", "") or "").lower()
        if status == 402 or kind == "billing_error" or "credit balance" in text:
            return AiError("ai_billing", 502, "The Anthropic account has no remaining credit or a billing "
                           "problem. An administrator must resolve it in the Anthropic Console.")
        if status == 413:
            return AiError("ai_input_too_large", 422, "The data for this request is too large for the AI model.")
        if status >= 500:
            return AiError("ai_unavailable", 503, "The AI service is temporarily unavailable or overloaded. "
                           "Try again shortly.")
        return AiError("ai_bad_request", 502, "The AI service rejected the request. An administrator should "
                       "check the model configuration.")
    if isinstance(exc, anthropic.AnthropicError):
        return AiError("ai_upstream_error", 502, "The AI service returned an unexpected error.")
    return AiError("ai_upstream_error", 502, "The AI request failed unexpectedly.")


def _extract(response: Any) -> tuple[str, str | None, str, int | None, int | None]:
    """(text, stop_reason, model, input_tokens, output_tokens); raises AiError for malformed answers."""
    try:
        stop_reason = getattr(response, "stop_reason", None)
        if stop_reason == "refusal":
            raise AiError("ai_refused", 502, "The AI model declined to answer this request.")
        blocks = response.content
        if not isinstance(blocks, list):
            raise TypeError("content is not a list")
        text = "".join(b.text for b in blocks if getattr(b, "type", None) == "text" and isinstance(b.text, str))
        usage = getattr(response, "usage", None)
        in_tokens = getattr(usage, "input_tokens", None)
        out_tokens = getattr(usage, "output_tokens", None)
        model = str(getattr(response, "model", "") or "")
    except AiError:
        raise
    except (AttributeError, TypeError):
        raise AiError("ai_malformed_response", 502, "The AI service returned a response that could not be read.") from None
    if not text.strip():
        raise AiError("ai_empty_response", 502, "The AI service returned an empty answer. Try again.")
    return text.strip(), stop_reason, model, in_tokens if isinstance(in_tokens, int) else None, \
        out_tokens if isinstance(out_tokens, int) else None


class AnthropicGateway:
    def __init__(self, client_factory: Callable[[str, Settings], Any] | None = None) -> None:
        self._factory = client_factory or _default_factory
        self._lock = threading.Lock()
        self._client: Any = None
        self._key_digest: str | None = None

    def _client_for(self, settings: Settings) -> Any:
        key = resolve_api_key(settings)
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        # Scrub the literal key from anything later passed through redact_text (logs, audit details).
        register_secret(key)
        with self._lock:
            if self._client is None or digest != self._key_digest:
                self._client = self._factory(key, settings)
                self._key_digest = digest
            return self._client

    def reset(self) -> None:
        with self._lock:
            self._client = None
            self._key_digest = None

    def complete(self, *, feature: str, system: str, user_content: str,
                 settings: Settings | None = None) -> AiResult:
        settings = settings or get_settings()
        config = resolve_config(settings)
        client = self._client_for(settings)
        params: dict[str, Any] = {
            "model": config.model,
            "max_tokens": config.max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user_content}],
        }
        if config.effort:
            params["output_config"] = {"effort": config.effort}
        started = time.monotonic()
        try:
            if config.model in FALLBACK_MODELS:
                response = client.beta.messages.create(betas=[FALLBACK_BETA], fallbacks="default", **params)
            else:
                response = client.messages.create(**params)
            text, stop_reason, served_model, in_tokens, out_tokens = _extract(response)
        except BaseException as exc:  # noqa: BLE001 - every failure becomes a safe AiError
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            error = map_sdk_error(exc)
            log.warning("ai request failed feature=%s model=%s code=%s error_class=%s latency_ms=%d",
                        feature, config.model, error.code, type(exc).__name__,
                        int((time.monotonic() - started) * 1000))
            raise error from None
        latency = int((time.monotonic() - started) * 1000)
        request_id = getattr(response, "_request_id", None)
        log.info("ai request ok feature=%s model=%s stop_reason=%s input_tokens=%s output_tokens=%s "
                 "latency_ms=%d request_id=%s", feature, served_model or config.model, stop_reason, in_tokens,
                 out_tokens, latency, request_id)
        return AiResult(text=text, model=served_model or config.model, stop_reason=stop_reason,
                        truncated=stop_reason == "max_tokens", input_tokens=in_tokens, output_tokens=out_tokens,
                        request_id=request_id if isinstance(request_id, str) else None, latency_ms=latency)

    def verify_model(self, settings: Settings | None = None) -> dict[str, Any]:
        """Ask the Models API whether the configured model exists for this key. Costs no tokens."""
        settings = settings or get_settings()
        config = resolve_config(settings)
        client = self._client_for(settings)
        try:
            info = client.models.retrieve(config.model)
        except BaseException as exc:  # noqa: BLE001
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            error = map_sdk_error(exc)
            log.warning("ai model check failed model=%s code=%s error_class=%s", config.model, error.code,
                        type(exc).__name__)
            raise error from None
        display = getattr(info, "display_name", None)
        return {"model": config.model, "available": True, "display_name": display if isinstance(display, str) else None}


gateway = AnthropicGateway()
