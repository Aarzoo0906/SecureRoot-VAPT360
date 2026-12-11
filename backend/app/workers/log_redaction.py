"""Worker log redaction (2026-12-10).

Registry pulls go through httpx, whose INFO request lines contain full URLs. Registries redirect blob downloads to
CDN or object-storage links whose query string IS a short-lived credential (CloudFront `Signature`/`Key-Pair-Id`,
S3 `X-Amz-Signature`, Azure SAS `sig`, GCS `X-Goog-Signature`, ...). For a private registry such a link grants
temporary access to image layers, so it must never be written to a log.

Two layers:
* the HTTP client loggers (httpx, httpcore, urllib3) are raised to WARNING, so request lines are not logged at all;
* every handler of the root logger gets a redacting formatter: the FINAL formatted text (message, arguments,
  exception and stack text) has every URL query string and fragment replaced, URL user-info removed, and the
  worker's generic secret patterns and registered literals (app.workers.redaction) scrubbed.
"""
from __future__ import annotations

import logging
import re

from app.workers.redaction import REDACTED, redact_text

QUIET_LOGGERS = ("httpx", "httpcore", "urllib3", "hpack")

# scheme://[userinfo@]host/path?query#fragment -> keep scheme, host and path only.
_URL = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)([^\s/?#\"'<>@]*@)?([^\s?#\"'<>]*)(\?[^\s#\"'<>]*)?(#[^\s\"'<>]*)?")
# Signed-link parameters that may also appear outside a recognisable URL (e.g. a header or a truncated line).
_SIGNED_PARAM = re.compile(
    r"(?i)\b(signature|x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature|x-goog-credential|"
    r"key-pair-id|policy|sig|se|sp|sv|token|access_token|expires)=[^\s&\"'<>]+")


def redact_log_text(text: str) -> str:
    def _url(m: re.Match[str]) -> str:
        scheme, userinfo, rest, query, fragment = m.groups()
        return (scheme + (REDACTED + "@" if userinfo else "") + rest + ("?" + REDACTED if query else "")
                + ("#" + REDACTED if fragment else ""))

    text = _URL.sub(_url, text)
    text = _SIGNED_PARAM.sub(lambda m: f"{m.group(1)}={REDACTED}", text)
    return redact_text(text) or ""


class RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact_log_text(super().format(record))


def configure_worker_logging(level: str | int = "INFO", fmt: str = "%(asctime)s %(levelname)s %(name)s: %(message)s") -> None:
    """basicConfig + quiet HTTP client loggers + a redacting formatter on every root handler (idempotent)."""
    logging.basicConfig(level=level, format=fmt)
    logging.getLogger().setLevel(level)              # basicConfig is a no-op when a handler already exists
    for name in QUIET_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)
    for handler in logging.getLogger().handlers:
        if not isinstance(handler.formatter, RedactingFormatter):
            handler.setFormatter(RedactingFormatter(fmt))
