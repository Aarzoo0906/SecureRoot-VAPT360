"""Worker log redaction (2026-12-10): signed download links, URL credentials and auth headers never reach a log.

Database-free (run with --noconftest). The pull test uses the in-process fake registry (httpx.MockTransport) with a
blob redirect to a CDN link carrying a signed query string, so the real client code path logs it; nothing leaves the
process.
"""
from __future__ import annotations

import io
import logging

import httpx
import pytest

from app.workers import redaction
from app.workers.log_redaction import QUIET_LOGGERS, RedactingFormatter, configure_worker_logging, redact_log_text

CLOUDFRONT = ("https://production.cloudfront.docker.com/registry-v2/docker/registry/v2/blobs/sha256/bf/bf85/data"
              "?Expires=1796901001&Signature=ljSMVY-oj0mYeFA5MHL~zutNfePIheV2fZbsPaK4myIJiBXYen1MHmEbhQljEne9Z"
              "&Key-Pair-Id=K31B9XRZB58O8Z")
S3 = ("https://prod-registry.s3.amazonaws.com/blobs/sha256/aa?X-Amz-Algorithm=AWS4-HMAC-SHA256"
      "&X-Amz-Credential=AKIAEXAMPLEEXAMPLE12%2F20261210&X-Amz-Signature=deadbeefcafe0123456789&X-Amz-Expires=600")
GCS = "https://storage.googleapis.com/bucket/blob?X-Goog-Signature=abcdef0123456789&X-Goog-Credential=svc%40p"
AZURE = "https://acct.blob.core.windows.net/c/blob?sv=2022-11-02&se=2026-12-10T11%3A00Z&sp=r&sig=SASSIGNATURE123%3D"
USERINFO = "https://robot$acme:s3cr3t-pull-token@registry.example.com/v2/acme/app/manifests/1.0"

SECRETS = ["ljSMVY-oj0mYeFA5MHL", "K31B9XRZB58O8Z", "deadbeefcafe0123456789", "AKIAEXAMPLEEXAMPLE12",
           "abcdef0123456789", "SASSIGNATURE123", "s3cr3t-pull-token", "robot$acme"]


def _assert_clean(text: str) -> None:
    for s in SECRETS:
        assert s not in text, s


@pytest.mark.parametrize("url", [CLOUDFRONT, S3, GCS, AZURE, USERINFO])
def test_signed_links_and_url_credentials_are_redacted_but_host_and_path_stay(url):
    out = redact_log_text(f'HTTP Request: GET {url} "HTTP/1.1 200 OK"')
    _assert_clean(out)
    assert "[REDACTED]" in out
    host = url.split("://", 1)[1].split("@")[-1].split("/", 1)[0]
    assert host in out and '"HTTP/1.1 200 OK"' in out


def test_signed_parameters_outside_a_url_and_auth_headers_are_redacted():
    out = redact_log_text("location: /blob?Signature=abcdef0123456789&Key-Pair-Id=K31B9XRZB58O8Z "
                          "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig Basic Ym90OnB3LXRoYXQtbXVzdA==")
    _assert_clean(out)
    assert "eyJhbGciOiJIUzI1NiJ9" not in out and "Ym90OnB3LXRoYXQtbXVzdA" not in out


def test_registered_worker_secrets_are_scrubbed():
    redaction.register_secret("worker-db-password-123")
    try:
        assert "worker-db-password-123" not in redact_log_text("connect failed for worker-db-password-123")
    finally:
        redaction.clear_registered_secrets()


def test_text_without_secrets_is_unchanged():
    text = "worker c01-validation started (poll 3s); pulled docker.io/library/alpine:3.20 sha256:d9e853e8"
    assert redact_log_text(text) == text
    assert redact_log_text("GET https://registry-1.docker.io/v2/library/alpine/manifests/3.20") == \
        "GET https://registry-1.docker.io/v2/library/alpine/manifests/3.20"


def _capture(logger_name: str, level=logging.INFO):
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(RedactingFormatter("%(levelname)s %(name)s: %(message)s"))
    lg = logging.getLogger(logger_name)
    lg.addHandler(handler)
    old = lg.level
    lg.setLevel(level)
    return stream, lg, handler, old


def test_the_formatter_redacts_arguments_and_exception_text():
    stream, lg, handler, old = _capture("vapt360.test.redaction")
    try:
        lg.info("HTTP Request: %s %s", "GET", CLOUDFRONT)
        try:
            raise RuntimeError(f"download failed: {S3}")
        except RuntimeError:
            lg.exception("pull error at %s", USERINFO)
    finally:
        lg.removeHandler(handler)
        lg.setLevel(old)
    text = stream.getvalue()
    _assert_clean(text)
    assert "Traceback" in text and "production.cloudfront.docker.com" in text


def test_configure_worker_logging_quiets_http_clients_and_redacts_every_root_handler():
    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    saved_levels = {n: logging.getLogger(n).level for n in QUIET_LOGGERS}
    stream = io.StringIO()
    root.handlers = [logging.StreamHandler(stream)]
    try:
        configure_worker_logging("INFO")
        for name in QUIET_LOGGERS:
            assert logging.getLogger(name).getEffectiveLevel() >= logging.WARNING
        assert all(isinstance(h.formatter, RedactingFormatter) for h in root.handlers)
        logging.getLogger("httpx").info('HTTP Request: GET %s "HTTP/1.1 200 OK"', CLOUDFRONT)   # suppressed
        logging.getLogger("httpx").warning("redirect to %s", CLOUDFRONT)                        # emitted, redacted
        logging.getLogger("vapt360.worker").info("pulling via %s", USERINFO)
    finally:
        root.handlers, root.level = saved_handlers, saved_level
        for n, lvl in saved_levels.items():
            logging.getLogger(n).setLevel(lvl)
    text = stream.getvalue()
    _assert_clean(text)
    assert "HTTP Request" not in text
    assert "redirect to https://production.cloudfront.docker.com/" in text and "registry.example.com" in text


def test_a_real_pull_with_a_signed_cdn_redirect_logs_no_signed_link(tmp_path):
    """The registry client's own request path, with httpx logging at INFO through the worker configuration."""
    from app.modules.container.reference import parse_reference
    from tests.test_container_registry_client import FakeRegistry, _client

    class SignedCdnRegistry(FakeRegistry):
        def handler(self, request):
            if request.url.host == "cdn.example.net":
                self.requests.append(request)
                return httpx.Response(200, content=self.blobs[request.url.path.rsplit("/", 1)[-1]])
            response = super().handler(request)
            if response.status_code == 307:
                loc = response.headers["location"] + "?Expires=1796901001&Signature=ljSMVY-oj0mYeFA5MHL&Key-Pair-Id=K31B9XRZB58O8Z"
                return httpx.Response(307, headers={"location": loc})
            return response

    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    saved_levels = {n: logging.getLogger(n).level for n in QUIET_LOGGERS}
    stream = io.StringIO()
    root.handlers = [logging.StreamHandler(stream)]
    try:
        configure_worker_logging("DEBUG")      # even at DEBUG the HTTP clients stay at WARNING
        reg = SignedCdnRegistry(redirect_blobs_to="cdn.example.net")
        pulled = _client(reg, aux={"cdn.example.net"}).pull(parse_reference("ghcr.io/org/app:1.0"), tmp_path / "l")
        assert pulled.layer_count == 2
        assert any("Signature=" in str(r.url) for r in reg.requests)          # the signed link was really used
    finally:
        root.handlers, root.level = saved_handlers, saved_level
        for n, lvl in saved_levels.items():
            logging.getLogger(n).setLevel(lvl)
    _assert_clean(stream.getvalue())
