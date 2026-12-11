"""In-process sliding-window rate limiting (Day 28).

Why in-process: the API runs as one host process today and the brief rules
out new infrastructure without justification. The limiter is thread-safe and
memory-bounded. LIMITATION (documented): with several API processes or hosts
each keeps its own counters, so the effective limit is multiplied by the
process count; a shared store (Redis, already reserved in settings as a queue
backend, or a PostgreSQL table) is the multi-instance answer - see the Day 28
report.

Keys never contain secrets: account identifiers are SHA-256 hashed, users are
keyed by their UUID, clients by IP address. Passwords and tokens are never
part of a key.

Lockout safety: login failures are counted per (client IP, account), so a
third party cannot lock a user out from another address; a separate per-IP
ceiling slows password spraying across accounts.
"""
from __future__ import annotations

import hashlib
import math
import threading
import time
from collections import deque
from dataclasses import dataclass

from fastapi import HTTPException, Request, status

from app.core.config import get_settings

MAX_KEYS = 50_000  # memory bound across all buckets


@dataclass(frozen=True)
class Limit:
    bucket: str
    max_hits: int
    window_seconds: int


# Chosen to stop brute force and runaway automation without hindering
# normal analyst work (see the Day 28 report for the reasoning).
LOGIN_FAILURES = Limit("login-failures", 5, 15 * 60)      # per (IP, account)
LOGIN_PER_IP = Limit("login-ip", 30, 5 * 60)              # all attempts, per IP
REGISTER_PER_IP = Limit("register-ip", 5, 60 * 60)
SCAN_JOB_CREATE = Limit("scan-job-create", 30, 10 * 60)   # per user, incl. reruns
REPORT_PDF = Limit("report-pdf", 6, 5 * 60)               # per user; each render can take ~30 s
COMMENT_CREATE = Limit("comment-create", 30, 60)          # per user
PASSWORD_CHANGE = Limit("password-change", 5, 15 * 60)    # per user; wrong current passwords count
# Day 2: each APK upload may hold up to MOBILE_UPLOAD_MAX_BYTES (100 MiB) in API
# memory while it is validated, so uploads are budgeted per user. Refused
# requests are rejected before the body is read.
MOBILE_UPLOAD = Limit("mobile-upload", 10, 10 * 60)       # per user
REPORT_IMPORT = Limit("report-import", 10, 10 * 60)       # per user; Greenbone uploads
SBOM_UPLOAD = Limit("sbom-upload", 10, 10 * 60)           # per user (2026-11-27, SBOM module)
SBOM_VULN_ANALYSIS = Limit("sbom-vuln-analysis", 6, 10 * 60)  # per user (2026-12-01, Phase 2A analysis requests)
SBOM_VEX_UPLOAD = Limit("sbom-vex-upload", 10, 10 * 60)    # per user (2026-12-02, Phase 2B VEX uploads)
SBOM_VEX_DECISION = Limit("sbom-vex-decision", 60, 10 * 60)  # per user (2026-12-02, analyst decisions and re-correlation)
SBOM_FINDING_LINK = Limit("sbom-finding-link", 60, 10 * 60)  # per user (2026-12-03, promotions, links and unlinks)
SBOM_ASSET_CONTEXT = Limit("sbom-asset-context", 60, 10 * 60)  # per user (2026-12-03, asset criticality/exposure changes)
# 2026-11-23 identity lifecycle
PASSWORD_RESET = Limit("password-reset", 5, 15 * 60)      # per IP; requests and confirmations
INVITE_ACCEPT = Limit("invite-accept", 10, 15 * 60)       # per IP; previews and acceptances
INVITE_CREATE = Limit("invite-create", 30, 60 * 60)       # per administrator
INVITE_RESEND = Limit("invite-resend", 20, 60 * 60)       # per administrator (2026-11-25)
INVITE_RESEND_ONE = Limit("invite-resend-one", 5, 60 * 60)  # per invitation (2026-11-25)
TOKEN_REFRESH = Limit("token-refresh", 60, 5 * 60)        # per IP
# 2026-12-11 AI assistant: every request may bill the Anthropic account, so it is budgeted per user and, as a
# ceiling on shared spend, per organisation. Counted before the outbound call (refused requests cost nothing).
AI_REQUEST = Limit("ai-request", 20, 10 * 60)             # per user
AI_ORGANIZATION = Limit("ai-organization", 200, 60 * 60)  # per organisation


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()

    def _window(self, limit: Limit, key: str, now: float) -> deque[float]:
        q = self._hits.get((limit.bucket, key))
        if q is None:
            if len(self._hits) >= MAX_KEYS:
                self._prune(now)
            q = self._hits.setdefault((limit.bucket, key), deque())
        while q and q[0] <= now - limit.window_seconds:
            q.popleft()
        return q

    def _prune(self, now: float) -> None:
        # Drop empty/expired windows first; if still full, drop the oldest keys.
        for k in [k for k, q in self._hits.items() if not q or q[-1] <= now - 3600]:
            del self._hits[k]
        if len(self._hits) >= MAX_KEYS:
            for k in sorted(self._hits, key=lambda k: self._hits[k][-1] if self._hits[k] else 0)[: MAX_KEYS // 10]:
                del self._hits[k]

    def retry_after(self, limit: Limit, key: str, now: float | None = None) -> int | None:
        """Seconds until a slot frees up, or None if the next hit is allowed."""
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._window(limit, key, now)
            if len(q) < limit.max_hits:
                return None
            return max(1, math.ceil(q[0] + limit.window_seconds - now))

    def record(self, limit: Limit, key: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        with self._lock:
            self._window(limit, key, now).append(now)

    def hit(self, limit: Limit, key: str, now: float | None = None) -> int | None:
        """Check and record atomically. Returns retry-after seconds when refused."""
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._window(limit, key, now)
            if len(q) >= limit.max_hits:
                return max(1, math.ceil(q[0] + limit.window_seconds - now))
            q.append(now)
            return None

    def clear(self, limit: Limit, key: str) -> None:
        with self._lock:
            self._hits.pop((limit.bucket, key), None)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = SlidingWindowLimiter()


def enabled() -> bool:
    return get_settings().rate_limit_enabled


def account_key(email: str) -> str:
    """Hash of the normalised address: the raw identifier never sits in memory as a key."""
    return hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()


def client_ip(request: Request) -> str:
    # The direct peer only. X-Forwarded-For is NOT trusted: no reverse proxy is
    # configured, and trusting it would let any client choose its own key.
    return request.client.host if request.client else "unknown"


def too_many(retry_after: int) -> HTTPException:
    return HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests; try again later.",
                         headers={"Retry-After": str(retry_after)})


def enforce(limit: Limit, key: str) -> None:
    """Count one request against `limit` for `key`; 429 when exhausted."""
    if not enabled():
        return
    retry = limiter.hit(limit, key)
    if retry is not None:
        raise too_many(retry)
