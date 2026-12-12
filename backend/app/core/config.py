"""Application settings loaded from environment variables and backend/.env.

Credentials are never hard-coded here. `DATABASE_URL` must be supplied via the
environment (see backend/.env.example).
"""
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]

# Substrings that indicate a copied placeholder rather than a generated key.
WEAK_SECRET_MARKERS = ("change", "example", "secret", "placeholder", "replace")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        # Validation errors must never echo a value: settings hold secrets
        # (JWT, ZAP, MobSF keys, database URL) and errors reach logs.
        hide_input_in_errors=True,
    )

    app_name: str = "AutoInspect by SecureRoot API"
    app_version: str = "0.1.0"
    app_env: Literal["development", "staging", "production"] = "development"

    # Example: postgresql+psycopg://user:pass@127.0.0.1:5433/vapt360
    database_url: str = Field(..., description="SQLAlchemy database URL (psycopg 3 driver)")

    # Optional separate database for the test suite. When set, pytest migrates
    # and uses it instead of DATABASE_URL.
    test_database_url: str | None = None

    # Comma-separated list of allowed browser origins.
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # --- Authentication ---------------------------------------------------
    # Signing key for access tokens, read from the environment only. The API
    # process refuses to start without it (app/main.py); the worker does not
    # issue or verify tokens and runs without one, so it is never handed the
    # API secret.
    jwt_secret_key: str | None = Field(default=None, repr=False, exclude=True)
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    access_token_expire_minutes: int = Field(default=15, ge=1, le=24 * 60)
    # Public self-registration was removed on 2026-11-26 (invitation-only
    # onboarding). A leftover ALLOW_PUBLIC_REGISTRATION entry in an .env file
    # is ignored (extra="ignore") and can never re-open registration.

    # --- Scan queue -------------------------------------------------------
    # "database": scan_jobs table + FOR UPDATE SKIP LOCKED claims (no broker).
    # "redis_rq" is reserved for the worker milestone and is not available yet.
    queue_backend: Literal["database", "redis_rq"] = "database"

    # --- Worker and execution controls ------------------------------------
    # Enforced in Python by the worker / ProcessRunner:
    worker_max_concurrency: int = Field(default=1, ge=1, le=16)   # jobs per worker process
    worker_poll_interval_seconds: float = Field(default=5.0, ge=0.5, le=300)
    worker_lease_seconds: int = Field(default=900, ge=60, le=8 * 3600)
    worker_heartbeat_seconds: int = Field(default=30, ge=5, le=600)
    # Operational readiness: liveness registry (worker_instances).
    # A worker whose last heartbeat is older than this is reported stale.
    # Must exceed two heartbeat intervals (checked by the worker at start).
    worker_stale_seconds: int = Field(default=90, ge=15, le=3600)
    # Optional fixed identity; random `worker-<hex>` when unset. Never
    # derived from the hostname.
    worker_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    # File the worker touches after every successful heartbeat, for the
    # container healthcheck (tmpfs in compose). Unset on the host: no file.
    worker_health_file: str | None = None
    # Rows of stopped/stale workers older than this are pruned at startup.
    worker_registry_retention_days: int = Field(default=7, ge=1, le=365)
    execution_max_duration_seconds: int = Field(default=3600, ge=30, le=8 * 3600)
    execution_stdout_limit_bytes: int = Field(default=5 * 1024 * 1024, ge=1024)
    execution_stderr_limit_bytes: int = Field(default=1024 * 1024, ge=1024)
    execution_grace_seconds: int = Field(default=10, ge=1, le=120)
    # Allowlist of scanner executables: "name=/abs/path;name2=/abs/path2".
    # Empty by default: no executable can be started.
    scanner_executables: str = ""
    # --- OWASP ZAP daemon (Day 12) -------------------------------------------
    # The worker talks to an internal ZAP daemon over its REST API. Both are
    # unset by default, so the zap-baseline adapter reports adapter_unavailable
    # anywhere the service is not deployed. The key is a locally generated
    # secret shared by the zap and worker containers (never an external
    # credential): python -c "import secrets; print(secrets.token_hex(32))"
    zap_api_url: str | None = None
    zap_api_key: str | None = Field(default=None, repr=False, exclude=True)
    # Preferred in containers: path of a mounted secret file holding the key
    # (e.g. /run/secrets/zap_api_key). Keeps the key out of the environment,
    # so `docker inspect` and process listings never show it. Used only when
    # ZAP_API_KEY itself is unset.
    zap_api_key_file: str | None = None
    zap_api_timeout_seconds: int = Field(default=30, ge=5, le=300)
    # Operator-level switch: allow loopback / RFC 1918 / link-local targets
    # (isolated lab). Never settable through the API or a scan profile.
    zap_allow_private_targets: bool = False
    # --- PDF reports (Day 25) ------------------------------------------------
    # Windows only: folder holding WeasyPrint's native libraries (Pango,
    # GObject, HarfBuzz...), e.g. C:\msys64\mingw64\bin. Unset: WeasyPrint's
    # own lookup (WEASYPRINT_DLL_DIRECTORIES / PATH). Linux hosts use the
    # distribution packages and leave this empty.
    pdf_native_library_dir: str | None = None
    # --- Rate limiting (Day 28) ----------------------------------------------
    # In-process limits on login, registration, job creation/rerun, PDF reports
    # and comments (app/core/rate_limit.py). Per process: see the Day 28 report.
    rate_limit_enabled: bool = True
    # --- Optional feature modules (Phase 1, 2026-11-27) ------------------------
    # Each flag defaults to false. A disabled module mounts no routes and is
    # not advertised; with every module disabled the API is unchanged
    # (app/modules/__init__.py). Read once at start-up: restart to apply.
    # FEATURE_SBOM_ENABLED: SBOM Management. Needs migration a7c9e2f4b6d8
    # applied to the database first; keep false until then.
    feature_sbom_enabled: bool = False
    # FEATURE_SBOM_VULNERABILITIES_ENABLED (Phase 2A, 2026-12-01): project-level
    # SBOM vulnerability analysis. Takes effect only together with
    # FEATURE_SBOM_ENABLED; needs migrations c8e1a3f5b7d9 and e3b5d7f9a1c4 and an
    # imported vulnerability catalogue. Keep false until then.
    feature_sbom_vulnerabilities_enabled: bool = False
    # Phase 2B VEX documents, reconciliation and analyst decisions (2026-12-02). Effective only together with
    # FEATURE_SBOM_ENABLED and FEATURE_SBOM_VULNERABILITIES_ENABLED; needs migration a4c6e8f0b2d1. Keep false.
    feature_sbom_vex_enabled: bool = False
    # FEATURE_SBOM_STATISTICS_MAINTENANCE_ENABLED (2026-12-04): after a committed vulnerability analysis or VEX
    # import, refresh PostgreSQL planner statistics of the large shared SBOM/VEX tables when the threshold rule says
    # so (app/db/maintenance.py; separate short transaction, never fails the import). Needs migration d3f5b7c9e1a2
    # (restricted SECURITY DEFINER function owned by the NOLOGIN, non-superuser role vapt360_stats_maint). Keep false.
    feature_sbom_statistics_maintenance_enabled: bool = False
    # FEATURE_CONTAINER_SCANNING_ENABLED (Phase 3, 2026-12-04): container image scanning (image assets, registry
    # records, image SBOM import into the Phase 1/2 pipeline). Effective only together with FEATURE_SBOM_ENABLED and
    # FEATURE_SBOM_VULNERABILITIES_ENABLED; needs migration e5a7c9b1d3f4. The scan profile it uses is seeded
    # DISABLED. Keep false.
    feature_container_scanning_enabled: bool = False
    # --- AI assistant (Anthropic Claude, 2026-12-11) ------------------------------------------------------------
    # FEATURE_AI_ASSISTANT_ENABLED: mounts /api/v1/ai/* (explanations, remediation, summaries). Default false: no
    # route, no UI control, no outbound call. Every AI answer is advisory and labelled as such; the AI never
    # changes findings, roles or scans (app/modules/ai_assistant).
    feature_ai_assistant_enabled: bool = False
    # Backend-only credentials. Prefer ANTHROPIC_API_KEY_FILE (a mounted Docker secret); ANTHROPIC_API_KEY is
    # accepted for local development. The key is read lazily at request time, so a missing or unreadable key
    # gives a clear "not configured" answer on the AI routes and never stops the API from starting. Never
    # logged, never returned, never sent to the browser.
    anthropic_api_key: str | None = Field(default=None, repr=False, exclude=True)
    anthropic_api_key_file: str | None = None
    # Model identifier, deliberately without a default: set it to a model your Anthropic account can use
    # (verify with POST /api/v1/ai/status/verify, which calls the Models API and costs no tokens).
    anthropic_model: str | None = None
    # Optional output_config.effort (low|medium|high|xhigh|max). Unset: the model's own default. Leave unset for
    # models that do not support effort.
    anthropic_effort: Literal["low", "medium", "high", "xhigh", "max"] | None = None
    # Worst case for one AI request is about timeout x (retries + 1) plus backoff. The production proxy waits
    # VAPT360_PROXY_API_RESPONSE_TIMEOUT (180 s default, infra/proxy/Caddyfile) for response headers, so the
    # defaults (75 s, 1 retry -> ~150 s) stay inside it; raise the proxy limit before raising these.
    anthropic_timeout_seconds: int = Field(default=75, ge=5, le=600)
    anthropic_max_retries: int = Field(default=1, ge=0, le=5)
    anthropic_max_tokens: int = Field(default=8000, ge=256, le=32000)
    # --- Outbound notifications (2026-12-12; default off) ------------------------------------------------------
    # FEATURE_NOTIFICATIONS_ENABLED: mounts /api/v1/notification-channels and lets `python -m app.cli
    # notify-dispatch` send. Default false: no route, no outbound call (app/modules/notifications).
    feature_notifications_enabled: bool = False
    # Directory of operator-mounted channel secret files: <dir>/<organization UUID>/<ref>.json. Webhook URLs and
    # Jira tokens live only there; never in the database, the API or a log. Unset: only email channels work.
    notification_secrets_dir: str | None = None
    # Hosts a webhook or Jira channel may call, comma-separated: an exact host ("hooks.slack.com") or a suffix
    # with a leading dot (".atlassian.net"). Empty (default): nothing is allowed, so nothing is sent (fail closed).
    notification_allowed_hosts: str = ""
    notification_http_timeout_seconds: int = Field(default=10, ge=1, le=60)
    # --- Container image pulls (Phase 3; worker side, operator-only) ---------------------------------------
    # Registry names an organisation may register and the worker may pull from, e.g. "docker.io,ghcr.io".
    # Empty (default): no registry is allowed, so no image can be pulled (fail closed).
    container_registry_allowlist: str = ""
    # Additional hosts a registry may send the worker to: its token service (Docker Hub: auth.docker.io) and
    # blob CDNs (Docker Hub: production.cloudfront.docker.com, verified live 2026-12-07; GHCR: pkg-containers.githubusercontent.com).
    # Credentials are never sent to a CDN host. Empty by default.
    container_registry_auxiliary_hosts: str = ""
    # Directory of operator-mounted registry credential files (<ref>.json) in the worker only; see
    # app/modules/container/credentials.py. Unset: only anonymous registries work.
    container_registry_secrets_dir: str | None = None
    # Scratch directory for one pull + scan (removed after every job). Must be outside the image's read-only
    # file system: the worker compose service mounts a dedicated volume here.
    container_scan_work_dir: str = "/scratch"
    container_scan_max_layers: int = Field(default=128, ge=1, le=512)
    container_scan_max_compressed_bytes: int = Field(default=512 * 1024 * 1024, ge=1024 * 1024, le=8 * 1024 ** 3)
    container_scan_max_uncompressed_bytes: int = Field(default=2 * 1024 ** 3, ge=1024 * 1024, le=16 * 1024 ** 3)
    # Hard ceiling for the pull and for the scanner run (each), whatever the profile says.
    container_scan_pull_timeout_seconds: int = Field(default=900, ge=30, le=3600)
    container_scan_scanner_timeout_seconds: int = Field(default=900, ge=30, le=3600)
    # The SBOM the scanner may produce (also stored for import; never above the SBOM upload cap).
    container_scan_max_sbom_bytes: int = Field(default=20 * 1024 * 1024, ge=1024 * 1024, le=50 * 1024 * 1024)
    # SBOM upload cap (bytes): 20 MiB by default, never more than 50 MiB. The
    # body is streamed against this cap; it is also the parser's document limit.
    sbom_upload_max_bytes: int = Field(default=20 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)
    # --- SBOM parser resource limits (P1-1, 2026-12-11) -------------------------
    # Applied to SBOM uploads (app/modules/sbom/validation/limits.py:
    # limits_from_settings). Defaults equal the parser's built-in defaults and
    # accept real-world large SBOMs; a document over a limit is recorded as a
    # failed import and answered with 422, never partly stored.
    # Lines of a line-oriented document (SPDX tag-value), counted before parsing.
    sbom_max_lines: int = Field(default=2_000_000, ge=1_000, le=10_000_000)
    # Characters of one physical line (multi-line <text> values are many lines).
    sbom_max_line_chars: int = Field(default=1024 * 1024, ge=1_024, le=50 * 1024 * 1024)
    # Components (packages + files) and relationships of one document.
    sbom_max_components: int = Field(default=50_000, ge=1, le=500_000)
    sbom_max_relationships: int = Field(default=200_000, ge=1, le=2_000_000)
    # Bytes of one identifier (SPDXID, bom-ref, dependency endpoint); never above
    # the 1000-byte sbom_* reference columns.
    sbom_max_identifier_bytes: int = Field(default=1_000, ge=64, le=1_000)
    # JSON / XML nesting depth (CycloneDX nests components ~2 levels per step).
    sbom_max_nesting_depth: int = Field(default=100, ge=8, le=200)
    # Wall-clock budget of one parse; enforced inside the parser loops, so the
    # work stops when it is spent (a valid 20 MiB document takes ~10-15 s).
    sbom_parse_timeout_seconds: float = Field(default=60.0, ge=1, le=600)
    # --- Persisted reports (2026-11-23) -----------------------------------------
    # Stored PDF content older than this is cleared (row kept as history).
    report_retention_days: int = Field(default=365, ge=1, le=3650)
    # P1-2 (2026-12-11): at most this many PDFs render at once per API process (WeasyPrint is CPU-bound: a
    # 115-page report took 42 s). Requests beyond it wait up to REPORT_RENDER_QUEUE_SECONDS, then get 503 with
    # Retry-After. Rendering never holds a database connection.
    report_render_concurrency: int = Field(default=2, ge=1, le=16)
    report_render_queue_seconds: float = Field(default=10.0, ge=0, le=300)
    # P1-2: server-side limits for every connection of this process (0 = PostgreSQL default, i.e. none).
    # statement: a single query; lock: waiting for a row/table lock; idle_in_transaction: a transaction left
    # open while the process does something else (it is then terminated and its locks released).
    db_statement_timeout_ms: int = Field(default=120_000, ge=0)
    db_lock_timeout_ms: int = Field(default=30_000, ge=0)
    db_idle_in_transaction_timeout_ms: int = Field(default=300_000, ge=0)
    # Seconds a request waits for a pooled connection before failing (SQLAlchemy pool_timeout).
    db_pool_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    # Uploaded APKs older than this (and not used by a queued/running job) are
    # deleted by `python -m app.cli purge-retention --apply` (audited).
    mobile_artifact_retention_days: int = Field(default=90, ge=1, le=3650)
    # --- Identity lifecycle (2026-11-23) ---------------------------------------
    # Public URL of the web app; invitation and reset links point here.
    public_app_url: str = "http://localhost:5173"
    invitation_ttl_hours: int = Field(default=72, ge=1, le=24 * 14)
    password_reset_ttl_minutes: int = Field(default=30, ge=5, le=24 * 60)
    refresh_token_ttl_days: int = Field(default=7, ge=1, le=90)
    # Refresh cookie: httpOnly, SameSite=Strict, Path=/api/v1/auth. `Secure`
    # is forced on outside development.
    refresh_cookie_name: str = "vapt360_refresh"
    # SMTP (invitations, password resets). The password is read from a file
    # (Compose/Docker secret), never from the environment. Unset host: email
    # delivery is unavailable; in development the API returns the link to the
    # acting administrator instead, in staging/production the action fails.
    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str | None = None
    smtp_password_file: str | None = None
    smtp_from: str = "AutoInspect <no-reply@localhost>"
    smtp_starttls: bool = True
    # Database role each transaction switches to (SET LOCAL ROLE) so that
    # PostgreSQL row-level security applies: `vapt360_app` for the API,
    # `vapt360_worker` for the worker (migration c3f9a7d2e5b8). Unset: the
    # connecting role is used as is (local development as the table owner).
    db_session_role: str | None = None
    # P0-1 (2026-12-11) runtime database security check, run before the API serves or the worker claims a job
    # (app/db/runtime_security.py): the login must not be a superuser, have BYPASSRLS, own tenant tables or be
    # able to become a role that does; tenant tables must have RLS. 'enforce' refuses to start, 'warn' logs.
    # Unset: 'enforce' everywhere except APP_ENV=development ('warn'). Staging/production cannot use 'warn'.
    db_runtime_security: Literal["enforce", "warn"] | None = None
    # Name of the database this deployment must be connected to (current_database()); required outside
    # development, so a URL pointing at the wrong database fails at startup instead of serving its data.
    db_expected_database: str | None = None
    # Project and organisation isolation is always on: the Day 28
    # PROJECT_ISOLATION_ENABLED rollback switch was removed with multi-tenancy
    # (2026-11-23). An old value in an env file is ignored.
    # --- Nuclei and scanner egress (Day 13) ----------------------------------
    # Read-only directory in the worker image holding the vetted templates.
    nuclei_templates_dir: str = "/opt/nuclei-templates"
    # Forward proxy every outbound scanner request must use, e.g.
    # http://egress-proxy-control:3128 (an alias that exists only on the
    # egress_control network). Unset by default: nuclei-api then reports
    # adapter_unavailable and nothing is started (fail closed).
    scanner_egress_proxy_url: str | None = None
    # Operator-level switch for the nuclei-api adapter (isolated lab only).
    # Never settable through the API or a scan profile.
    scanner_allow_private_targets: bool = False
    # Direct-connection scanners (Nmap): private / reserved destinations are
    # refused unless inside one of these lab networks (comma-separated CIDRs,
    # e.g. "10.77.0.0/24"). Empty by default. Loopback, link-local,
    # multicast and unspecified space can never be listed (app/core/netpolicy.py).
    scanner_lab_networks: str = ""

    # --- Report import (Greenbone XML) -----------------------------------------
    import_max_bytes: int = Field(default=10 * 1024 * 1024, ge=1024, le=10 * 1024 * 1024)

    # --- MobSF static analysis (Day 2 mobile) --------------------------------
    # Internal API of the pinned MobSF v4.6.4 service, reachable only from the
    # worker over the internal mobsf_control network. Unset: mobsf-static
    # reports adapter_unavailable (fail closed). The key is generated locally
    # and shared by the mobsf and worker containers; it is never logged.
    mobsf_api_url: str | None = None
    mobsf_api_key: str | None = Field(default=None, repr=False, exclude=True)
    # Same file-based delivery as ZAP_API_KEY_FILE.
    mobsf_api_key_file: str | None = None
    # MobSF analysis of a large APK takes minutes (JADX); per-request ceiling.
    mobsf_request_timeout_seconds: int = Field(default=900, ge=30, le=3600)
    # --- Mobile artifact upload (Day 2 mobile) ---------------------------------
    # Platform-side limits; MobSF's own limit is not relied on.
    mobile_upload_max_bytes: int = Field(default=100 * 1024 * 1024, ge=1024, le=250 * 1024 * 1024)
    # Zip-bomb guards evaluated from the central directory (nothing is extracted).
    mobile_zip_max_entries: int = Field(default=30_000, ge=10, le=200_000)
    mobile_zip_max_uncompressed_bytes: int = Field(default=1024 * 1024 * 1024, ge=1024 * 1024, le=8 * 1024 * 1024 * 1024)
    mobile_zip_max_ratio: int = Field(default=200, ge=10, le=10_000)

    # Documented only; enforced by the container runtime (docker-compose).
    worker_memory_limit: str = "1g"
    worker_cpu_limit: float = Field(default=1.0, gt=0, le=64)

    @field_validator("jwt_secret_key")
    @classmethod
    def _secret_is_strong(cls, value: str | None) -> str | None:
        """Reject short or placeholder keys. HS256 needs >= 32 bytes of entropy;
        generate one with: python -c "import secrets; print(secrets.token_hex(32))"."""
        if value is None:
            return None
        if len(value) < 32:
            raise ValueError("JWT_SECRET_KEY must be at least 32 characters")
        lowered = value.lower()
        if any(marker in lowered for marker in WEAK_SECRET_MARKERS):
            raise ValueError("JWT_SECRET_KEY looks like a placeholder; generate a random value")
        if len(set(value)) < 10:
            raise ValueError("JWT_SECRET_KEY has too little variety; generate a random value")
        return value

    @field_validator("anthropic_api_key", "anthropic_api_key_file", "anthropic_model", "anthropic_effort", mode="before")
    @classmethod
    def _blank_ai_setting_is_unset(cls, value):
        """Compose passes unset variables as empty strings; an empty AI setting means "not configured" and must
        never stop the API from starting."""
        if isinstance(value, str) and not value.strip():
            return None
        return value.strip() if isinstance(value, str) else value

    @model_validator(mode="before")
    @classmethod
    def _keys_from_files(cls, data):
        """Load ZAP/MobSF API keys from mounted secret files when the plain
        variables are unset. Fails closed with a message that names the
        setting, never the file content."""
        if not isinstance(data, dict):
            return data
        for name in ("zap_api_key", "mobsf_api_key"):
            lookup = {k.lower(): k for k in data}
            if data.get(lookup.get(name, name)):
                continue
            path = data.get(lookup.get(f"{name}_file", f"{name}_file"))
            if not path:
                continue
            try:
                value = Path(str(path)).read_text(encoding="ascii").strip()
            except (OSError, UnicodeError):
                raise ValueError(f"{name.upper()}_FILE is set but the file cannot be read") from None
            if not value:
                raise ValueError(f"{name.upper()}_FILE points to an empty file")
            data[name] = value
        return data

    @field_validator("zap_api_key")
    @classmethod
    def _zap_key_is_strong(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value) < 32 or any(m in value.lower() for m in WEAK_SECRET_MARKERS):
            raise ValueError("ZAP_API_KEY must be a generated secret of at least 32 characters")
        return value

    @field_validator("mobsf_api_key")
    @classmethod
    def _mobsf_key_is_strong(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value) < 32 or any(m in value.lower() for m in WEAK_SECRET_MARKERS):
            raise ValueError("MOBSF_API_KEY must be a generated secret of at least 32 characters")
        return value

    @field_validator("mobsf_api_url")
    @classmethod
    def _mobsf_url_shape(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        value = value.strip().rstrip("/")
        if not value.startswith(("http://", "https://")):
            raise ValueError("MOBSF_API_URL must start with http:// or https://")
        return value

    @field_validator("scanner_lab_networks")
    @classmethod
    def _lab_networks_valid(cls, value: str) -> str:
        from app.core.netpolicy import parse_lab_networks  # stdlib-only module

        parse_lab_networks(value)
        return value

    @field_validator("zap_api_url")
    @classmethod
    def _zap_url_shape(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().rstrip("/")
        if not value.startswith(("http://", "https://")):
            raise ValueError("ZAP_API_URL must start with http:// or https://")
        return value

    @field_validator("database_url", "test_database_url")
    @classmethod
    def _use_psycopg_driver(cls, value: str | None) -> str | None:
        """Normalise a plain postgresql:// URL to the psycopg 3 driver."""
        if value is None:
            return None
        if value.startswith("postgresql://"):
            return "postgresql+psycopg://" + value[len("postgresql://"):]
        return value

    @model_validator(mode="after")
    def _runtime_security_not_relaxed_outside_development(self) -> "Settings":
        if self.app_env != "development" and self.db_runtime_security == "warn":
            raise ValueError("DB_RUNTIME_SECURITY=warn is only allowed with APP_ENV=development")
        return self

    @property
    def effective_db_runtime_security(self) -> str:
        if self.db_runtime_security:
            return self.db_runtime_security
        return "warn" if self.app_env == "development" else "enforce"

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def is_development(self) -> bool:
        return self.app_env == "development"


@lru_cache
def get_settings() -> Settings:
    """Cached settings instance; the .env file is read once per process."""
    return Settings()
