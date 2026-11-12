"""Application settings loaded from environment variables and backend/.env.

Credentials are never hard-coded here. `DATABASE_URL` must be supplied via the
environment (see backend/.env.example).
"""
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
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
    )

    app_name: str = "SecureRoot VAPT360 API"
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
    # Secure default: self-registration is off. Set ALLOW_PUBLIC_REGISTRATION=true
    # explicitly to let people create analyst accounts; admins come from the CLI.
    allow_public_registration: bool = False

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
    zap_api_timeout_seconds: int = Field(default=30, ge=5, le=300)
    # Operator-level switch: allow loopback / RFC 1918 / link-local targets
    # (isolated lab). Never settable through the API or a scan profile.
    zap_allow_private_targets: bool = False
    # --- Nuclei and scanner egress (Day 13) ----------------------------------
    # Read-only directory in the worker image holding the vetted templates.
    nuclei_templates_dir: str = "/opt/nuclei-templates"
    # Forward proxy every outbound scanner request must use, e.g.
    # http://egress-proxy:3128. Unset by default: nuclei-api then reports
    # adapter_unavailable and nothing is started (fail closed).
    scanner_egress_proxy_url: str | None = None
    # Operator-level switch for the nuclei-api adapter (isolated lab only).
    # Never settable through the API or a scan profile.
    scanner_allow_private_targets: bool = False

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

    @field_validator("zap_api_key")
    @classmethod
    def _zap_key_is_strong(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value) < 32 or any(m in value.lower() for m in WEAK_SECRET_MARKERS):
            raise ValueError("ZAP_API_KEY must be a generated secret of at least 32 characters")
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
