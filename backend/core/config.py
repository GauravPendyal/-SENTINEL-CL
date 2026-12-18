"""Application settings loaded from environment variables."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    """Typed, environment-driven configuration for SENTINEL-CL."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Server
    env: str = Field(default="development", alias="ENV")
    host: str = Field(default="127.0.0.1", alias="HOST")
    port: int = Field(default=8000, alias="PORT")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    cors_origins_raw: str = Field(
        default="http://127.0.0.1:8000,http://localhost:8000",
        alias="CORS_ORIGINS",
    )

    # Database & Storage
    database_url: str = Field(
        default=f"sqlite:///{(PROJECT_ROOT / 'database' / 'sentinel.db').as_posix()}",
        alias="DATABASE_URL",
    )
    storage_dir: Path = Field(default=PROJECT_ROOT / "storage", alias="STORAGE_DIR")
    retain_uploaded_samples: bool = Field(default=False, alias="RETAIN_UPLOADED_SAMPLES")
    sample_retention_days: int = Field(default=7, ge=0, le=365, alias="SAMPLE_RETENTION_DAYS")
    max_upload_size_mb: int = Field(default=25, ge=1, le=200, alias="MAX_UPLOAD_SIZE_MB")

    # Security & Auth
    jwt_secret_key: str = Field(default="", alias="JWT_SECRET_KEY")
    jwt_algorithm: str = Field(default="HS256", alias="JWT_ALGORITHM")
    jwt_expire_minutes: int = Field(default=480, ge=5, le=10080, alias="JWT_EXPIRE_MINUTES")
    auth_required: bool = Field(default=True, alias="AUTH_REQUIRED")
    rate_limit_per_minute: int = Field(default=120, ge=10, le=5000, alias="RATE_LIMIT_PER_MINUTE")
    upload_rate_limit_per_minute: int = Field(default=20, ge=2, le=500, alias="UPLOAD_RATE_LIMIT_PER_MINUTE")

    bootstrap_admin_email: str = Field(default="", alias="BOOTSTRAP_ADMIN_EMAIL")
    bootstrap_admin_password: str = Field(default="", alias="BOOTSTRAP_ADMIN_PASSWORD")

    # ML & Continual Learning
    artifacts_dir: Path = Field(default=PROJECT_ROOT / "artifacts", alias="ARTIFACTS_DIR")
    default_model_version: str = Field(default="", alias="DEFAULT_MODEL_VERSION")

    # AI Assistant
    ai_provider_allow_external: bool = Field(default=False, alias="AI_PROVIDER_ALLOW_EXTERNAL")
    openai_api_key: str = Field(default="", alias="OPENAI_API_KEY")
    openai_model: str = Field(default="gpt-4o-mini", alias="OPENAI_MODEL")
    anthropic_api_key: str = Field(default="", alias="ANTHROPIC_API_KEY")
    anthropic_model: str = Field(default="claude-haiku-4-5-20251001", alias="ANTHROPIC_MODEL")

    # Threat Intelligence
    virustotal_api_key: str = Field(default="", alias="VIRUSTOTAL_API_KEY")
    malwarebazaar_api_key: str = Field(default="", alias="MALWAREBAZAAR_API_KEY")
    urlhaus_auth_key: str = Field(default="", alias="URLHAUS_AUTH_KEY")
    abuseipdb_api_key: str = Field(default="", alias="ABUSEIPDB_API_KEY")
    ti_cache_ttl_seconds: int = Field(default=3600, ge=60, le=86400, alias="TI_CACHE_TTL_SECONDS")

    # Sandbox
    sandbox_enabled: bool = Field(default=False, alias="SANDBOX_ENABLED")
    sandbox_provider: str = Field(default="cape", alias="SANDBOX_PROVIDER")
    sandbox_base_url: str = Field(default="", alias="SANDBOX_BASE_URL")
    sandbox_api_token: str = Field(default="", alias="SANDBOX_API_TOKEN")
    sandbox_timeout_seconds: int = Field(default=120, ge=10, le=1800, alias="SANDBOX_TIMEOUT_SECONDS")

    # Ephemeral dev key generated once per process if JWT_SECRET_KEY not set in dev
    _ephemeral_dev_secret: str = ""

    @property
    def cors_origins(self) -> List[str]:
        origins = [o.strip() for o in self.cors_origins_raw.split(",") if o.strip()]
        return [o for o in origins if o != "*"]

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024

    @property
    def is_production(self) -> bool:
        return self.env.lower() == "production"

    def effective_jwt_secret(self) -> str:
        if self.jwt_secret_key and len(self.jwt_secret_key) >= 16:
            return self.jwt_secret_key
        if self.is_production:
            raise RuntimeError(
                "JWT_SECRET_KEY must be set to at least 16 characters in production."
            )
        if not self._ephemeral_dev_secret:
            object.__setattr__(self, "_ephemeral_dev_secret", secrets.token_urlsafe(32))
        return self._ephemeral_dev_secret


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
