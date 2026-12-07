"""
ThreatIQ Configuration Management
Loads typed configuration from environment variables with sensible defaults.
"""

from typing import List, Union
from pydantic import AnyHttpUrl, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    PROJECT_NAME: str = "ThreatIQ"
    VERSION: str = "0.1.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    API_V1_PREFIX: str = "/api/v1"

    # Database Settings
    # Production / Container uses PostgreSQL.
    # Defaults to SQLite async for local zero-dependency testing if postgres not reachable.
    DATABASE_URL: str = "sqlite+aiosqlite:///./threatiq.db"
    SYNC_DATABASE_URL: str = "sqlite:///./threatiq.db"

    # Redis Streams (optional, best-effort). Disabled unless explicitly turned on
    # so local SQLite development and tests do not require a running Redis.
    # There is no transactional outbox: a crash after the DB commit can drop
    # the stream entry. Do not treat publish success as guaranteed delivery.
    REDIS_STREAMS_ENABLED: bool = False
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_STREAM_NAME: str = "threatiq:events:normalized"

    # Security Settings
    SECRET_KEY: str = "threatiq-insecure-development-secret-key-change-in-prod"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 1 day
    # When set, every /api/v1 request must send this value in X-API-Key.
    # Tests run with ENVIRONMENT=testing and are not challenged.
    API_ACCESS_TOKEN: str = ""
    API_MAX_BODY_BYTES: int = 1_000_000
    BACKEND_CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://localhost:8000",
    ]

    # Syslog UDP Listener Settings (RFC 5424)
    SYSLOG_UDP_HOST: str = "127.0.0.1"
    SYSLOG_UDP_PORT: int = 5514

    # Syslog TCP Listener Settings (RFC 6587 octet-counting, RFC 5424 payload)
    SYSLOG_TCP_HOST: str = "127.0.0.1"
    SYSLOG_TCP_PORT: int = 5515
    # Upper bound on one octet-counted frame. Clamped again in the listener.
    SYSLOG_TCP_MAX_FRAME_BYTES: int = 65_535

    # Enforcement of Zero-Destructive Action Rule
    ALLOW_DESTRUCTIVE_ACTIONS: bool = False

    # Optional reputation providers. Empty means that provider is unavailable.
    # Keys are never returned by the API or written to logs.
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    THREAT_INTEL_TIMEOUT_SECONDS: float = 5.0
    THREAT_INTEL_CACHE_TTL_SECONDS: int = 86_400
    THREAT_INTEL_ERROR_TTL_SECONDS: int = 60

    # NVD CVE API 2.0. The API key is optional; without one NVD rate limits
    # more aggressively but still answers. The key is sent only as a header.
    NVD_API_KEY: str = ""
    NVD_API_BASE_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_TIMEOUT_SECONDS: float = 8.0
    NVD_CACHE_TTL_SECONDS: int = 86_400
    NVD_ERROR_TTL_SECONDS: int = 300

    # Optional Gemini briefing. Empty means the briefing is unavailable.
    # The key is sent only as a request header and is never returned.
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.0-flash"
    GEMINI_FALLBACK_MODEL: str = "gemini-2.0-flash-lite"
    # Extra attempts after the first try, only for HTTP 429 and 503, per model.
    GEMINI_MAX_RETRIES: int = 1
    GEMINI_TIMEOUT_SECONDS: float = 8.0
    GEMINI_MAX_INPUT_TOKENS: int = 1500
    GEMINI_MAX_OUTPUT_TOKENS: int = 512
    GEMINI_CACHE_TTL_SECONDS: int = 3600
    # Comma-separated receiver names. A header that merely names one of these
    # hosts is still an unverified claim. The name is not provenance.
    AUTH_TRUSTED_RECEIVERS: str = ""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore"
    )


settings = Settings()

