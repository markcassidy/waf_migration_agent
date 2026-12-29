"""Application configuration model backed by environment variables and Secret Manager."""

from __future__ import annotations

import os
from dataclasses import dataclass

from waf_migration_agent.config.secrets import SecretManagerLoader


def _parse_bool(value: str | None, default: bool = False) -> bool:
    """Parses a boolean environment variable string safely."""
    if value is None:
        return default
    return value.strip().lower() in {"true", "1", "yes"}


@dataclass(frozen=True)
class AppSettings:
    """Immutable runtime settings for the WAF Migration Agent."""

    project_id: str
    location: str
    use_vertex_ai: bool
    model_flash: str
    model_pro: str
    session_db_url: str
    cloud_trace_enabled: bool
    cloud_dlp_enabled: bool
    model_armor_enabled: bool
    log_level: str


def load_settings(secret_loader: SecretManagerLoader | None = None) -> AppSettings:
    """Loads application settings, resolving sensitive URLs via Secret Manager."""
    loader = secret_loader or SecretManagerLoader()
    session_db_secret_name = os.getenv(
        "SECRET_NAME_SESSION_DB_URL", "waf-migration-session-db-url"
    )
    resolved_db_url = (
        loader.get_secret(
            secret_id=session_db_secret_name,
            env_var="WAF_SESSION_DB_URL",
            required=False,
            default="sqlite+aiosqlite:///./waf_migration_sessions.db",
        )
        or "sqlite+aiosqlite:///./waf_migration_sessions.db"
    )

    return AppSettings(
        project_id=os.getenv("GOOGLE_CLOUD_PROJECT", ""),
        location=os.getenv("GOOGLE_CLOUD_LOCATION", "us-central1"),
        use_vertex_ai=_parse_bool(os.getenv("GOOGLE_GENAI_USE_VERTEXAI"), default=True),
        model_flash=os.getenv("WAF_MODEL_FLASH", "gemini-2.5-flash"),
        model_pro=os.getenv("WAF_MODEL_PRO", "gemini-2.5-pro"),
        session_db_url=resolved_db_url,
        cloud_trace_enabled=_parse_bool(os.getenv("CLOUD_TRACE_ENABLED"), default=False),
        cloud_dlp_enabled=_parse_bool(os.getenv("CLOUD_DLP_ENABLED"), default=False),
        model_armor_enabled=_parse_bool(os.getenv("MODEL_ARMOR_ENABLED"), default=False),
        log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
    )
