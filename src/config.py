"""Application settings loaded from environment / .env file."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_SRC_DIR = Path(__file__).resolve().parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(_SRC_DIR / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # OIDC / Keycloak
    oidc_issuer_url: str = Field(min_length=1)
    oidc_audience: str = "mcp-paperless"
    oidc_jwks_cache_ttl: int = Field(default=3600, ge=0)

    # Paperless-ngx
    paperless_url: str = "http://paperless:8000"
    paperless_remote_user_header: str = "X-Papaia-Remote-User"
    # Informational only; the server always reads `preferred_username` from the token.
    paperless_username_claim: str = "preferred_username"
    paperless_http_timeout: float = Field(default=30.0, gt=0)
    paperless_max_download_bytes: int = Field(default=10_485_760, gt=0)  # 10 MiB
    # File holding the secret of a gate in front of Paperless. When set, every
    # request to PAPERLESS_URL carries it in X-Papaia-Gate, read anew from the
    # file for each request so that a rotated secret applies at once. Unset:
    # no gate header (a Paperless reached directly or through an own proxy).
    paperless_gate_secret_file: str | None = None
    # Retention: delete_document refuses while a document's retention date is
    # today or later. The date comes from the custom field of this name (data
    # type date) and, when that is empty, from the retention table: a YAML
    # file mapping document type ids to a period in years, counted from the
    # end of the calendar year of the document's created date. Unset table:
    # the field alone decides.
    paperless_retention_field: str = Field(default="Retain until", max_length=128)
    paperless_retention_table: str | None = None

    # MCP server
    mcp_host: str = "0.0.0.0"
    mcp_port: int = 8000
    mcp_path: str = "/mcp"

    # Logging
    log_level: str = "INFO"

    @field_validator(
        "paperless_gate_secret_file",
        "paperless_retention_table",
    )
    @classmethod
    def _empty_means_unset(cls, value: str | None) -> str | None:
        # Compose renders an unset variable as an empty string.
        if value is None or not value.strip():
            return None
        return value

    @field_validator("paperless_retention_field")
    @classmethod
    def _empty_means_default(cls, value: str) -> str:
        # An unset variable rendered empty keeps the safeguard, never switches it off.
        return value.strip() or "Retain until"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached singleton settings instance."""
    return Settings()  # type: ignore[call-arg]
