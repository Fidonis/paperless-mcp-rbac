"""Application settings loaded from environment / .env file."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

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

    # Audit rows (papaia.audit/1) for every call of a write or delete tool.
    # off: none (default). stdout: JSON lines on standard output (the logs go
    # to standard error, so the two never mix). file: the
    # outbox AUDIT_OUTBOX (JSON lines, counter AUDIT_OUTBOX with suffix .seq
    # next to it). papaia: that outbox, delivered to AUDIT_INGEST_URL with the
    # client certificate in AUDIT_CLIENT_DIR. A configured sink that cannot
    # work stops the server at start.
    audit_sink: Literal["off", "stdout", "file", "papaia"] = "off"
    audit_outbox: str | None = None
    audit_ingest_url: str | None = None
    audit_client_dir: str = "/run/papaia/audit"
    # The audit source this server writes as: the `writer` of every row and,
    # for the sink papaia, the common name of its client certificate.
    audit_source: str = Field(default="mcp-paperless", pattern=r"^[a-z][a-z0-9-]{0,62}$")

    # MCP server
    mcp_host: str = "0.0.0.0"
    mcp_port: int = 8000
    mcp_path: str = "/mcp"

    # Logging
    log_level: str = "INFO"

    @field_validator(
        "paperless_gate_secret_file",
        "paperless_retention_table",
        "audit_outbox",
        "audit_ingest_url",
    )
    @classmethod
    def _empty_means_unset(cls, value: str | None) -> str | None:
        # Compose renders an unset variable as an empty string.
        if value is None or not value.strip():
            return None
        return value

    @field_validator("audit_sink", mode="before")
    @classmethod
    def _sink_unset_is_off(cls, value: object) -> object:
        if value is None or (isinstance(value, str) and not value.strip()):
            return "off"
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("paperless_retention_field")
    @classmethod
    def _empty_means_default(cls, value: str) -> str:
        # An unset variable rendered empty keeps the safeguard, never switches it off.
        return value.strip() or "Retain until"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached singleton settings instance."""
    return Settings()  # type: ignore[call-arg]
