"""Application settings loaded from environment / .env file."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_SRC_DIR = Path(__file__).resolve().parent
# 25 MiB, the file size the declared input schema of upload_document names.
DECLARED_UPLOAD_BYTES = 26_214_400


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
    # Realm roles of the archive, comma-separated. When set, a tool call of a
    # person whose token carries none of them is refused before anything
    # reaches Paperless. Empty: no role check.
    oidc_required_roles: str = ""

    # Paperless-ngx
    paperless_url: str = "http://paperless:8000"
    paperless_remote_user_header: str = "X-Papaia-Remote-User"
    # Informational only; the server always reads `preferred_username` from the token.
    paperless_username_claim: str = "preferred_username"
    paperless_http_timeout: float = Field(default=30.0, gt=0)
    paperless_max_download_bytes: int = Field(default=10_485_760, gt=0)  # 10 MiB
    # Largest file upload_document takes. The limit of the request follows from
    # it. The declared input schema names 25 MiB, so a higher value is refused.
    paperless_max_upload_bytes: int = Field(
        default=DECLARED_UPLOAD_BYTES, gt=0, le=DECLARED_UPLOAD_BYTES
    )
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

    # Personal area of Mein Bereich (personal-area contract version 1): a TLS
    # listener on its own port with the server certificate of the platform PKI.
    # The folder holds tls.crt, tls.key and generation; unset: no listener.
    me_tls_dir: str | None = None
    me_port: int = Field(default=8443, ge=1024, le=65535)

    # Logging
    log_level: str = "INFO"

    # Audit rows (papaia.audit/1): one row per tool call. Every row is also
    # written to standard error as one JSON line, unless AUDIT_STDERR is false.
    # Delivery to the platform's audit ingest is on when AUDIT_URL is set; it
    # then needs the client certificate, its key and the CA, and keeps the
    # rows in a SQLite outbox on a persistent volume until the ingest
    # acknowledged them. Without AUDIT_URL the server runs with the standard
    # error copy only.
    audit_writer: str = "mcp-paperless"
    audit_stderr: bool = True
    audit_url: str | None = None
    audit_cert_file: str | None = None
    audit_key_file: str | None = None
    audit_ca_file: str | None = None
    audit_outbox_file: str = "/var/lib/paperless-mcp/audit/outbox.sqlite3"

    # Language and appearance from the platform's preference store. Off while
    # PREFS_URL is unset. When set, the first call of a person per session
    # window exchanges the person's token for the audience papaia-prefs, reads
    # the person's preferences and, when they changed, writes the person's own
    # Paperless UI settings. The exchange authenticates this server's client
    # with a private key (PREFS_CLIENT_KEY_FILE, PREFS_CLIENT_KEY_ID) or a
    # client secret (PREFS_CLIENT_SECRET_FILE).
    prefs_url: str | None = None
    prefs_token_endpoint: str | None = None
    prefs_client_id: str = "mcp-paperless"
    prefs_client_key_file: str | None = None
    prefs_client_key_id: str | None = None
    prefs_client_secret_file: str | None = None
    prefs_session_window: int = Field(default=900, ge=1)
    prefs_http_timeout: float = Field(default=5.0, gt=0, le=30)

    @field_validator(
        "paperless_gate_secret_file",
        "paperless_retention_table",
        "audit_url",
        "audit_cert_file",
        "audit_key_file",
        "audit_ca_file",
        "prefs_url",
        "prefs_token_endpoint",
        "prefs_client_key_file",
        "prefs_client_key_id",
        "prefs_client_secret_file",
        "me_tls_dir",
        mode="before",
    )
    @classmethod
    def _empty_means_unset(cls, value: str | None) -> str | None:
        # Compose renders an unset variable as an empty string.
        if value is None or not value.strip():
            return None
        return value

    @property
    def required_roles(self) -> frozenset[str]:
        """The roles of ``OIDC_REQUIRED_ROLES``, any one of which is enough."""
        return frozenset(r for r in map(str.strip, self.oidc_required_roles.split(",")) if r)

    @field_validator("oidc_required_roles")
    @classmethod
    def _names_a_role(cls, value: str) -> str:
        # Something that looks set but names no role must not switch the check off.
        if value.strip() and not value.replace(",", " ").strip():
            raise ValueError("OIDC_REQUIRED_ROLES names no role")
        return value

    @field_validator("paperless_retention_field")
    @classmethod
    def _empty_means_default(cls, value: str) -> str:
        # An unset variable rendered empty keeps the safeguard, never switches it off.
        return value.strip() or "Retain until"

    @model_validator(mode="after")
    def _audit_delivery_complete(self) -> Settings:
        files = {
            "AUDIT_CERT_FILE": self.audit_cert_file,
            "AUDIT_KEY_FILE": self.audit_key_file,
            "AUDIT_CA_FILE": self.audit_ca_file,
        }
        if self.audit_url is None:
            if any(files.values()):
                raise ValueError("AUDIT_CERT_FILE, AUDIT_KEY_FILE and AUDIT_CA_FILE need AUDIT_URL")
            return self
        missing = sorted(name for name, value in files.items() if value is None)
        if missing:
            raise ValueError(f"AUDIT_URL needs {', '.join(missing)}")
        return self

    @model_validator(mode="after")
    def _ports_differ(self) -> Settings:
        if self.me_tls_dir is not None and self.me_port == self.mcp_port:
            raise ValueError("ME_PORT must differ from MCP_PORT")
        return self

    @model_validator(mode="after")
    def _prefs_complete(self) -> Settings:
        if self.prefs_url is None:
            return self
        if self.prefs_token_endpoint is None:
            raise ValueError("PREFS_URL needs PREFS_TOKEN_ENDPOINT")
        key = self.prefs_client_key_file is not None
        secret = self.prefs_client_secret_file is not None
        if key == secret:
            raise ValueError(
                "PREFS_URL needs exactly one of PREFS_CLIENT_KEY_FILE and PREFS_CLIENT_SECRET_FILE"
            )
        if key and self.prefs_client_key_id is None:
            raise ValueError("PREFS_CLIENT_KEY_FILE needs PREFS_CLIENT_KEY_ID")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached singleton settings instance."""
    return Settings()  # type: ignore[call-arg]
