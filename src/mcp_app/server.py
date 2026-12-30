"""FastMCP server assembly: tools + ASGI auth middleware + Starlette app."""
from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from auth.oidc import OIDCValidator
from config import Settings
from paperless.gate import GateSecret
from paperless.retention import RetentionTable

from .audit import AuditTrail
from .middleware import OIDCAuthMiddleware
from .personal import PersonalArea
from .prefs import Exchanger, PrefsSync
from .request_limit import RequestLimitMiddleware, raise_library_limit
from .roles import RoleCheck
from .tools import paperless_factory, register_tools

logger = logging.getLogger(__name__)


async def _health(_request: Request) -> JSONResponse:
    """The health answer in the platform kit's form ``healthz.v1``: the server runs.
    Open (no token) and without any value of the configuration."""
    return JSONResponse({"status": "ok"})


def catalog_id() -> str:
    """The catalog entry this server's operations belong to (``paperless.documents``)."""
    data = json.loads(Path(__file__).with_name("operations.json").read_text(encoding="utf-8"))
    return str(data["entry"])


def create_app(
    settings: Settings,
    *,
    audit: AuditTrail | None = None,
    prefs_exchanger: Exchanger | None = None,
) -> Starlette:
    """Build the ASGI app: MCP routes + auth middleware + /healthz and /health.

    Starting the app starts the audit delivery loop; stopping it stops the loop
    and the preference syncs still running. ``audit`` and ``prefs_exchanger``
    replace what the settings would build (tests).

    ``app.state.personal_area`` holds the personal area's app, which ``main``
    serves on its own TLS port while ``ME_TLS_DIR`` is set.
    """
    validator = OIDCValidator(
        issuer_url=settings.oidc_issuer_url,
        audience=settings.oidc_audience,
        jwks_cache_ttl=settings.oidc_jwks_cache_ttl,
    )

    gate_secret: GateSecret | None = None
    if settings.paperless_gate_secret_file:
        gate_secret = GateSecret(settings.paperless_gate_secret_file)
        # The gate may write the file after this server starts; until it is
        # there, calls answer paperless_gate_secret_unavailable.
        gate_secret.check()

    if settings.paperless_retention_table:
        # A broken table refuses every deletion; say so at start, not only per call.
        RetentionTable(settings.paperless_retention_table).check()

    mcp: FastMCP = FastMCP(
        name="paperless-mcp-rbac",
        instructions=(
            "MCP server exposing Paperless-ngx via OIDC per-user authentication. "
            "Every request is forwarded to Paperless on behalf of the authenticated user; "
            "Paperless enforces its own permission model. "
            "Requires a valid OIDC bearer token in the Authorization header. "
            "describe_access and check_access tell the caller's own rights; "
            "confirm the delete right with check_access before delete_document. "
            "delete_document refuses while a retention period runs (retention_active); "
            "get_document_metadata shows the retention date."
        ),
    )
    if settings.required_roles:
        logger.info("Tool calls of persons need one of %d role(s)", len(settings.required_roles))
    else:
        logger.info("OIDC_REQUIRED_ROLES is empty: tool calls are not checked for a role")
    trail = audit or AuditTrail.from_settings(settings, catalog_id())
    prefs = PrefsSync.from_settings(
        settings, paperless_factory(settings, gate_secret), prefs_exchanger
    )
    register_tools(mcp, settings, gate_secret, audit=trail, prefs=prefs)

    app: Starlette = mcp.http_app(path=settings.mcp_path, transport="streamable-http")
    mcp_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: Any) -> AsyncIterator[Any]:
        trail.start()
        try:
            async with mcp_lifespan(application) as state:
                raise_library_limit(
                    app, settings.mcp_path, settings.paperless_max_upload_bytes
                )
                yield state
        finally:
            if prefs is not None:
                await prefs.close()
            trail.stop()

    app.router.lifespan_context = lifespan
    app.state.audit = trail
    app.state.prefs = prefs
    # /healthz is what the platform's doctor probes; /health stays for existing checks.
    app.add_route("/healthz", _health, methods=["GET"])
    app.add_route("/health", _health, methods=["GET"])
    # The one added last runs first: the token is checked before a body is read.
    app.add_middleware(
        RequestLimitMiddleware,
        max_upload=settings.paperless_max_upload_bytes,
        roles=RoleCheck(settings.required_roles),
    )
    app.add_middleware(OIDCAuthMiddleware, validator=validator)
    # The personal area: its own app on its own TLS port (main.py), with the same
    # token check, gate secret and audit trail as the tools.
    app.state.personal_area = PersonalArea(settings, audit=trail, gate_secret=gate_secret)
    return app
