"""FastMCP server assembly: tools + ASGI auth middleware + Starlette app."""
from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import anyio.to_thread
from fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from audit.sink import AuditSink, build_sink
from auth.oidc import OIDCValidator
from config import Settings
from paperless.gate import GateSecret
from paperless.retention import RetentionTable

from .middleware import OIDCAuthMiddleware
from .tools import register_tools

logger = logging.getLogger(__name__)


async def _health(_request: Request) -> JSONResponse:
    """The health answer in the platform kit's form ``healthz.v1``: the server runs.
    Open (no token) and without any value of the configuration."""
    return JSONResponse({"status": "ok"})


def create_app(settings: Settings) -> Starlette:
    """Build the ASGI app: MCP routes + auth middleware + /healthz and /health."""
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
    # A configured audit sink that cannot work stops the start (AuditConfigError).
    audit_sink = build_sink(settings)
    if audit_sink is not None:
        logger.info("Audit rows of write and delete calls go to sink %s", settings.audit_sink)
    register_tools(mcp, settings, gate_secret, audit_sink)

    app: Starlette = mcp.http_app(path=settings.mcp_path, transport="streamable-http")
    # /healthz is what the platform's doctor probes; /health stays for existing checks.
    app.add_route("/healthz", _health, methods=["GET"])
    app.add_route("/health", _health, methods=["GET"])
    app.add_middleware(OIDCAuthMiddleware, validator=validator)
    if audit_sink is not None:
        _run_with(app, audit_sink)
    return app


def _run_with(app: Starlette, sink: AuditSink) -> None:
    """Start the sink (the delivery of the outbox) with the app and stop it after."""
    inner = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(scope_app: Starlette) -> AsyncIterator[Any]:
        sink.start()
        try:
            async with inner(scope_app) as state:
                yield state
        finally:
            await anyio.to_thread.run_sync(sink.stop)

    app.router.lifespan_context = lifespan
