"""Shared fixtures: the whole ASGI app driven over MCP (JSON-RPC over HTTP)."""
from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from auth.models import OIDCClaims
from auth.oidc import OIDCValidator
from config import Settings
from mcp_app.server import create_app

PAPERLESS = "http://paperless:8001"
SECRET = "s3cr3t-Value_0123456789abcdefghijklmnop"


def make_settings(gate_secret_file: Path | None = None, **overrides: Any) -> Settings:
    return Settings(
        oidc_issuer_url="https://keycloak.example.com/realms/test",
        paperless_url=PAPERLESS,
        paperless_gate_secret_file=str(gate_secret_file) if gate_secret_file else None,
        **overrides,
    )


@pytest.fixture
def secret_file(tmp_path: Path) -> Path:
    path = tmp_path / "secret"
    path.write_text(SECRET + "\n", encoding="ascii")
    return path


class McpClient:
    """A minimal MCP client over the streamable HTTP transport of the app."""

    def __init__(self, http: httpx.AsyncClient) -> None:
        self.http = http
        self.session: str | None = None
        self._id = 0

    async def send(
        self, method: str, params: dict[str, Any] | None = None, headers: dict[str, str] | None = None
    ) -> dict[str, Any]:
        self._id += 1
        # Taken before the request: concurrent calls share the counter.
        request_id = self._id
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            body["params"] = params
        response = await self.http.post("/mcp", json=body, headers=self._headers(headers))
        assert response.status_code == 200, response.text
        session = response.headers.get("mcp-session-id")
        if session:
            self.session = session
        return _message(response, request_id)

    async def notify(self, method: str) -> None:
        body = {"jsonrpc": "2.0", "method": method}
        response = await self.http.post("/mcp", json=body, headers=self._headers(None))
        assert response.status_code in (200, 202), response.text

    def _headers(self, extra: dict[str, str] | None) -> dict[str, str]:
        headers = {
            "Authorization": "Bearer test-token",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        headers.update(extra or {})
        return headers

    async def initialize(self) -> None:
        await self.send(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "tests", "version": "0"},
            },
        )
        await self.notify("notifications/initialized")

    async def list_tools(self) -> list[dict[str, Any]]:
        message = await self.send("tools/list")
        tools: list[dict[str, Any]] = message["result"]["tools"]
        return tools

    async def call(
        self, name: str, arguments: dict[str, Any], headers: dict[str, str] | None = None
    ) -> dict[str, Any]:
        message = await self.send("tools/call", {"name": name, "arguments": arguments}, headers)
        result: dict[str, Any] = message["result"]
        return result


def _message(response: httpx.Response, request_id: int) -> dict[str, Any]:
    if response.headers.get("content-type", "").startswith("application/json"):
        message: dict[str, Any] = response.json()
        return message
    for line in response.text.splitlines():
        if line.startswith("data:"):
            data = json.loads(line[5:].strip())
            if isinstance(data, dict) and data.get("id") == request_id:
                return data
    raise AssertionError(f"no JSON-RPC response with id {request_id}")


def error_text(result: dict[str, Any]) -> str:
    assert result.get("isError") is True, result
    text: str = result["content"][0]["text"]
    return text


@pytest.fixture
def mcp_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Callable[..., Any]:
    """``async with mcp_client(settings, username="anna") as client`` over the real app;
    ``claims`` replaces the claims of the stubbed token check."""

    @asynccontextmanager
    async def connect(
        settings: Settings, username: str = "anna", claims: OIDCClaims | None = None
    ) -> AsyncIterator[McpClient]:
        if claims is None:
            claims = OIDCClaims(sub="sub-" + username, preferred_username=username)
        monkeypatch.setattr(OIDCValidator, "validate", AsyncMock(return_value=claims))
        app = create_app(settings)
        transport = httpx.ASGITransport(app=app)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=transport, base_url="http://testserver") as http,
        ):
            client = McpClient(http)
            await client.initialize()
            yield client

    return connect
