"""The open health routes: /healthz (the platform's probe) and /health."""
from __future__ import annotations

import httpx
import pytest
from conftest import SECRET, make_settings

from mcp_app.server import create_app


@pytest.mark.parametrize("path", ["/healthz", "/health"])
async def test_health_answers_ok_without_a_token(path: str, secret_file) -> None:
    app = create_app(make_settings(secret_file))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
        response = await http.get(path)
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert SECRET not in response.text


async def test_other_paths_still_need_a_token(secret_file) -> None:
    app = create_app(make_settings(secret_file))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
        response = await http.get("/healthzz")
    assert response.status_code == 401
