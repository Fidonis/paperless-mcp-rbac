"""The gate secret: sent on every Paperless call, re-read after a rotation,
missing or unusable files answered with a clear error, never logged."""
from __future__ import annotations

import logging
import os
from pathlib import Path

import httpx
import pytest
import respx
from conftest import PAPERLESS, SECRET, error_text, make_settings
from papaia_kit.correlation import is_valid_correlation_id

from config import Settings
from paperless.client import GateRefusedError, paperless_client
from paperless.gate import GATE_HEADER, GateSecret, GateSecretError

NGINX_403 = (
    b"<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n"
    b"<center><h1>403 Forbidden</h1></center>\r\n<hr><center>nginx</center>\r\n"
    b"</body>\r\n</html>\r\n"
)
NGINX_400 = NGINX_403.replace(b"403 Forbidden", b"400 Bad Request")
ROTATED = "r0tated-Value_9876543210zyxwvutsrqponmlkj"


def _client(secret: GateSecret | None, username: str = "anna"):
    return paperless_client(
        PAPERLESS,
        username,
        remote_user_header="X-Papaia-Remote-User",
        http_timeout=5.0,
        gate_secret=secret,
    )


# ---------------------------------------------------------------------------
# Reading the secret file
# ---------------------------------------------------------------------------


def test_read_strips_one_line_break(secret_file: Path) -> None:
    assert GateSecret(secret_file).read() == SECRET


def test_read_without_line_break(tmp_path: Path) -> None:
    path = tmp_path / "secret"
    path.write_bytes(SECRET.encode())
    assert GateSecret(path).read() == SECRET


def test_read_crlf_line_break(tmp_path: Path) -> None:
    path = tmp_path / "secret"
    path.write_bytes(SECRET.encode() + b"\r\n")
    assert GateSecret(path).read() == SECRET


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (b"", "empty"),
        (b"\n", "empty"),
        (b"two words\n", "malformed"),
        (b"line-one\nline-two\n", "malformed"),
        (b"value\x00", "malformed"),
        (b"caf\xc3\xa9-secret", "malformed"),
        (b"x" * 4097, "malformed"),
    ],
)
def test_read_refuses_unusable_files(tmp_path: Path, content: bytes, reason: str) -> None:
    path = tmp_path / "secret"
    path.write_bytes(content)
    with pytest.raises(GateSecretError) as caught:
        GateSecret(path).read()
    assert caught.value.reason == reason


def test_read_missing_file(tmp_path: Path) -> None:
    with pytest.raises(GateSecretError) as caught:
        GateSecret(tmp_path / "absent").read()
    assert caught.value.reason == "missing"


def test_error_names_the_file_never_the_value(tmp_path: Path) -> None:
    path = tmp_path / "secret"
    path.write_text("bad value with spaces\n", encoding="ascii")
    with pytest.raises(GateSecretError) as caught:
        GateSecret(path).read()
    assert str(path) in str(caught.value)
    assert "bad value" not in str(caught.value)


def test_check_logs_the_path_only(
    secret_file: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    assert GateSecret(secret_file).check() is True
    assert GateSecret(tmp_path / "absent").check() is False
    assert "absent is missing" in caplog.text
    assert SECRET not in caplog.text


# ---------------------------------------------------------------------------
# The header on every request
# ---------------------------------------------------------------------------


@respx.mock
async def test_every_request_carries_the_secret(secret_file: Path) -> None:
    route = respx.route(host="paperless").mock(return_value=httpx.Response(200, json={}))
    async with _client(GateSecret(secret_file)) as client:
        await client.get("/api/documents/")
        await client.post("/api/tags/", json={"name": "t"})
        await client.patch("/api/documents/1/", json={})
        await client.delete("/api/documents/1/")
    assert route.call_count == 4
    for call in route.calls:
        assert call.request.headers[GATE_HEADER] == SECRET
        assert call.request.headers["X-Papaia-Remote-User"] == "anna"


@respx.mock
async def test_rotation_applies_to_the_next_request(secret_file: Path) -> None:
    route = respx.route(host="paperless").mock(return_value=httpx.Response(200, json={}))
    secret = GateSecret(secret_file)
    async with _client(secret) as client:
        await client.get("/api/documents/")
        # The gate writes the new value beside the old file and renames it into place.
        part = secret_file.with_name(".secret.new")
        part.write_text(ROTATED + "\n", encoding="ascii")
        os.replace(part, secret_file)
        await client.get("/api/documents/")
    async with _client(secret) as client:
        await client.get("/api/documents/")
    sent = [call.request.headers[GATE_HEADER] for call in route.calls]
    assert sent == [SECRET, ROTATED, ROTATED]


@respx.mock
async def test_rotation_in_place_is_read_as_well(secret_file: Path) -> None:
    route = respx.route(host="paperless").mock(return_value=httpx.Response(200, json={}))
    secret = GateSecret(secret_file)
    async with _client(secret) as client:
        await client.get("/api/tags/")
    secret_file.write_text(ROTATED + "\n", encoding="ascii")
    async with _client(secret) as client:
        await client.get("/api/tags/")
    assert [c.request.headers[GATE_HEADER] for c in route.calls] == [SECRET, ROTATED]


@respx.mock
async def test_missing_file_sends_nothing(tmp_path: Path) -> None:
    route = respx.route(host="paperless").mock(return_value=httpx.Response(200, json={}))
    async with _client(GateSecret(tmp_path / "absent")) as client:
        with pytest.raises(GateSecretError):
            await client.get("/api/documents/")
    assert route.call_count == 0


@respx.mock
async def test_without_a_gate_no_gate_header() -> None:
    route = respx.route(host="paperless").mock(return_value=httpx.Response(200, json={}))
    async with _client(None) as client:
        await client.get("/api/documents/")
    assert GATE_HEADER.lower() not in {k.lower() for k in route.calls.last.request.headers}


@respx.mock
async def test_redirects_are_not_followed(secret_file: Path) -> None:
    respx.get(f"{PAPERLESS}/api/documents/").mock(
        return_value=httpx.Response(302, headers={"Location": "http://elsewhere.test/"})
    )
    elsewhere = respx.route(host="elsewhere.test").mock(return_value=httpx.Response(200))
    async with _client(GateSecret(secret_file)) as client:
        response = await client.get("/api/documents/")
    assert response.status_code == 302
    assert elsewhere.call_count == 0


# ---------------------------------------------------------------------------
# Refusals of the gate itself
# ---------------------------------------------------------------------------


@respx.mock
async def test_gate_refusal_of_the_secret_is_recognised(secret_file: Path) -> None:
    respx.get(f"{PAPERLESS}/api/documents/").mock(
        return_value=httpx.Response(403, content=NGINX_403, headers={"Content-Type": "text/html"})
    )
    async with _client(GateSecret(secret_file)) as client:
        with pytest.raises(GateRefusedError) as caught:
            await client.get("/api/documents/")
    assert caught.value.kind == "secret"


@respx.mock
async def test_gate_refusal_of_a_malformed_name_is_recognised(secret_file: Path) -> None:
    respx.get(f"{PAPERLESS}/api/documents/").mock(
        return_value=httpx.Response(400, content=NGINX_400, headers={"Content-Type": "text/html"})
    )
    async with _client(GateSecret(secret_file)) as client:
        with pytest.raises(GateRefusedError) as caught:
            await client.get("/api/documents/")
    assert caught.value.kind == "name"


@respx.mock
async def test_paperless_403_is_not_a_gate_refusal(secret_file: Path) -> None:
    respx.get(f"{PAPERLESS}/api/documents/1/notes/").mock(
        return_value=httpx.Response(403, content=b"Insufficient permissions to view notes")
    )
    async with _client(GateSecret(secret_file)) as client:
        response = await client.get("/api/documents/1/notes/")
    assert response.status_code == 403


# ---------------------------------------------------------------------------
# Through the MCP server
# ---------------------------------------------------------------------------


@respx.mock
async def test_tool_call_sends_secret_identity_and_correlation_id(secret_file: Path, mcp_client) -> None:
    route = respx.get(f"{PAPERLESS}/api/tags/").mock(
        return_value=httpx.Response(200, json={"count": 0, "results": []})
    )
    async with mcp_client(make_settings(secret_file), username="anna") as mcp:
        result = await mcp.call("list_tags", {}, headers={"X-Papaia-Correlation-Id": "cid-123"})
        assert result.get("isError") is not True
        await mcp.call("list_tags", {}, headers={"X-Papaia-Correlation-Id": "not valid!"})
    first, second = route.calls[0].request.headers, route.calls[1].request.headers
    assert first[GATE_HEADER] == SECRET
    assert first["X-Papaia-Remote-User"] == "anna"
    assert first["X-Papaia-Correlation-Id"] == "cid-123"
    # An invalid id is replaced by a new one, never passed on (papaia_kit.correlation).
    assert second["X-Papaia-Correlation-Id"] != "not valid!"
    assert is_valid_correlation_id(second["X-Papaia-Correlation-Id"])


@respx.mock
async def test_tool_call_after_rotation_uses_the_new_secret(secret_file: Path, mcp_client) -> None:
    route = respx.get(f"{PAPERLESS}/api/tags/").mock(
        return_value=httpx.Response(200, json={"count": 0, "results": []})
    )
    async with mcp_client(make_settings(secret_file)) as mcp:
        await mcp.call("list_tags", {})
        part = secret_file.with_name(".secret.new")
        part.write_text(ROTATED + "\n", encoding="ascii")
        os.replace(part, secret_file)
        await mcp.call("list_tags", {})
    assert [c.request.headers[GATE_HEADER] for c in route.calls] == [SECRET, ROTATED]


@respx.mock
async def test_tool_call_without_secret_file_answers_a_clear_error(
    tmp_path: Path, mcp_client, caplog: pytest.LogCaptureFixture
) -> None:
    route = respx.route(host="paperless").mock(return_value=httpx.Response(200, json={}))
    missing = tmp_path / "secret"
    async with mcp_client(make_settings(missing)) as mcp:
        assert "is missing" in caplog.text  # startup warning
        text = error_text(await mcp.call("get_document", {"id": 1}))
        assert text.startswith("paperless_gate_secret_unavailable:")
        assert "PAPERLESS_GATE_SECRET_FILE" in text
        # Once the gate has written the file, the next call goes through.
        missing.write_text(SECRET + "\n", encoding="ascii")
        result = await mcp.call("get_document", {"id": 1})
        assert result.get("isError") is not True
    assert route.call_count == 1


@respx.mock
async def test_tool_call_with_empty_secret_file_answers_a_clear_error(
    tmp_path: Path, mcp_client
) -> None:
    route = respx.route(host="paperless").mock(return_value=httpx.Response(200, json={}))
    empty = tmp_path / "secret"
    empty.write_text("", encoding="ascii")
    async with mcp_client(make_settings(empty)) as mcp:
        text = error_text(await mcp.call("check_access", {"resources": [1], "right": "read"}))
    assert text.startswith("paperless_gate_secret_unavailable:")
    assert route.call_count == 0


@respx.mock
async def test_tool_call_refused_by_the_gate(secret_file: Path, mcp_client) -> None:
    respx.get(f"{PAPERLESS}/api/documents/5/").mock(
        return_value=httpx.Response(403, content=NGINX_403, headers={"Content-Type": "text/html"})
    )
    async with mcp_client(make_settings(secret_file)) as mcp:
        text = error_text(await mcp.call("get_document", {"id": 5}))
    assert text.startswith("paperless_gate_refused:")
    assert SECRET not in text


@respx.mock
async def test_without_gate_configured_no_secret_is_needed(mcp_client) -> None:
    route = respx.get(f"{PAPERLESS}/api/tags/").mock(
        return_value=httpx.Response(200, json={"count": 0, "results": []})
    )
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("list_tags", {})
    assert result.get("isError") is not True
    assert GATE_HEADER.lower() not in {k.lower() for k in route.calls.last.request.headers}


def test_empty_variable_means_no_gate() -> None:
    assert make_settings(None).paperless_gate_secret_file is None
    settings = Settings(oidc_issuer_url="https://kc.example/realms/t", paperless_gate_secret_file="  ")
    assert settings.paperless_gate_secret_file is None
