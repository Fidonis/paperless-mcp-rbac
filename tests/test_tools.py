"""The tools as the catalog declares them: names, versions, input schemas, effects,
and the 15 tools of 0.1 with their parameters kept; error mapping through the server."""
from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from conftest import PAPERLESS, error_text, make_settings

from mcp_app.operations import OPERATIONS, load_operations
from paperless import api

DECLARATION = Path(__file__).resolve().parent.parent / "src" / "mcp_app" / "operations.json"

# The tools of 0.1.x and their parameters (required ones marked), which 0.2.0 keeps.
TOOLS_01: dict[str, dict[str, bool]] = {
    "search_documents": {"query": False, "page": False, "page_size": False, "ordering": False},
    "get_document": {"id": True},
    "get_document_metadata": {"id": True},
    "get_document_content": {"id": True},
    "download_document": {"id": True},
    "list_tags": {},
    "list_correspondents": {},
    "list_document_types": {},
    "get_notes": {"id": True},
    "upload_document": {
        "file_base64": True, "filename": True, "title": False, "correspondent": False,
        "document_type": False, "tags": False, "created": False,
    },
    "update_document": {
        "id": True, "title": False, "tags": False, "correspondent": False,
        "document_type": False, "owner": False, "custom_fields": False,
    },
    "delete_document": {"id": True},
    "add_note": {"id": True, "note": True},
    "create_tag": {"name": True, "color": False},
    "create_correspondent": {"name": True},
}
STANDARD = {"describe_access", "check_access"}
# Tools added after 0.2.
ADDED = {"list_custom_fields", "add_tags", "remove_tags"}
# search_documents as 0.1 declared it (version 1); version 2 adds optional filters.
SEARCH_01 = {
    "query": {"type": "string", "maxLength": 500},
    "page": {"type": "integer", "minimum": 1},
    "page_size": {"type": "integer", "minimum": 1, "maximum": 100},
    "ordering": {"type": "string", "pattern": "^-?[a-z_]{1,40}$"},
}
SEARCH_FILTERS = {
    "correspondent", "document_type", "tags_all", "added_after", "added_before", "inbox",
}


@pytest.fixture
async def tools(mcp_client) -> dict[str, dict[str, Any]]:
    async with mcp_client(make_settings(None)) as mcp:
        listed = await mcp.list_tools()
    return {tool["name"]: tool for tool in listed}


def test_declaration_names_every_tool_once() -> None:
    """The catalog takes each operation name once (papaia add-ons check), so a
    name carries a single version."""
    data = json.loads(DECLARATION.read_text(encoding="utf-8"))
    assert data["entry"] == "paperless.documents"
    assert data["audience"] == "mcp-paperless"
    names = [op["name"] for op in data["operations"]]
    assert len(names) == len(set(names)) == 20
    assert set(names) == set(TOOLS_01) | STANDARD | ADDED
    versions = {op["name"]: op["version"] for op in data["operations"]}
    assert versions.pop("search_documents") == 2
    assert versions.pop("download_document") == 2
    assert set(versions.values()) == {1}


def test_a_name_declared_twice_is_refused(tmp_path: Path) -> None:
    data = json.loads(DECLARATION.read_text(encoding="utf-8"))
    again = dict(data["operations"][0], version=data["operations"][0]["version"] + 1)
    data["operations"].append(again)
    path = tmp_path / "operations.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="declared twice"):
        load_operations(path)


def test_search_version_2_reads_every_version_1_input_the_same() -> None:
    schema = OPERATIONS["search_documents"].input_schema
    properties = schema["properties"]
    assert {field: properties[field] for field in SEARCH_01} == SEARCH_01
    assert set(properties) == set(SEARCH_01) | SEARCH_FILTERS
    assert "required" not in schema and schema["additionalProperties"] is False


async def test_tools_list_reports_exactly_the_declared_operations(tools: dict[str, Any]) -> None:
    assert set(tools) == set(OPERATIONS)


async def test_input_schemas_are_the_declared_ones(tools: dict[str, Any]) -> None:
    for name, operation in OPERATIONS.items():
        assert tools[name]["inputSchema"] == operation.input_schema, name
        assert tools[name]["outputSchema"] == operation.output_schema == {"type": "object"}, name


async def test_annotations_follow_effect_and_retry(tools: dict[str, Any]) -> None:
    for name, operation in OPERATIONS.items():
        hints = tools[name]["annotations"]
        assert hints["readOnlyHint"] is (operation.effect in ("read", "check")), name
        assert hints["destructiveHint"] is (operation.effect == "delete"), name
        assert hints["idempotentHint"] is (operation.retry in ("safe", "idempotent")), name
    assert OPERATIONS["delete_document"].effect == "delete"
    assert OPERATIONS["check_access"].effect == "check"
    assert OPERATIONS["describe_access"].effect == "read"


async def test_tools_of_01_keep_their_parameters(tools: dict[str, Any]) -> None:
    for name, parameters in TOOLS_01.items():
        schema = tools[name]["inputSchema"]
        # Version 2 of search_documents adds optional filters only, version 2 of
        # download_document the optional flag ``original``.
        added = {"search_documents": SEARCH_FILTERS, "download_document": {"original"}}.get(
            name, set()
        )
        assert set(schema.get("properties", {})) == set(parameters) | added, name
        required = {p for p, needed in parameters.items() if needed}
        assert set(schema.get("required", [])) == required, name
        assert schema["additionalProperties"] is False, name


async def test_check_access_takes_up_to_100_document_ids(tools: dict[str, Any]) -> None:
    schema = tools["check_access"]["inputSchema"]
    assert schema["required"] == ["resources", "right"]
    assert schema["properties"]["resources"]["maxItems"] == 100
    assert schema["properties"]["right"] == {"enum": ["read", "write", "delete"]}
    assert tools["describe_access"]["inputSchema"] == {"type": "object", "additionalProperties": False}


# ---------------------------------------------------------------------------
# Input checks before anything reaches Paperless
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "arguments", "field"),
    [
        ("search_documents", {"page_size": 101}, "page_size: maximum"),
        ("search_documents", {"query": "x" * 501}, "query: maxLength"),
        ("search_documents", {"ordering": "title; drop"}, "ordering: pattern"),
        ("search_documents", {"unknown": 1}, "arguments: additionalProperties"),
        ("get_document", {}, "arguments: required"),
        ("get_document", {"id": 0}, "id: minimum"),
        ("get_document", {"id": True}, "id: type"),
        ("upload_document", {"file_base64": "aGVsbG8=", "filename": "a.pdf", "created": "31.12.2026"},
         "created: format"),
        ("update_document", {"id": 1, "tags": [1, 1]}, "tags: uniqueItems"),
        ("add_note", {"id": 1, "note": ""}, "note: minLength"),
        ("create_tag", {"name": "t", "color": "red"}, "color: pattern"),
    ],
)
@respx.mock
async def test_invalid_input_is_refused_without_the_value(
    mcp_client, name: str, arguments: dict[str, Any], field: str
) -> None:
    route = respx.route(host="paperless").mock(return_value=httpx.Response(200, json={}))
    async with mcp_client(make_settings(None)) as mcp:
        text = error_text(await mcp.call(name, arguments))
    assert text == f"invalid_input: {field}"
    assert route.call_count == 0


@respx.mock
async def test_null_for_an_optional_field_is_left_out(mcp_client) -> None:
    route = respx.get(f"{PAPERLESS}/api/documents/").mock(
        return_value=httpx.Response(200, json={"count": 0, "results": []})
    )
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("search_documents", {"query": None, "ordering": None, "page_size": 10})
    assert result.get("isError") is not True
    params = route.calls.last.request.url.params
    assert "search" not in params and "ordering" not in params
    assert params["page_size"] == "10" and params["page"] == "1"


@respx.mock
async def test_null_for_a_required_field_is_refused(mcp_client) -> None:
    async with mcp_client(make_settings(None)) as mcp:
        text = error_text(await mcp.call("get_document", {"id": None}))
    assert text == "invalid_input: id: type"


# ---------------------------------------------------------------------------
# Answers and error mapping
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "arguments", "method", "path"),
    [
        ("search_documents", {"query": "invoice"}, "GET", "/api/documents/"),
        ("get_document", {"id": 3}, "GET", "/api/documents/3/"),
        ("update_document", {"id": 3, "title": "x"}, "PATCH", "/api/documents/3/"),
        # The retention check reads the document first.
        ("delete_document", {"id": 3}, "GET", "/api/documents/3/"),
        ("add_note", {"id": 3, "note": "n"}, "POST", "/api/documents/3/notes/"),
        ("create_tag", {"name": "t"}, "POST", "/api/tags/"),
        ("list_document_types", {}, "GET", "/api/document_types/"),
    ],
)
@respx.mock
async def test_unknown_user_is_a_clear_tool_error(
    mcp_client, secret_file: Path, name: str, arguments: dict[str, Any], method: str, path: str
) -> None:
    respx.route(method=method, url=f"{PAPERLESS}{path}").mock(
        return_value=httpx.Response(
            403, content=b'{"error":"paperless_unknown_user"}\n',
            headers={"Content-Type": "application/json"},
        )
    )
    async with mcp_client(make_settings(secret_file)) as mcp:
        text = error_text(await mcp.call(name, arguments))
    assert text.startswith("paperless_unknown_user:")


@respx.mock
async def test_paperless_403_stays_forbidden(mcp_client) -> None:
    respx.get(f"{PAPERLESS}/api/documents/3/").mock(
        return_value=httpx.Response(403, json={"detail": "You do not have permission."})
    )
    async with mcp_client(make_settings(None)) as mcp:
        assert error_text(await mcp.call("get_document", {"id": 3})) == "forbidden"


@respx.mock
async def test_get_notes_answers_an_object(mcp_client) -> None:
    respx.get(f"{PAPERLESS}/api/documents/3/notes/").mock(
        return_value=httpx.Response(200, json=[{"id": 1, "note": "checked"}])
    )
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("get_notes", {"id": 3})
    assert result["structuredContent"] == {"id": 3, "notes": [{"id": 1, "note": "checked"}]}


OLD_NOTE = {"id": 1, "note": "old"}
NEW_NOTE = {"id": 2, "note": "new"}
NOTES_URL = f"{PAPERLESS}/api/documents/3/notes/"


@pytest.mark.parametrize(
    "answered",
    [
        pytest.param([NEW_NOTE, OLD_NOTE], id="3.5-lists-the-new-note"),
        pytest.param([OLD_NOTE], id="3.6-lists-the-notes-from-before"),
        pytest.param([], id="3.6-first-note-of-the-document"),
    ],
)
@respx.mock
async def test_add_note_lists_the_new_note_with_every_paperless(
    mcp_client, answered: list[dict[str, Any]]
) -> None:
    post = respx.post(NOTES_URL).mock(return_value=httpx.Response(200, json=answered))
    read = respx.get(NOTES_URL).mock(
        return_value=httpx.Response(200, json=[NEW_NOTE, OLD_NOTE])
    )
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("add_note", {"id": 3, "note": "new"})
    assert result["structuredContent"] == {"id": 3, "notes": [NEW_NOTE, OLD_NOTE]}
    assert post.call_count == read.call_count == 1
    assert json.loads(post.calls.last.request.content) == {"note": "new"}


@pytest.mark.parametrize(
    "read",
    [
        pytest.param(httpx.Response(500), id="paperless-fails"),
        pytest.param(httpx.Response(403, json={"detail": "no"}), id="forbidden"),
        pytest.param(httpx.Response(200, json={"error": "see the log"}), id="error-with-200"),
        pytest.param(httpx.Response(200, content=b"<html>"), id="no-json"),
        pytest.param(httpx.ConnectError("gone"), id="unreachable"),
        pytest.param(httpx.ReadTimeout("slow"), id="timeout"),
    ],
)
@respx.mock
async def test_a_stored_note_is_never_an_error_when_the_list_cannot_be_read(
    mcp_client, read: Any
) -> None:
    post = respx.post(NOTES_URL).mock(return_value=httpx.Response(200, json=[OLD_NOTE]))
    route = respx.get(NOTES_URL)
    if isinstance(read, Exception):
        route.mock(side_effect=read)
    else:
        route.mock(return_value=read)
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("add_note", {"id": 3, "note": "new"})
    assert result.get("isError") is not True
    answer = result["structuredContent"]
    assert answer["stored"] is True and "Do not add the note again" in answer["message"]
    assert answer["id"] == 3 and answer["notes"] == [OLD_NOTE]
    assert post.call_count == 1


@respx.mock
async def test_a_slow_read_after_a_stored_note_is_cut_short(
    mcp_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def slow(_request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(30)
        raise AssertionError("not cut short")

    monkeypatch.setattr(api, "NOTES_READ_TIMEOUT", 0.05)
    respx.post(NOTES_URL).mock(return_value=httpx.Response(200, json=[]))
    respx.get(NOTES_URL).mock(side_effect=slow)
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("add_note", {"id": 3, "note": "new"})
    assert result["structuredContent"]["stored"] is True


@pytest.mark.parametrize(
    "answered",
    [
        # What Paperless sends when saving fails, also after the note was written.
        pytest.param(httpx.Response(200, json={"error": "Error saving note"}), id="error-with-200"),
        pytest.param(httpx.Response(200, content=b"<html>"), id="no-json"),
        pytest.param(httpx.Response(500), id="server-error"),
        pytest.param(httpx.Response(504), id="gate-gave-up"),
        pytest.param(httpx.ReadTimeout("slow"), id="no-answer-in-time"),
        pytest.param(httpx.RemoteProtocolError("gone"), id="connection-broken"),
    ],
)
@respx.mock
async def test_an_unconfirmed_note_says_so_and_never_asks_to_retry(
    mcp_client, answered: Any
) -> None:
    route = respx.post(NOTES_URL)
    if isinstance(answered, Exception):
        route.mock(side_effect=answered)
    else:
        route.mock(return_value=answered)
    read = respx.get(NOTES_URL).mock(return_value=httpx.Response(200, json=[]))
    async with mcp_client(make_settings(None)) as mcp:
        text = error_text(await mcp.call("add_note", {"id": 3, "note": "new"}))
    assert text.startswith("note_unconfirmed:") and "get_notes" in text
    assert not read.called


@respx.mock
async def test_a_note_that_never_reached_paperless_is_not_called_unconfirmed(mcp_client) -> None:
    respx.post(NOTES_URL).mock(side_effect=httpx.ConnectError("refused"))
    async with mcp_client(make_settings(None)) as mcp:
        text = error_text(await mcp.call("add_note", {"id": 3, "note": "new"}))
    assert "note_unconfirmed" not in text


@pytest.mark.parametrize(("status", "text"), [(403, "forbidden"), (404, "not_found")])
@respx.mock
async def test_a_refused_note_stays_an_error(mcp_client, status: int, text: str) -> None:
    respx.post(NOTES_URL).mock(return_value=httpx.Response(status, json={"detail": "no"}))
    read = respx.get(NOTES_URL).mock(return_value=httpx.Response(200, json=[]))
    async with mcp_client(make_settings(None)) as mcp:
        assert error_text(await mcp.call("add_note", {"id": 3, "note": "new"})) == text
    assert not read.called


@respx.mock
async def test_upload_answers_the_task_id(mcp_client) -> None:
    route = respx.post(f"{PAPERLESS}/api/documents/post_document/").mock(
        return_value=httpx.Response(200, json="4f6c1a2e-task")
    )
    file_base64 = base64.b64encode(b"%PDF-1.7 test").decode()
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call(
            "upload_document",
            {"file_base64": file_base64, "filename": "a.pdf", "tags": [1, 2], "created": "2026-11-30"},
        )
    assert result["structuredContent"] == {"task_id": "4f6c1a2e-task"}
    assert b"%PDF-1.7 test" in route.calls.last.request.content


@respx.mock
async def test_download_answers_base64(mcp_client) -> None:
    respx.get(f"{PAPERLESS}/api/documents/3/download/").mock(
        return_value=httpx.Response(200, content=b"\x00\x01binary", headers={"Content-Type": "application/pdf"})
    )
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("download_document", {"id": 3})
    payload = result["structuredContent"]
    assert base64.b64decode(payload["data_base64"]) == b"\x00\x01binary"
    assert payload["size"] == 8 and payload["content_type"] == "application/pdf"
    assert payload["original"] is False and "filename" not in payload


@respx.mock
async def test_download_of_the_original_asks_paperless_for_it(mcp_client) -> None:
    route = respx.get(f"{PAPERLESS}/api/documents/3/download/").mock(
        return_value=httpx.Response(
            200,
            content=b"%PDF-1.7 zugferd",
            headers={
                "Content-Type": "application/pdf",
                "Content-Disposition": 'attachment; filename="../../RE-2026-17.pdf"',
            },
        )
    )
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("download_document", {"id": 3, "original": True})
    assert route.calls.last.request.url.params["original"] == "true"
    payload = result["structuredContent"]
    assert payload["original"] is True
    assert payload["filename"] == "RE-2026-17.pdf"
    async with mcp_client(make_settings(None)) as mcp:
        await mcp.call("download_document", {"id": 3})
    assert "original" not in route.calls.last.request.url.params


@pytest.mark.parametrize(
    ("header", "name"),
    [
        ("attachment; filename*=UTF-8''Rechnung%20M%C3%A4rz.pdf", "Rechnung März.pdf"),
        ('inline; filename="C:\\scan\\beleg.pdf"', "beleg.pdf"),
        ("attachment", None),
        ("", None),
    ],
)
def test_the_file_name_comes_from_the_header_without_a_path(header: str, name: str | None) -> None:
    assert api._attachment_name(header) == name


@respx.mock
async def test_identity_comes_from_the_token(mcp_client) -> None:
    route = respx.get(f"{PAPERLESS}/api/correspondents/").mock(
        return_value=httpx.Response(200, json={"count": 0, "results": []})
    )
    async with mcp_client(make_settings(None), username="ben") as mcp:
        await mcp.call("list_correspondents", {}, headers={"X-Papaia-Remote-User": "admin"})
    assert route.calls.last.request.headers["X-Papaia-Remote-User"] == "ben"
