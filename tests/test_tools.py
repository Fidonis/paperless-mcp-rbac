"""The tools as the catalog declares them: names, versions, input schemas, effects,
and the 15 tools of 0.1 with unchanged parameters; error mapping through the server."""
from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from conftest import PAPERLESS, error_text, make_settings

from mcp_app.operations import OPERATIONS, load_declarations, load_operations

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


@pytest.fixture
async def tools(mcp_client) -> dict[str, dict[str, Any]]:
    async with mcp_client(make_settings(None)) as mcp:
        listed = await mcp.list_tools()
    return {tool["name"]: tool for tool in listed}


def _declared(name: str, version: int) -> dict[str, Any]:
    data = json.loads(DECLARATION.read_text(encoding="utf-8"))
    for op in data["operations"]:
        if op["name"] == name and op["version"] == version:
            found: dict[str, Any] = op
            return found
    raise AssertionError(f"{name} version {version} is not declared")


def test_declaration_names_every_tool_once_per_version() -> None:
    data = json.loads(DECLARATION.read_text(encoding="utf-8"))
    assert data["entry"] == "paperless.documents"
    assert data["audience"] == "mcp-paperless"
    keys = [(op["name"], op["version"]) for op in data["operations"]]
    assert len(keys) == len(set(keys))
    assert {name for name, _ in keys} == set(TOOLS_01) | STANDARD | ADDED
    assert sorted(v for name, v in keys if name == "search_documents") == [1, 2]
    assert all(v == 1 for name, v in keys if name != "search_documents")


def test_the_highest_version_is_served() -> None:
    assert OPERATIONS["search_documents"].version == 2
    assert len(OPERATIONS) == len({op.name for op in load_declarations()})


def test_a_version_declared_twice_is_refused(tmp_path: Path) -> None:
    data = json.loads(DECLARATION.read_text(encoding="utf-8"))
    data["operations"].append(data["operations"][0])
    path = tmp_path / "operations.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="declared twice"):
        load_operations(path)


def test_earlier_versions_read_the_same_in_the_served_one() -> None:
    """Every input an earlier version accepts is accepted by the served version and
    means the same: same fields, same rules, nothing newly required."""
    for declared in load_declarations():
        served = OPERATIONS[declared.name]
        if declared.version == served.version:
            continue
        old, new = declared.input_schema, served.input_schema
        assert set(new.get("required", [])) <= set(old.get("required", [])), declared.name
        for field, rule in old.get("properties", {}).items():
            assert new["properties"][field] == rule, (declared.name, field)
        assert new["additionalProperties"] is False and old["additionalProperties"] is False
        assert (declared.effect, declared.retry) == (served.effect, served.retry)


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
        # search_documents keeps them in its version 1; version 2 adds filters.
        schema = _declared(name, 1)["input_schema"]
        if OPERATIONS[name].version == 1:
            assert tools[name]["inputSchema"] == schema, name
        assert set(schema.get("properties", {})) == set(parameters), name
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


@respx.mock
async def test_add_note_answers_an_object(mcp_client) -> None:
    route = respx.post(f"{PAPERLESS}/api/documents/3/notes/").mock(
        return_value=httpx.Response(200, json=[{"id": 2, "note": "new"}])
    )
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("add_note", {"id": 3, "note": "new"})
    assert result["structuredContent"] == {"id": 3, "notes": [{"id": 2, "note": "new"}]}
    assert json.loads(route.calls.last.request.content) == {"note": "new"}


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


@respx.mock
async def test_identity_comes_from_the_token(mcp_client) -> None:
    route = respx.get(f"{PAPERLESS}/api/correspondents/").mock(
        return_value=httpx.Response(200, json={"count": 0, "results": []})
    )
    async with mcp_client(make_settings(None), username="ben") as mcp:
        await mcp.call("list_correspondents", {}, headers={"X-Papaia-Remote-User": "admin"})
    assert route.calls.last.request.headers["X-Papaia-Remote-User"] == "ben"
