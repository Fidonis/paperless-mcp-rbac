"""add_tags and remove_tags: only the named tags change, through Paperless' bulk edit,
after the caller's own rights on the document and the tags are confirmed."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from conftest import PAPERLESS, error_text, make_settings

from mcp_app.operations import OPERATIONS

BULK_EDIT = f"{PAPERLESS}/api/documents/bulk_edit/"


def _documents(*rows: dict[str, Any]) -> respx.Route:
    return respx.get(f"{PAPERLESS}/api/documents/").mock(
        return_value=httpx.Response(200, json={"count": len(rows), "results": list(rows)})
    )


def _tags(*ids: int) -> respx.Route:
    return respx.get(f"{PAPERLESS}/api/tags/").mock(
        return_value=httpx.Response(
            200,
            json={"count": len(ids), "results": [{"id": i, "owner": None, "user_can_change": True} for i in ids]},
        )
    )


def _bulk_edit(answer: Any = None) -> respx.Route:
    return respx.post(BULK_EDIT).mock(
        return_value=httpx.Response(200, json=answer or {"result": "OK", "task_id": "b1e2-task"})
    )


CHANGEABLE = {"id": 12, "owner": 3, "user_can_change": True}


def test_both_operations_are_declared_idempotent_writes() -> None:
    for name in ("add_tags", "remove_tags"):
        operation = OPERATIONS[name]
        assert (operation.effect, operation.retry, operation.version) == ("write", "idempotent", 1)
        schema = operation.input_schema
        assert schema["required"] == ["id", "tags"]
        assert schema["additionalProperties"] is False
        assert schema["properties"]["tags"] == {
            "type": "array",
            "minItems": 1,
            "maxItems": 100,
            "uniqueItems": True,
            "items": {"type": "integer", "minimum": 1},
        }


@pytest.mark.parametrize(
    ("name", "add", "remove"), [("add_tags", [4, 9], []), ("remove_tags", [], [4, 9])]
)
@respx.mock
async def test_only_the_named_tags_change(mcp_client, name: str, add: list[int], remove: list[int]) -> None:
    documents = _documents(CHANGEABLE)
    tags = _tags(4, 9)
    route = _bulk_edit()
    patch = respx.patch(f"{PAPERLESS}/api/documents/12/")
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call(name, {"id": 12, "tags": [4, 9]})
    assert result["structuredContent"] == {"id": 12, "added": add, "removed": remove, "task_id": "b1e2-task"}
    assert json.loads(route.calls.last.request.content) == {
        "documents": [12],
        "method": "modify_tags",
        "parameters": {"add_tags": add, "remove_tags": remove},
    }
    # The whole tag list is never sent.
    assert patch.call_count == 0
    params = documents.calls.last.request.url.params
    assert params["id__in"] == "12" and params["fields"] == "id,owner,user_can_change"
    assert tags.calls.last.request.url.params["id__in"] == "4,9"


@respx.mock
async def test_paperless_2_answer_without_task(mcp_client) -> None:
    _documents(CHANGEABLE)
    _tags(4)
    _bulk_edit({"result": "OK"})
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("add_tags", {"id": 12, "tags": [4]})
    assert result["structuredContent"] == {"id": 12, "added": [4], "removed": []}


@respx.mock
async def test_repeated_call_succeeds_and_sends_the_same_change(mcp_client) -> None:
    _documents(CHANGEABLE)
    _tags(4)
    route = _bulk_edit()
    async with mcp_client(make_settings(None)) as mcp:
        first = await mcp.call("add_tags", {"id": 12, "tags": [4]})
        second = await mcp.call("add_tags", {"id": 12, "tags": [4]})
    assert first["structuredContent"] == second["structuredContent"]
    bodies = [json.loads(call.request.content) for call in route.calls]
    assert bodies[0] == bodies[1]
    assert bodies[0]["parameters"] == {"add_tags": [4], "remove_tags": []}


@respx.mock
async def test_parallel_calls_with_different_tags_each_send_only_their_own(mcp_client) -> None:
    _documents(CHANGEABLE)
    respx.get(f"{PAPERLESS}/api/tags/").mock(
        side_effect=lambda request: httpx.Response(
            200,
            json={"results": [{"id": int(i), "owner": None, "user_can_change": True}
                              for i in request.url.params["id__in"].split(",")]},
        )
    )
    route = _bulk_edit()
    async with mcp_client(make_settings(None)) as mcp:
        results = await asyncio.gather(
            mcp.call("add_tags", {"id": 12, "tags": [4]}),
            mcp.call("add_tags", {"id": 12, "tags": [7]}),
        )
    assert all(r.get("isError") is not True for r in results)
    sent = sorted(json.loads(call.request.content)["parameters"]["add_tags"][0] for call in route.calls)
    assert sent == [4, 7]
    assert all(json.loads(c.request.content)["parameters"]["remove_tags"] == [] for c in route.calls)


@pytest.mark.parametrize("name", ["add_tags", "remove_tags"])
@respx.mock
async def test_unknown_tags_change_nothing(mcp_client, name: str) -> None:
    _documents(CHANGEABLE)
    _tags(4)
    route = _bulk_edit()
    async with mcp_client(make_settings(None)) as mcp:
        text = error_text(await mcp.call(name, {"id": 12, "tags": [4, 99, 98]}))
    assert text == "unknown_tags: 98, 99"
    assert route.call_count == 0


@pytest.mark.parametrize(
    ("rows", "message"),
    [
        ((), "not_found"),
        (({"id": 12, "owner": 3, "user_can_change": False},), "forbidden"),
        (({"id": 12, "owner": 3},), "forbidden"),
    ],
)
@respx.mock
async def test_a_document_the_caller_cannot_change_changes_nothing(
    mcp_client, rows: tuple[dict[str, Any], ...], message: str
) -> None:
    _documents(*rows)
    _tags(4)
    route = _bulk_edit()
    async with mcp_client(make_settings(None)) as mcp:
        assert error_text(await mcp.call("add_tags", {"id": 12, "tags": [4]})) == message
    assert route.call_count == 0


@respx.mock
async def test_documents_refused_altogether_is_forbidden(mcp_client) -> None:
    respx.get(f"{PAPERLESS}/api/documents/").mock(return_value=httpx.Response(403, json={}))
    route = _bulk_edit()
    async with mcp_client(make_settings(None)) as mcp:
        assert error_text(await mcp.call("remove_tags", {"id": 12, "tags": [4]})) == "forbidden"
    assert route.call_count == 0


@respx.mock
async def test_tags_refused_altogether_is_forbidden(mcp_client) -> None:
    _documents(CHANGEABLE)
    respx.get(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(403, json={}))
    route = _bulk_edit()
    async with mcp_client(make_settings(None)) as mcp:
        assert error_text(await mcp.call("add_tags", {"id": 12, "tags": [4]})) == "forbidden"
    assert route.call_count == 0


@pytest.mark.parametrize(("status", "message"), [(403, "forbidden"), (404, "not_found")])
@respx.mock
async def test_bulk_edit_refused_by_paperless(mcp_client, status: int, message: str) -> None:
    _documents(CHANGEABLE)
    _tags(4)
    respx.post(BULK_EDIT).mock(return_value=httpx.Response(status, text="Insufficient permissions"))
    async with mcp_client(make_settings(None)) as mcp:
        assert error_text(await mcp.call("add_tags", {"id": 12, "tags": [4]})) == message


@respx.mock
async def test_unknown_user_at_the_gate(mcp_client, secret_file: Path) -> None:
    respx.get(f"{PAPERLESS}/api/documents/").mock(
        return_value=httpx.Response(403, json={"error": "paperless_unknown_user"})
    )
    async with mcp_client(make_settings(secret_file)) as mcp:
        text = error_text(await mcp.call("add_tags", {"id": 12, "tags": [4]}))
    assert text.startswith("paperless_unknown_user:")


@respx.mock
async def test_acts_as_the_caller(mcp_client) -> None:
    documents = _documents(CHANGEABLE)
    _tags(4)
    route = _bulk_edit()
    async with mcp_client(make_settings(None), username="ben") as mcp:
        await mcp.call("add_tags", {"id": 12, "tags": [4]})
    for call in (documents.calls.last, route.calls.last):
        assert call.request.headers["X-Papaia-Remote-User"] == "ben"


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ({"id": 12}, "invalid_input: arguments: required"),
        ({"id": 12, "tags": []}, "invalid_input: tags: minItems"),
        ({"id": 12, "tags": [4, 4]}, "invalid_input: tags: uniqueItems"),
        ({"id": 12, "tags": [0]}, "invalid_input: tags.0: minimum"),
        ({"id": 12, "tags": list(range(1, 102))}, "invalid_input: tags: maxItems"),
        ({"id": 0, "tags": [4]}, "invalid_input: id: minimum"),
        ({"id": 12, "tags": ["4"]}, "invalid_input: tags.0: type"),
    ],
)
@respx.mock
async def test_invalid_input_is_refused_before_paperless(
    mcp_client, arguments: dict[str, Any], message: str
) -> None:
    route = respx.route(host="paperless").mock(return_value=httpx.Response(200, json={}))
    async with mcp_client(make_settings(None)) as mcp:
        assert error_text(await mcp.call("add_tags", arguments)) == message
    assert route.call_count == 0


@respx.mock
async def test_check_access_write_covers_the_tag_operations(mcp_client) -> None:
    """Callers confirm the right ``write`` with check_access before add_tags and
    remove_tags; it reports exactly what the tag operations check."""
    _documents(CHANGEABLE, {"id": 13, "owner": 3, "user_can_change": False})
    respx.get(f"{PAPERLESS}/api/ui_settings/").mock(
        return_value=httpx.Response(
            200, json={"user": {"id": 3, "is_superuser": False}, "permissions": ["change_document"]}
        )
    )
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("check_access", {"resources": [12, 13], "right": "write"})
    assert [r["allowed"] for r in result["structuredContent"]["results"]] == [True, False]
