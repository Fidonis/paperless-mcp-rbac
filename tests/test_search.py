"""search_documents version 2 (filters by correspondent, document type, tags, the
time a document was added and the inbox) and list_custom_fields."""
from __future__ import annotations

from typing import Any

import httpx
import pytest
import respx
from conftest import PAPERLESS, error_text, make_settings

PAGE = {"count": 1, "next": None, "previous": None, "results": [{"id": 7}]}


def _search_route() -> respx.Route:
    return respx.get(f"{PAPERLESS}/api/documents/").mock(return_value=httpx.Response(200, json=PAGE))


@respx.mock
async def test_call_without_filters_sends_none(mcp_client) -> None:
    route = _search_route()
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call(
            "search_documents", {"query": "invoice", "page": 2, "page_size": 10, "ordering": "-added"}
        )
    assert result["structuredContent"] == PAGE
    assert dict(route.calls.last.request.url.params) == {
        "page": "2", "page_size": "10", "search": "invoice", "ordering": "-added",
    }


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        ({"correspondent": 4}, {"correspondent__id": "4"}),
        ({"document_type": 9}, {"document_type__id": "9"}),
        ({"tags_all": [3, 1, 12]}, {"tags__id__all": "3,1,12"}),
        ({"added_after": "2026-12-01T08:30:00Z"}, {"added__gt": "2026-12-01T08:30:00+00:00"}),
        ({"added_before": "2026-12-01T08:30:00.250+01:00"}, {"added__lt": "2026-12-01T07:30:00.250000+00:00"}),
        ({"inbox": True}, {"is_in_inbox": "true"}),
        ({"inbox": False}, {"is_in_inbox": "false"}),
        ({"inbox": None}, {}),
    ],
)
@respx.mock
async def test_each_filter_maps_to_paperless(
    mcp_client, arguments: dict[str, Any], expected: dict[str, str]
) -> None:
    route = _search_route()
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("search_documents", arguments)
    assert result.get("isError") is not True
    params = dict(route.calls.last.request.url.params)
    assert params == {"page": "1", "page_size": "25", **expected}


@respx.mock
async def test_filters_combine_with_the_query(mcp_client) -> None:
    route = _search_route()
    arguments = {
        "query": "invoice",
        "correspondent": 4,
        "document_type": 9,
        "tags_all": [3, 5],
        "added_after": "2026-12-01T00:00:00Z",
        "added_before": "2026-12-02T00:00:00Z",
        "inbox": True,
    }
    async with mcp_client(make_settings(None)) as mcp:
        await mcp.call("search_documents", arguments)
    assert dict(route.calls.last.request.url.params) == {
        "page": "1",
        "page_size": "25",
        "search": "invoice",
        "correspondent__id": "4",
        "document_type__id": "9",
        "tags__id__all": "3,5",
        "added__gt": "2026-12-01T00:00:00+00:00",
        "added__lt": "2026-12-02T00:00:00+00:00",
        "is_in_inbox": "true",
    }


@respx.mock
async def test_added_after_is_an_exclusive_bound_on_the_exact_instant(mcp_client) -> None:
    """Paperless compares ``added__gt`` strictly; the instant is passed on unrounded."""
    route = _search_route()
    async with mcp_client(make_settings(None)) as mcp:
        await mcp.call("search_documents", {"added_after": "2026-12-01T08:30:00.123456Z"})
    assert route.calls.last.request.url.params["added__gt"] == "2026-12-01T08:30:00.123456+00:00"
    assert "added__gte" not in route.calls.last.request.url.params


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ({"correspondent": 0}, "invalid_input: correspondent: minimum"),
        ({"document_type": -1}, "invalid_input: document_type: minimum"),
        ({"correspondent": "4"}, "invalid_input: correspondent: type"),
        ({"tags_all": []}, "invalid_input: tags_all: minItems"),
        ({"tags_all": [1, 1]}, "invalid_input: tags_all: uniqueItems"),
        ({"tags_all": [0]}, "invalid_input: tags_all.0: minimum"),
        ({"tags_all": list(range(1, 102))}, "invalid_input: tags_all: maxItems"),
        ({"inbox": "true"}, "invalid_input: inbox: type"),
        ({"inbox": 1}, "invalid_input: inbox: type"),
        ({"added_after": "2026-12-01"}, "invalid_input: added_after: pattern"),
        ({"added_after": "2026-12-01T08:30:00"}, "invalid_input: added_after: pattern"),
        ({"added_after": "yesterday"}, "invalid_input: added_after: pattern"),
        ({"added_after": "2026-02-30T08:30:00Z"}, "invalid_input: added_after: format"),
        ({"added_before": "2026-12-01T25:00:00Z"}, "invalid_input: added_before: format"),
        ({"added_after": "0001-01-01T00:00:00+14:00"}, "invalid_input: added_after: format"),
        (
            {"added_after": "2026-12-02T00:00:00Z", "added_before": "2026-12-01T00:00:00Z"},
            "invalid_input: added_before: range",
        ),
        (
            {"added_after": "2026-12-01T01:00:00+01:00", "added_before": "2026-12-01T00:00:00Z"},
            "invalid_input: added_before: range",
        ),
    ],
)
@respx.mock
async def test_invalid_filters_are_refused_before_paperless(
    mcp_client, arguments: dict[str, Any], message: str
) -> None:
    route = respx.route(host="paperless").mock(return_value=httpx.Response(200, json=PAGE))
    async with mcp_client(make_settings(None)) as mcp:
        assert error_text(await mcp.call("search_documents", arguments)) == message
    assert route.call_count == 0


@respx.mock
async def test_search_result_is_what_paperless_lets_the_caller_see(mcp_client) -> None:
    route = _search_route()
    async with mcp_client(make_settings(None), username="ben") as mcp:
        await mcp.call("search_documents", {"correspondent": 4})
    assert route.calls.last.request.headers["X-Papaia-Remote-User"] == "ben"


@respx.mock
async def test_search_refused_by_paperless_is_forbidden(mcp_client) -> None:
    respx.get(f"{PAPERLESS}/api/documents/").mock(return_value=httpx.Response(403, json={}))
    async with mcp_client(make_settings(None)) as mcp:
        assert error_text(await mcp.call("search_documents", {"document_type": 2})) == "forbidden"


# ---------------------------------------------------------------------------
# list_custom_fields
# ---------------------------------------------------------------------------


@respx.mock
async def test_list_custom_fields_answers_id_name_and_data_type(mcp_client) -> None:
    route = respx.get(f"{PAPERLESS}/api/custom_fields/").mock(
        return_value=httpx.Response(
            200,
            json={
                "count": 2,
                "next": None,
                "results": [
                    {"id": 5, "name": "Retain until", "data_type": "date", "extra_data": {},
                     "document_count": 12},
                    {"id": 6, "name": "Cost centre", "data_type": "select",
                     "extra_data": {"select_options": [{"id": "a", "label": "Board"}]},
                     "document_count": 3},
                    "not a field",
                ],
            },
        )
    )
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("list_custom_fields", {})
    assert result["structuredContent"] == {
        "count": 2,
        "results": [
            {"id": 5, "name": "Retain until", "data_type": "date"},
            {"id": 6, "name": "Cost centre", "data_type": "select"},
        ],
        "truncated": False,
    }
    params = route.calls.last.request.url.params
    assert (params["page"], params["page_size"], params["ordering"]) == ("1", "250", "id")
    assert route.call_count == 1


def _field_pages(total: int) -> respx.Route:
    def answer(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params["page"])
        size = int(request.url.params["page_size"])
        ids = range((page - 1) * size + 1, min(page * size, total) + 1)
        more = page * size < total
        return httpx.Response(200, json={
            "count": total,
            # A next URL elsewhere is never followed; pages go by number.
            "next": "http://elsewhere.test/api/custom_fields/?page=99" if more else None,
            "results": [{"id": i, "name": f"f{i}", "data_type": "string"} for i in ids],
        })

    return respx.get(f"{PAPERLESS}/api/custom_fields/").mock(side_effect=answer)


@pytest.mark.parametrize(("total", "pages", "listed", "truncated"),
                         [(600, 3, 600, False), (1000, 4, 1000, False), (1300, 4, 1000, True)])
@respx.mock
async def test_list_custom_fields_reads_every_page_up_to_1000(
    mcp_client, total: int, pages: int, listed: int, truncated: bool
) -> None:
    route = _field_pages(total)
    async with mcp_client(make_settings(None)) as mcp:
        result = (await mcp.call("list_custom_fields", {}))["structuredContent"]
    assert (result["count"], len(result["results"]), result["truncated"]) == (total, listed, truncated)
    assert [r["id"] for r in result["results"]] == list(range(1, listed + 1))
    assert route.call_count == pages
    assert [c.request.url.params["page"] for c in route.calls] == [str(p) for p in range(1, pages + 1)]


@respx.mock
async def test_list_custom_fields_without_a_result_list(mcp_client) -> None:
    respx.get(f"{PAPERLESS}/api/custom_fields/").mock(return_value=httpx.Response(200, json=["x"]))
    async with mcp_client(make_settings(None)) as mcp:
        result = (await mcp.call("list_custom_fields", {}))["structuredContent"]
    assert result == {"count": 0, "results": [], "truncated": False}


@pytest.mark.parametrize(("status", "message"), [(403, "forbidden"), (404, "not_found")])
@respx.mock
async def test_list_custom_fields_errors(mcp_client, status: int, message: str) -> None:
    respx.get(f"{PAPERLESS}/api/custom_fields/").mock(return_value=httpx.Response(status, json={}))
    async with mcp_client(make_settings(None)) as mcp:
        assert error_text(await mcp.call("list_custom_fields", {})) == message


@respx.mock
async def test_list_custom_fields_takes_no_arguments(mcp_client) -> None:
    async with mcp_client(make_settings(None)) as mcp:
        text = error_text(await mcp.call("list_custom_fields", {"name": "x"}))
    assert text == "invalid_input: arguments: additionalProperties"
