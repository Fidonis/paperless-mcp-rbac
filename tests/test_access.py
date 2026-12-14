"""describe_access and check_access: the caller's own rights, ids and rights only,
at most 100 resources per check, no existence of what the caller cannot see."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from conftest import PAPERLESS, error_text, make_settings

from mcp_app.access import DESCRIBE_MAX, Grants, grants_from, rights_of

ANNA = 7
UI_SETTINGS = {
    "user": {"id": ANNA, "username": "anna", "is_staff": False, "is_superuser": False, "groups": [3]},
    "settings": {"dark_mode": {"enabled": True}, "app_title": "Archive"},
    "permissions": [
        "view_document", "change_document", "delete_document",
        "view_tag", "add_tag", "change_tag",
        "view_correspondent",
        "view_uisettings",
    ],
}
# What Paperless lists for anna; titles and names are there to prove they never leak.
DOCUMENTS = [
    {"id": 41, "owner": ANNA, "user_can_change": True, "title": "Contract Secret GmbH"},
    {"id": 40, "owner": None, "user_can_change": True, "title": "Unowned letter"},
    {"id": 33, "owner": 9, "user_can_change": True, "title": "Shared to edit"},
    {"id": 12, "owner": 9, "user_can_change": False, "title": "Shared to view"},
]
TAGS = [
    {"id": 5, "owner": ANNA, "user_can_change": True, "name": "tax-2026", "document_count": 4},
    {"id": 2, "owner": 9, "user_can_change": False, "name": "hr-private", "document_count": 9},
]
CORRESPONDENTS = [{"id": 8, "owner": None, "user_can_change": True, "name": "Dr. Example"}]


def _page(rows: list[dict[str, Any]]) -> httpx.Response:
    return httpx.Response(200, json={"count": len(rows), "next": None, "results": rows})


def _documents_by_ids(request: httpx.Request) -> httpx.Response:
    wanted = {int(i) for i in request.url.params["id__in"].split(",")}
    return _page([d for d in DOCUMENTS if d["id"] in wanted])


def _mock_paperless(ui_settings: httpx.Response | None = None) -> dict[str, respx.Route]:
    return {
        "ui": respx.get(f"{PAPERLESS}/api/ui_settings/").mock(
            return_value=ui_settings or httpx.Response(200, json=UI_SETTINGS)
        ),
        "documents": respx.get(f"{PAPERLESS}/api/documents/").mock(side_effect=_documents_by_ids),
        "tags": respx.get(f"{PAPERLESS}/api/tags/").mock(return_value=_page(TAGS)),
        "correspondents": respx.get(f"{PAPERLESS}/api/correspondents/").mock(
            return_value=_page(CORRESPONDENTS)
        ),
    }


# ---------------------------------------------------------------------------
# The rights rule
# ---------------------------------------------------------------------------


def test_grants_from_ui_settings() -> None:
    grants = grants_from(UI_SETTINGS)
    assert grants.known and grants.user_id == ANNA and not grants.superuser
    assert grants.may("change", "document") and not grants.may("delete", "tag")


@pytest.mark.parametrize("answer", [None, {}, {"user": {"id": 1}}, {"permissions": []}, []])
def test_grants_unknown_without_a_usable_answer(answer: Any) -> None:
    grants = grants_from(answer)
    assert not grants.known
    assert not grants.may("view", "document")


def test_rights_follow_paperless() -> None:
    grants = grants_from(UI_SETTINGS)
    by_id = {d["id"]: rights_of(d, "document", grants) for d in DOCUMENTS}
    assert by_id == {
        41: ("read", "write", "delete"),  # own
        40: ("read", "write", "delete"),  # no owner
        33: ("read", "write"),  # change grant, someone else's
        12: ("read",),  # view grant only
    }


def test_rights_need_the_model_permission() -> None:
    grants = Grants(known=True, user_id=ANNA, permissions=frozenset({"view_document"}))
    assert rights_of(DOCUMENTS[0], "document", grants) == ("read",)


def test_rights_without_grants_are_read_only() -> None:
    assert rights_of(DOCUMENTS[0], "document", Grants(known=False)) == ("read",)


def test_superuser_holds_every_right() -> None:
    grants = Grants(known=True, user_id=1, superuser=True)
    assert rights_of(DOCUMENTS[3], "document", grants) == ("read", "write", "delete")


def test_unknown_owner_is_never_the_caller() -> None:
    grants = grants_from(UI_SETTINGS)
    assert rights_of({"id": 1, "user_can_change": True}, "document", grants) == ("read", "write")
    assert rights_of({"id": 1, "owner": True}, "document", Grants(known=True, user_id=1,
                     permissions=frozenset({"delete_document"}))) == ("read",)


# ---------------------------------------------------------------------------
# check_access
# ---------------------------------------------------------------------------


@respx.mock
async def test_check_access_answers_in_the_asked_order(mcp_client) -> None:
    routes = _mock_paperless()
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("check_access", {"resources": [12, 41, 999, 33, 41], "right": "write"})
    assert result.get("isError") is not True
    payload = result["structuredContent"]
    assert payload == {
        "results": [
            {"type": "document", "id": 12, "allowed": False},
            {"type": "document", "id": 41, "allowed": True},
            {"type": "document", "id": 999, "allowed": False},
            {"type": "document", "id": 33, "allowed": True},
            {"type": "document", "id": 41, "allowed": True},
        ]
    }
    params = routes["documents"].calls.last.request.url.params
    assert params["id__in"] == "12,33,41,999"
    assert params["fields"] == "id,owner,user_can_change"
    assert params["page_size"] == "4"


@pytest.mark.parametrize(
    ("right", "expected"),
    [
        ("read", [True, True, True, True, False]),
        ("write", [True, True, True, False, False]),
        ("delete", [True, True, False, False, False]),
    ],
)
@respx.mock
async def test_check_access_per_right(mcp_client, right: str, expected: list[bool]) -> None:
    _mock_paperless()
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("check_access", {"resources": [41, 40, 33, 12, 77], "right": right})
    assert [r["allowed"] for r in result["structuredContent"]["results"]] == expected


@respx.mock
async def test_check_access_read_needs_no_model_permissions(mcp_client) -> None:
    routes = _mock_paperless()
    async with mcp_client(make_settings(None)) as mcp:
        await mcp.call("check_access", {"resources": [41], "right": "read"})
    assert routes["ui"].call_count == 0


@respx.mock
async def test_check_access_invisible_and_absent_look_the_same(mcp_client) -> None:
    _mock_paperless()
    async with mcp_client(make_settings(None)) as mcp:
        hidden = await mcp.call("check_access", {"resources": [500], "right": "read"})
        absent = await mcp.call("check_access", {"resources": [501], "right": "read"})
    assert hidden["structuredContent"]["results"][0]["allowed"] is False
    assert absent["structuredContent"]["results"][0]["allowed"] is False
    assert hidden["content"][0]["text"].replace("500", "N") == absent["content"][0]["text"].replace(
        "501", "N"
    )


@respx.mock
async def test_check_access_without_ui_settings_claims_no_write(mcp_client) -> None:
    _mock_paperless(httpx.Response(403, json={"detail": "You do not have permission."}))
    async with mcp_client(make_settings(None)) as mcp:
        write = await mcp.call("check_access", {"resources": [41], "right": "write"})
        read = await mcp.call("check_access", {"resources": [41], "right": "read"})
    assert write["structuredContent"]["results"][0]["allowed"] is False
    assert read["structuredContent"]["results"][0]["allowed"] is True


@respx.mock
async def test_check_access_without_view_permission_is_all_false(mcp_client) -> None:
    respx.get(f"{PAPERLESS}/api/documents/").mock(
        return_value=httpx.Response(403, json={"detail": "You do not have permission."})
    )
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("check_access", {"resources": [41, 12], "right": "read"})
    assert [r["allowed"] for r in result["structuredContent"]["results"]] == [False, False]


@respx.mock
async def test_check_access_returns_no_content(mcp_client) -> None:
    _mock_paperless()
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("check_access", {"resources": [41, 33, 12], "right": "delete"})
    text = json.dumps(result)
    for document in DOCUMENTS:
        assert document["title"] not in text
    for row in result["structuredContent"]["results"]:
        assert set(row) == {"type", "id", "allowed"}


@pytest.mark.parametrize(
    "arguments",
    [
        {"resources": list(range(1, 102)), "right": "read"},  # 101 resources
        {"resources": [], "right": "read"},
        {"resources": [0], "right": "read"},
        {"resources": ["41"], "right": "read"},
        {"resources": [41], "right": "admin"},
        {"resources": [41]},
        {"resources": [41], "right": "read", "extra": True},
    ],
)
@respx.mock
async def test_check_access_refuses_invalid_input(mcp_client, arguments: dict[str, Any]) -> None:
    route = respx.route(host="paperless").mock(return_value=httpx.Response(200, json={}))
    async with mcp_client(make_settings(None)) as mcp:
        text = error_text(await mcp.call("check_access", arguments))
    assert text.startswith("invalid_input:")
    assert route.call_count == 0


@respx.mock
async def test_check_access_accepts_100_resources(mcp_client) -> None:
    routes = _mock_paperless()
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("check_access", {"resources": list(range(1, 101)), "right": "read"})
    assert len(result["structuredContent"]["results"]) == 100
    assert routes["documents"].call_count == 1


@respx.mock
async def test_check_access_unknown_user_holds_no_right(mcp_client, secret_file: Path) -> None:
    respx.get(f"{PAPERLESS}/api/documents/").mock(
        return_value=httpx.Response(403, json={"error": "paperless_unknown_user"})
    )
    async with mcp_client(make_settings(secret_file)) as mcp:
        result = await mcp.call("check_access", {"resources": [41, 12], "right": "read"})
    assert result["structuredContent"]["results"] == [
        {"type": "document", "id": 41, "allowed": False},
        {"type": "document", "id": 12, "allowed": False},
    ]


# ---------------------------------------------------------------------------
# describe_access
# ---------------------------------------------------------------------------


@respx.mock
async def test_describe_access_lists_own_rights(mcp_client) -> None:
    routes = _mock_paperless()
    routes["documents"].mock(side_effect=None, return_value=_page(DOCUMENTS))
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("describe_access", {})
    payload = result["structuredContent"]
    assert set(payload) == {"scopes", "as_of"}
    assert payload["as_of"].endswith("Z")
    assert payload["scopes"] == [
        {"resource_type": "document", "ids_or_pattern": ["41", "40"], "rights": ["read", "write", "delete"]},
        {"resource_type": "document", "ids_or_pattern": ["33"], "rights": ["read", "write"]},
        {"resource_type": "document", "ids_or_pattern": ["12"], "rights": ["read"]},
        {"resource_type": "tag", "ids_or_pattern": ["5"], "rights": ["read", "write"]},
        {"resource_type": "tag", "ids_or_pattern": ["2"], "rights": ["read"]},
        {"resource_type": "correspondent", "ids_or_pattern": ["8"], "rights": ["read"]},
    ]
    params = routes["documents"].calls.last.request.url.params
    assert params["ordering"] == "-id"
    assert params["page_size"] == str(DESCRIBE_MAX)
    assert "id__in" not in params


@respx.mock
async def test_describe_access_carries_no_names_titles_or_settings(mcp_client) -> None:
    routes = _mock_paperless()
    routes["documents"].mock(side_effect=None, return_value=_page(DOCUMENTS))
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("describe_access", {})
    text = json.dumps(result)
    for forbidden in ["Contract Secret", "Unowned letter", "tax-2026", "hr-private", "Dr. Example",
                      "Archive", "anna", "dark_mode", "document_count"]:
        assert forbidden not in text
    for scope in result["structuredContent"]["scopes"]:
        assert set(scope) == {"resource_type", "ids_or_pattern", "rights"}


@respx.mock
async def test_describe_access_names_at_most_the_cap(mcp_client) -> None:
    many = [{"id": i, "owner": ANNA, "user_can_change": True} for i in range(1, DESCRIBE_MAX + 50)]
    _mock_paperless()
    respx.get(f"{PAPERLESS}/api/documents/").mock(return_value=_page(many))
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("describe_access", {})
    documents = [s for s in result["structuredContent"]["scopes"] if s["resource_type"] == "document"]
    assert sum(len(s["ids_or_pattern"]) for s in documents) == DESCRIBE_MAX


@respx.mock
async def test_describe_access_skips_kinds_paperless_refuses(mcp_client) -> None:
    routes = _mock_paperless(httpx.Response(403, json={"detail": "no"}))
    routes["documents"].mock(side_effect=None, return_value=_page(DOCUMENTS[:1]))
    routes["tags"].mock(return_value=httpx.Response(403, json={"detail": "no"}))
    async with mcp_client(make_settings(None)) as mcp:
        result = await mcp.call("describe_access", {})
    assert result["structuredContent"]["scopes"] == [
        {"resource_type": "document", "ids_or_pattern": ["41"], "rights": ["read"]},
        {"resource_type": "correspondent", "ids_or_pattern": ["8"], "rights": ["read"]},
    ]


@respx.mock
async def test_describe_access_refuses_arguments(mcp_client) -> None:
    async with mcp_client(make_settings(None)) as mcp:
        text = error_text(await mcp.call("describe_access", {"resource_type": "document"}))
    assert text.startswith("invalid_input:")


@respx.mock
async def test_describe_access_unknown_user_holds_no_rights(mcp_client, secret_file: Path) -> None:
    respx.get(f"{PAPERLESS}/api/ui_settings/").mock(
        return_value=httpx.Response(403, json={"error": "paperless_unknown_user"})
    )
    async with mcp_client(make_settings(secret_file)) as mcp:
        result = await mcp.call("describe_access", {})
    payload = result["structuredContent"]
    assert payload["scopes"] == []
    assert payload["as_of"].endswith("Z")
