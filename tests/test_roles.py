"""The role check of the tools: persons need one of OIDC_REQUIRED_ROLES, refused before
anything reaches Paperless; service accounts pass; the personal area is not affected.

The token payloads are the claims Keycloak 26.7 issues for the audience ``mcp-paperless``:
a person's token exchanged by a module, the chat's own token, a service account's token.
"""
from __future__ import annotations

import io
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
from conftest import PAPERLESS, McpClient, error_text, make_settings
from papaia_kit.audit import validate_event
from papaia_kit.correlation import CORRELATION_HEADER
from papaia_kit.errors import parse_envelope
from pydantic import ValidationError

from auth.models import OIDCClaims
from auth.oidc import OIDCValidator, _extract_claims
from config import Settings
from mcp_app.audit import AuditTrail
from mcp_app.operations import OPERATIONS
from mcp_app.prefs import PrefsSync
from mcp_app.roles import RoleCheck
from mcp_app.server import catalog_id, create_app

ROLES = "paperless-user,paperless-admin"
CID = "0192f0c1-7a2b-7c3d-8e4f-5a6b7c8d9e0f"


def payload(**claims: Any) -> dict[str, Any]:
    """A person's token; ``roles`` sets the flat claim and ``realm_access`` alike."""
    base: dict[str, Any] = {
        "sub": "4b0c8f3e-1d2a-4c5b-9e6f-7a8b9c0d1e2f",
        "preferred_username": "anna",
        "azp": "papaia-work",
        "aud": "mcp-paperless",
        "sid": "session-1",
    }
    if "roles" in claims:
        base["realm_access"] = {"roles": claims["roles"]}
    return base | claims


SERVICE = {
    "sub": "svc-sub",
    "preferred_username": "service-account-svc-flow-events",
    "azp": "svc-flow-events",
    "client_id": "svc-flow-events",
    "aud": "mcp-paperless",
}


class MemoryOutbox:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def record(self, event: Any) -> int:
        self.rows.append(dict(event))
        return len(self.rows)

    def run(self, stop: Any) -> None:
        stop.wait()


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Any]:
    """``async with served(token payload) as (client, rows)`` over the real app."""

    @asynccontextmanager
    async def connect(
        token: dict[str, Any], roles: str = ROLES, settings: Settings | None = None
    ) -> AsyncIterator[tuple[McpClient, list[dict[str, Any]]]]:
        claims = _extract_claims(token)
        monkeypatch.setattr(OIDCValidator, "validate", AsyncMock(return_value=claims))
        outbox = MemoryOutbox()
        trail = AuditTrail(
            writer="mcp-paperless", catalog_id=catalog_id(), outbox=outbox, stream=io.StringIO()
        )
        app = create_app(
            settings or make_settings(None, oidc_required_roles=roles), audit=trail
        )
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://testserver"
            ) as http,
        ):
            client = McpClient(http)
            await client.initialize()
            yield client, outbox.rows

    return connect


# ---------------------------------------------------------------------------
# What the token says
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        ({"roles": ["paperless-user", "x"]}, {"paperless-user", "x"}),
        ({"realm_access": {"roles": ["paperless-user"]}}, {"paperless-user"}),
        ({"roles": "paperless-user"}, {"paperless-user"}),
        ({}, set()),
        # The flat claim decides once the token has it.
        ({"roles": [], "realm_access": {"roles": ["paperless-user"]}}, set()),
        ({"roles": None, "realm_access": {"roles": ["paperless-user"]}}, set()),
        # Malformed claims are no role.
        ({"roles": {"paperless-user": True}}, set()),
        ({"roles": [1, None, "", ["paperless-user"]]}, set()),
        ({"realm_access": ["paperless-user"]}, set()),
        ({"realm_access": {"roles": {"paperless-user": True}}}, set()),
        # Client roles are never realm roles.
        ({"resource_access": {"mcp-paperless": {"roles": ["paperless-user"]}}}, set()),
    ],
)
def test_the_roles_come_from_the_flat_claim_or_realm_access(
    claims: dict[str, Any], expected: set[str]
) -> None:
    assert _extract_claims({"sub": "s", **claims}).roles == expected


def test_the_client_s_own_service_account_is_recognised() -> None:
    assert _extract_claims(SERVICE).service_account is True


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"sid": "session-1"}, id="with-a-session"),
        pytest.param({"sid": None}, id="session-claim-null"),
        pytest.param({"sid": ""}, id="session-claim-empty"),
        pytest.param({"azp": "papaia-work"}, id="another-client"),
        pytest.param({"azp": None}, id="no-client"),
        pytest.param({"preferred_username": "service-account-"}, id="bare-prefix"),
        pytest.param({"preferred_username": "service-account-svc-flow-events2"}, id="longer"),
        pytest.param({"preferred_username": "svc-flow-events"}, id="without-the-prefix"),
        pytest.param({"preferred_username": None}, id="no-name"),
    ],
)
def test_one_missing_mark_makes_no_service_account(changes: dict[str, Any]) -> None:
    assert _extract_claims(SERVICE | changes).service_account is False


# ---------------------------------------------------------------------------
# The setting
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("", set()),
        ("  ", set()),
        ("paperless-user", {"paperless-user"}),
        (" paperless-user , paperless-admin,", {"paperless-user", "paperless-admin"}),
    ],
)
def test_the_setting_is_a_comma_separated_list(value: str, expected: set[str]) -> None:
    assert make_settings(None, oidc_required_roles=value).required_roles == expected


def test_the_role_check_is_off_by_default() -> None:
    assert make_settings(None).required_roles == frozenset()


@pytest.mark.parametrize("value", [",", " , ,"])
def test_a_list_that_names_no_role_stops_the_start(value: str) -> None:
    with pytest.raises(ValidationError, match="names no role"):
        make_settings(None, oidc_required_roles=value)


def test_without_claims_the_check_fails_closed() -> None:
    assert RoleCheck(frozenset({"paperless-user"})).admits(None) is False
    assert RoleCheck(frozenset()).admits(None) is True


# ---------------------------------------------------------------------------
# The calls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("client", ["papaia-me", "papaia-work", "librechat"])
@pytest.mark.parametrize("role", ["paperless-user", "paperless-admin"])
@respx.mock
async def test_one_of_the_roles_is_enough_for_every_client(served, client: str, role: str) -> None:
    route = respx.get(f"{PAPERLESS}/api/tags/").mock(
        return_value=httpx.Response(200, json={"results": []})
    )
    async with served(payload(azp=client, roles=[role, "other"])) as (mcp, rows):
        result = await mcp.call("list_tags", {})
    assert result.get("isError") is not True and route.called
    assert [(r["result"], r.get("error_code")) for r in rows] == [("allowed", None)]


NO_ROLE = [
    # papaia Me and papaia Work: the exchanged token has neither claim.
    pytest.param(payload(azp="papaia-me"), id="me"),
    pytest.param(payload(azp="papaia-work"), id="work"),
    # The chat: both claims, with other roles only.
    pytest.param(payload(azp="librechat", roles=["librechat-user"]), id="chat"),
    # A role whose name only looks similar.
    pytest.param(payload(roles=["paperless-users", "PAPERLESS-USER"]), id="similar-role"),
    # A person named like a service account, also one named after the client itself.
    pytest.param(payload(preferred_username="service-account-anna"), id="person-prefix"),
    pytest.param(
        payload(preferred_username="service-account-papaia-work"), id="person-named-as-client"
    ),
]


@pytest.mark.parametrize("token", NO_ROLE)
@respx.mock
async def test_a_person_without_the_role_is_refused_before_paperless(
    served, token: dict[str, Any]
) -> None:
    async with served(token) as (mcp, rows):
        result = await mcp.call(
            "get_document", {"id": 5}, headers={CORRELATION_HEADER: CID}
        )
    assert not respx.calls
    text = error_text(result)
    assert text.startswith("role_missing:") and "no permission for the document archive" in text
    envelope = parse_envelope(result["_meta"]["error"])
    assert envelope.code == "PK-ACCESS-001" and envelope.status == 403
    assert envelope.error_class.value == "forbidden_or_not_found"
    assert envelope.correlation_id == CID and envelope.retryable is False
    assert len(rows) == 1
    row = rows[0]
    validate_event({**row, "source_seq": 1})
    assert (row["operation"], row["effect"], row["result"], row["error_code"]) == (
        "get_document", "read", "denied", "role_missing",
    )
    assert row["correlation_id"] == CID and row["identity_kind"] == "person"
    assert row["object_ref"] == {"type": "document", "id": "5"}


@respx.mock
async def test_every_tool_is_behind_the_check(served) -> None:
    """Each declared operation, without looking at its arguments; the two that tell the
    caller's own rights answer "none"."""
    async with served(payload()) as (mcp, rows):
        for name in OPERATIONS:
            if name in ("describe_access", "check_access"):
                continue
            result = await mcp.call(name, {"unexpected": "Lease Anna"})
            assert error_text(result).startswith("role_missing:"), name
    assert not respx.calls
    assert {r["operation"] for r in rows} == set(OPERATIONS) - {"describe_access", "check_access"}
    assert {(r["result"], r["error_code"]) for r in rows} == {("denied", "role_missing")}
    assert "Lease" not in str(rows)


@respx.mock
async def test_the_own_rights_of_a_person_without_the_role_are_none(served) -> None:
    async with served(payload()) as (mcp, rows):
        described = await mcp.call("describe_access", {})
        checked = await mcp.call("check_access", {"resources": [5, 7], "right": "read"})
    assert not respx.calls
    assert described["structuredContent"]["scopes"] == []
    assert described["structuredContent"]["as_of"]
    assert checked["structuredContent"] == {
        "results": [
            {"type": "document", "id": 5, "allowed": False},
            {"type": "document", "id": 7, "allowed": False},
        ]
    }
    assert [(r["operation"], r["result"]) for r in rows] == [
        ("describe_access", "allowed"),
        ("check_access", "allowed"),
    ]


@respx.mock
async def test_a_service_account_reads_on_without_a_role(served) -> None:
    route = respx.get(f"{PAPERLESS}/api/tags/").mock(
        return_value=httpx.Response(200, json={"results": []})
    )
    async with served(SERVICE) as (mcp, rows):
        result = await mcp.call("list_tags", {})
    assert result.get("isError") is not True
    sent = route.calls.last.request.headers
    assert sent["X-Papaia-Remote-User"] == "service-account-svc-flow-events"
    assert [(r["result"], r["identity_kind"]) for r in rows] == [("allowed", "service")]


@respx.mock
async def test_without_the_setting_nothing_changes(served) -> None:
    route = respx.get(f"{PAPERLESS}/api/tags/").mock(
        return_value=httpx.Response(200, json={"results": []})
    )
    async with served(payload(), roles="") as (mcp, _rows):
        result = await mcp.call("list_tags", {})
    assert result.get("isError") is not True and route.called


@respx.mock
async def test_the_tools_are_listed_without_the_role(served) -> None:
    async with served(payload()) as (mcp, rows):
        tools = await mcp.list_tools()
    assert {t["name"] for t in tools} == set(OPERATIONS)
    assert rows == [] and not respx.calls


@pytest.mark.parametrize(
    ("token", "synced"),
    [(payload(), []), (payload(roles=["paperless-user"]), ["anna"])],
    ids=["without-the-role", "with-the-role"],
)
@respx.mock
async def test_no_preference_is_written_for_a_person_without_the_role(
    served, monkeypatch: pytest.MonkeyPatch, token: dict[str, Any], synced: list[str]
) -> None:
    class Recorder:
        def __init__(self) -> None:
            self.names: list[str | None] = []

        def schedule(self, claims: OIDCClaims, *_rest: Any) -> None:
            self.names.append(claims.preferred_username)

        async def close(self) -> None:
            return None

    recorder = Recorder()
    monkeypatch.setattr(PrefsSync, "from_settings", lambda *_args: recorder)
    respx.get(f"{PAPERLESS}/api/ui_settings/").mock(return_value=httpx.Response(403))
    respx.get(url__startswith=PAPERLESS).mock(
        return_value=httpx.Response(200, json={"count": 0, "next": None, "results": []})
    )
    async with served(token) as (mcp, _rows):
        await mcp.call("list_tags", {})
        await mcp.call("describe_access", {})
    assert recorder.names == synced * 2
