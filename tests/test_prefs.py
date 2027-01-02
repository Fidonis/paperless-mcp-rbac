"""Language and appearance from the preference store, applied to the person's Paperless settings."""
from __future__ import annotations

import base64
import io
import json
import logging
import threading
import time
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
from conftest import PAPERLESS, McpClient
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from papaia_kit.errors import ErrorClass
from papaia_kit.exchange import ExchangeError
from papaia_kit.ui.prefs import Preferences, PreferencesError

from auth.models import OIDCClaims
from auth.oidc import OIDCValidator
from config import Settings
from mcp_app import client_key
from mcp_app.audit import AuditTrail
from mcp_app.prefs import PrefsSync, kit_reader, ui_settings_changes
from mcp_app.server import create_app
from mcp_app.tools import paperless_factory

PREFS = "http://prefs:8080"
TOKEN_ENDPOINT = "http://keycloak:8080/realms/papaia/protocol/openid-connect/token"
UI = f"{PAPERLESS}/api/ui_settings/"
PERSON = OIDCClaims(sub="sub-anna", preferred_username="anna", azp="librechat",
                    aud="mcp-paperless", sid="session-1", exp=2_000_000_000)
STORED = {
    "dark_mode": {"use_system": True, "enabled": False, "thumb_inverted": True},
    "saved_views": {"dashboard_views_visible_ids": [3, 4]},
    "documentListSize": 50,
}


def _settings(tmp_path: Path, **extra: Any) -> Settings:
    key = tmp_path / "client.key"
    client_key.load_or_create(key)
    values: dict[str, Any] = {
        "oidc_issuer_url": "https://kc.example/realms/t",
        "paperless_url": PAPERLESS,
        "prefs_url": PREFS,
        "prefs_token_endpoint": TOKEN_ENDPOINT,
        "prefs_client_key_file": str(key),
    }
    values.update(extra)
    return Settings(**values)


def _prefs(locale: str = "de", appearance: str = "dark", etag: str = "e1") -> Preferences:
    return Preferences(locale, appearance, "Europe/Berlin", {}, etag)


class Reader:
    """Stands in for exchange and read: records the calls, answers or fails in turn."""

    def __init__(self, *answers: Preferences | Exception) -> None:
        self.calls: list[tuple[str, str]] = []
        self.answers = list(answers) or [_prefs()]

    def __call__(self, subject_token: str, correlation_id: str) -> Preferences:
        self.calls.append((subject_token, correlation_id))
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        return answer


def _trail() -> tuple[AuditTrail, Callable[[], list[dict[str, Any]]]]:
    stream = io.StringIO()
    trail = AuditTrail(writer="mcp-paperless", catalog_id="paperless.documents", stream=stream)

    def applied() -> list[dict[str, Any]]:
        rows = [json.loads(line) for line in stream.getvalue().splitlines()]
        return [row for row in rows if row["operation"] == "apply_preferences"]

    return trail, applied


def _paperless_ui(settings: dict[str, Any] | None = None) -> tuple[respx.Route, respx.Route]:
    read = respx.get(UI).mock(return_value=httpx.Response(
        200, json={"user": {"id": 7}, "settings": dict(settings or STORED), "permissions": []}
    ))
    write = respx.post(UI).mock(return_value=httpx.Response(200, json={"success": True}))
    return read, write


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Any]:
    @asynccontextmanager
    async def connect(
        settings: Settings,
        reader: Reader,
        claims: OIDCClaims = PERSON,
        trail: AuditTrail | None = None,
    ) -> AsyncIterator[tuple[McpClient, PrefsSync]]:
        monkeypatch.setattr(OIDCValidator, "validate", AsyncMock(return_value=claims))
        app = create_app(settings, prefs_reader=reader, audit=trail)
        transport = httpx.ASGITransport(app=app)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=transport, base_url="http://testserver") as http,
        ):
            client = McpClient(http)
            await client.initialize()
            yield client, app.state.prefs

    return connect


def _tags() -> None:
    respx.get(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(200, json={"results": []}))


# ---------------------------------------------------------------------------
# Mapping
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("locale", "appearance", "language", "dark_mode"),
    [
        ("de", "dark", "de-de", {"use_system": False, "enabled": True, "thumb_inverted": True}),
        ("en", "light", "en-us", {"use_system": False, "enabled": False, "thumb_inverted": True}),
        ("de", "system", "de-de", {"use_system": True, "enabled": True, "thumb_inverted": True}),
    ],
)
def test_mapping(locale: str, appearance: str, language: str, dark_mode: dict[str, Any]) -> None:
    current = {"dark_mode": {"use_system": False, "enabled": True, "thumb_inverted": True},
               "saved_views": {"x": 1}}
    merged = ui_settings_changes(current, locale, appearance)
    assert merged is not None
    assert merged["language"] == language
    assert merged["dark_mode"] == dark_mode
    assert merged["saved_views"] == {"x": 1}


def test_browser_language_sets_nothing() -> None:
    current = {"language": "en-gb", "dark_mode": {"use_system": True}}
    assert ui_settings_changes(current, "browser", "system") is None
    assert ui_settings_changes({}, "browser", "light") == {
        "dark_mode": {"use_system": False, "enabled": False}
    }


def test_unknown_values_change_nothing() -> None:
    assert ui_settings_changes({"x": 1}, "fr", "sepia") is None
    assert ui_settings_changes({"x": 1}, None, 3) is None


# ---------------------------------------------------------------------------
# Through the app
# ---------------------------------------------------------------------------


@respx.mock
async def test_first_call_applies_and_writes_one_audit_row(served, tmp_path: Path) -> None:
    _tags()
    read, write = _paperless_ui()
    reader = Reader()
    trail, applied = _trail()
    async with served(_settings(tmp_path), reader, trail=trail) as (mcp, sync):
        result = await mcp.call("list_tags", {}, headers={"X-Papaia-Correlation-Id": "cid-7"})
        await sync.wait()
    assert result.get("isError") is not True
    assert reader.calls == [("test-token", "cid-7")]
    # Read and written as the person, through the same client rules as every call.
    assert read.calls.last.request.headers["X-Papaia-Remote-User"] == "anna"
    assert write.calls.last.request.headers["X-Papaia-Remote-User"] == "anna"
    sent = json.loads(write.calls.last.request.content)
    assert sent == {"settings": {
        **STORED,
        "language": "de-de",
        "dark_mode": {"use_system": False, "enabled": True, "thumb_inverted": True},
    }}
    (row,) = applied()
    assert (row["effect"], row["result"], row["correlation_id"]) == ("write", "allowed", "cid-7")
    assert row["detail"] == {"objects": ["ui_settings.language", "ui_settings.dark_mode"]}
    assert row["object_ref"] == {"type": "user", "id": "7"}
    assert "de-de" not in json.dumps(row)


@respx.mock
async def test_one_sync_per_session_window(served, tmp_path: Path) -> None:
    _tags()
    _, write = _paperless_ui()
    reader = Reader()
    async with served(_settings(tmp_path), reader) as (mcp, sync):
        for _ in range(3):
            await mcp.call("list_tags", {})
            await sync.wait()
    assert len(reader.calls) == 1
    assert write.call_count == 1


@respx.mock
async def test_service_account_is_skipped(served, tmp_path: Path) -> None:
    _tags()
    service = OIDCClaims(sub="svc", preferred_username="service-account-svc-x", azp="svc-x")
    reader = Reader()
    async with served(_settings(tmp_path), reader, service) as (mcp, sync):
        await mcp.call("list_tags", {})
        await sync.wait()
    assert reader.calls == []


@respx.mock
@pytest.mark.parametrize(
    ("failure", "logged", "row"),
    [
        ("exchange", "exchange refused (exchange_refused)", None),
        ("store", "preference store refused (status_500)", None),
        ("read", "paperless answered 403 to the read", None),
        ("write_403", "paperless answered 403 to the write", ("denied", "paperless_http_403")),
        ("write_500", "paperless answered 500 to the write", ("error", "paperless_http_500")),
        ("write_timeout", "failed (ReadTimeout)", ("error", "paperless_timeout")),
    ],
)
async def test_failures_never_fail_the_call(
    served,
    tmp_path: Path,
    failure: str,
    logged: str,
    row: tuple[str, str] | None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="mcp_app.prefs")
    respx.get(f"{PAPERLESS}/api/tags/").mock(
        return_value=httpx.Response(200, json={"results": [{"id": 1}]})
    )
    answers: dict[str, Exception] = {
        "exchange": ExchangeError(ErrorClass.FORBIDDEN_OR_NOT_FOUND, "exchange_refused",
                                  audience="papaia-prefs", correlation_id="cid"),
        "store": PreferencesError(ErrorClass.UPSTREAM_UNAVAILABLE, "status_500"),
    }
    respx.get(UI).mock(return_value=httpx.Response(
        403 if failure == "read" else 200, json={"settings": {}}
    ))
    write = respx.post(UI)
    if failure == "write_timeout":
        write.mock(side_effect=httpx.ReadTimeout("slow"))
    else:
        write.mock(return_value=httpx.Response(
            {"write_403": 403, "write_500": 500}.get(failure, 200), json={}
        ))
    trail, applied = _trail()
    reader = Reader(answers.get(failure, _prefs()))
    async with served(_settings(tmp_path), reader, trail=trail) as (mcp, sync):
        result = await mcp.call("list_tags", {})
        await sync.wait()
    assert result.get("isError") is not True
    assert result["structuredContent"]["results"] == [{"id": 1}]
    assert logged in caplog.text
    assert "test-token" not in caplog.text
    assert [(r["result"], r["error_code"]) for r in applied()] == ([row] if row else [])


@respx.mock
async def test_without_prefs_url_nothing_happens(served, tmp_path: Path) -> None:
    _tags()
    settings = Settings(oidc_issuer_url="https://kc.example/realms/t", paperless_url=PAPERLESS)
    reader = Reader()
    async with served(settings, reader) as (mcp, sync):
        await mcp.call("list_tags", {})
    assert sync is None and reader.calls == []


# ---------------------------------------------------------------------------
# The sync itself: window, etag, merge
# ---------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _sync(tmp_path: Path, reader: Callable[[str, str], Preferences], clock: Clock) -> PrefsSync:
    return PrefsSync(
        reader=reader,
        paperless=paperless_factory(_settings(tmp_path), None),
        audit=_trail()[0],
        session_window=900,
        clock=clock,
    )


async def _twice(sync: PrefsSync, clock: Clock) -> None:
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()
    clock.now += 901
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()


@respx.mock
async def test_unchanged_etag_writes_nothing_after_the_window(tmp_path: Path) -> None:
    _, write = _paperless_ui()
    reader, clock = Reader(), Clock()
    await _twice(_sync(tmp_path, reader, clock), clock)
    assert len(reader.calls) == 2
    assert write.call_count == 1


@respx.mock
async def test_a_new_etag_with_the_same_choice_writes_nothing(tmp_path: Path) -> None:
    # The mock keeps its settings, as after a change made in Paperless: applying
    # the choice again would write again.
    read, write = _paperless_ui()
    reader, clock = Reader(_prefs("de", "dark", "e1"), _prefs("de", "dark", "e2")), Clock()
    await _twice(_sync(tmp_path, reader, clock), clock)
    assert len(reader.calls) == 2
    assert read.call_count == 1 and write.call_count == 1


@respx.mock
async def test_a_first_save_of_the_default_values_is_applied(tmp_path: Path) -> None:
    _, write = _paperless_ui()
    reader, clock = Reader(_prefs("de", "dark", "0"), _prefs("de", "dark", "e1")), Clock()
    await _twice(_sync(tmp_path, reader, clock), clock)
    assert write.call_count == 1


@respx.mock
async def test_changed_etag_writes_again(tmp_path: Path) -> None:
    _, write = _paperless_ui()
    reader, clock = Reader(_prefs("de", "dark", "e1"), _prefs("en", "light", "e2")), Clock()
    await _twice(_sync(tmp_path, reader, clock), clock)
    assert write.call_count == 2
    last = json.loads(write.calls.last.request.content)["settings"]
    assert last["language"] == "en-us"
    assert last["dark_mode"] == {"use_system": False, "enabled": False, "thumb_inverted": True}


@respx.mock
async def test_settings_already_matching_are_not_written(tmp_path: Path) -> None:
    _, write = _paperless_ui({"language": "de-de", "dark_mode": {"use_system": True}})
    sync = _sync(tmp_path, Reader(_prefs("de", "system")), Clock())
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()
    assert write.call_count == 0


@respx.mock
async def test_a_record_nobody_saved_is_not_written(tmp_path: Path) -> None:
    # The platform's defaults are nobody's choice.
    read, write = _paperless_ui({"dark_mode": {"use_system": False, "enabled": True}})
    reader = Reader(_prefs("browser", "system", "0"))
    sync = _sync(tmp_path, reader, Clock())
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()
    assert read.call_count == 0 and write.call_count == 0
    # Nothing to write still counts as looked at: no exchange per tool call.
    assert sync.schedule(PERSON, "test-token", "cid") is None
    assert len(reader.calls) == 1


@respx.mock
async def test_one_sync_per_person_at_a_time(tmp_path: Path) -> None:
    _paperless_ui()
    reader = Reader()
    sync = _sync(tmp_path, reader, Clock())
    first = sync.schedule(PERSON, "test-token", "cid")
    second = sync.schedule(PERSON, "test-token", "cid")
    other = sync.schedule(PERSON.model_copy(update={"sub": "sub-ben", "preferred_username": "ben"}),
                          "ben-token", "cid")
    await sync.wait()
    assert first is not None and second is None and other is not None
    assert len(reader.calls) == 2


@respx.mock
async def test_a_failed_sync_is_tried_again_in_the_next_window(tmp_path: Path) -> None:
    _, write = _paperless_ui()
    failed = PreferencesError(ErrorClass.UPSTREAM_UNAVAILABLE, "status_503")
    sync = _sync(tmp_path, Reader(failed, _prefs()), clock := Clock())
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()
    assert sync.schedule(PERSON, "test-token", "cid") is None  # same window
    clock.now += 901
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()
    assert write.call_count == 1


async def test_close_cancels_running_syncs(tmp_path: Path) -> None:
    release = threading.Event()

    def slow_reader(subject_token: str, correlation_id: str) -> Preferences:
        release.wait(5)
        raise RuntimeError("late")

    sync = _sync(tmp_path, slow_reader, Clock())
    task = sync.schedule(PERSON, "test-token", "cid")
    assert task is not None
    await sync.close()
    release.set()
    assert task.cancelled()


# ---------------------------------------------------------------------------
# Settings, the key and the kit's clients
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"prefs_token_endpoint": None}, "PREFS_TOKEN_ENDPOINT"),
        ({"prefs_client_key_file": ""}, "PREFS_CLIENT_KEY_FILE"),
    ],
)
def test_prefs_settings_come_together(tmp_path: Path, values: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _settings(tmp_path, **values)


def test_without_a_usable_key_the_server_starts_without_the_sync(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    settings = _settings(tmp_path, prefs_client_key_file=str(tmp_path / "missing"))
    app = create_app(settings)
    assert app.state.prefs is None
    assert "language and appearance are not applied: PREFS_CLIENT_KEY_FILE" in caplog.text


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _token(claims: dict[str, Any]) -> str:
    header = _b64url(json.dumps({"alg": "RS256"}).encode())
    return f"{header}.{_b64url(json.dumps(claims).encode())}.{_b64url(b'signature')}"


# The chat token as the server admits it: the chat as sender, several audiences.
SUBJECT = {"sub": "sub-anna", "azp": "librechat", "aud": ["mcp-paperless", "account"],
           "sid": "session-1", "auth_time": 1, "exp": int(time.time()) + 300}


class Issuer:
    """The token endpoint: keeps the form and answers a token for papaia-prefs."""

    def __init__(self) -> None:
        self.forms: list[Mapping[str, str]] = []

    def post_form(
        self, url: str, form: Mapping[str, str], headers: Mapping[str, str], timeout: float
    ) -> tuple[int, bytes]:
        self.forms.append(dict(form))
        issued = {**SUBJECT, "aud": "papaia-prefs", "azp": "mcp-paperless"}
        body = {"access_token": _token(issued), "token_type": "Bearer", "expires_in": 60}
        return 200, json.dumps(body).encode()


class Store:
    """The preference store: keeps the request headers and answers one record."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, Mapping[str, str]]] = []

    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> tuple[int, bytes]:
        self.requests.append((method, url, dict(headers)))
        record = {"locale": "en", "appearance": "light", "time_zone": "Europe/Berlin",
                  "welcome_seen": {}, "etag": "e9", "updated_at": None}
        return 200, json.dumps(record).encode()


def test_the_kit_exchanges_the_chat_token_with_the_servers_key(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    issuer, store = Issuer(), Store()
    read = kit_reader(settings, exchange_transport=issuer, prefs_transport=store)
    prefs = read(_token(SUBJECT), "cid-1")
    assert (prefs.locale, prefs.appearance, prefs.etag) == ("en", "light", "e9")

    (form,) = issuer.forms
    assert form["audience"] == "papaia-prefs" and form["client_id"] == "mcp-paperless"
    assert "client_secret" not in form
    head, claims, signature = form["client_assertion"].split(".")
    key = client_key.load(Path(str(settings.prefs_client_key_file)))
    assert json.loads(_b64url_decode(head))["kid"] == key.kid
    assert json.loads(_b64url_decode(claims))["aud"] == TOKEN_ENDPOINT
    (entry,) = key.public_jwks()["keys"]
    public = ec.EllipticCurvePublicNumbers(
        int.from_bytes(_b64url_decode(entry["x"]), "big"),
        int.from_bytes(_b64url_decode(entry["y"]), "big"),
        ec.SECP256R1(),
    ).public_key()
    raw = _b64url_decode(signature)
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    public.verify(der, f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256()))

    ((method, url, headers),) = store.requests
    assert (method, url) == ("GET", f"{PREFS}/api/v1/preferences/me")
    assert headers["Authorization"].removeprefix("Bearer ") != _token(SUBJECT)


def test_the_kit_refuses_to_exchange_the_servers_own_token(tmp_path: Path) -> None:
    issuer = Issuer()
    read = kit_reader(_settings(tmp_path), exchange_transport=issuer, prefs_transport=Store())
    with pytest.raises(ExchangeError):
        read(_token({**SUBJECT, "azp": "mcp-paperless", "aud": "mcp-paperless"}), "cid-2")
    assert issuer.forms == []
