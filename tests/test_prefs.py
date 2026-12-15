"""Language and appearance from the preference store, applied to the person's Paperless settings."""
from __future__ import annotations

import base64
import json
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
from conftest import PAPERLESS, McpClient
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from papaia_kit.errors import ErrorClass
from papaia_kit.exchange import ExchangeError

from auth.models import OIDCClaims
from auth.oidc import OIDCValidator
from config import Settings
from mcp_app.prefs import (
    KeyFileSigner,
    PrefsConfigError,
    PrefsSync,
    kit_exchanger,
    ui_settings_changes,
)
from mcp_app.server import create_app
from mcp_app.tools import paperless_factory

PREFS = "http://prefs:8080"
PREFS_ME = f"{PREFS}/api/v1/preferences/me"
UI = f"{PAPERLESS}/api/ui_settings/"
PERSON = OIDCClaims(sub="sub-anna", preferred_username="anna", azp="librechat",
                    aud="mcp-paperless", sid="session-1", exp=2_000_000_000)
STORED = {
    "dark_mode": {"use_system": True, "enabled": False, "thumb_inverted": True},
    "saved_views": {"dashboard_views_visible_ids": [3, 4]},
    "documentListSize": 50,
}


def _settings(tmp_path: Path, **extra: Any) -> Settings:
    secret = tmp_path / "client-secret"
    secret.write_text("x" * 32, encoding="ascii")
    values: dict[str, Any] = {
        "oidc_issuer_url": "https://kc.example/realms/t",
        "paperless_url": PAPERLESS,
        "prefs_url": PREFS,
        "prefs_token_endpoint": "http://keycloak:8080/realms/papaia/protocol/openid-connect/token",
        "prefs_client_secret_file": str(secret),
    }
    values.update(extra)
    return Settings(**values)


class Exchange:
    """Stands in for the kit's exchange: records the calls, answers a token or fails."""

    def __init__(self, fail: Exception | None = None) -> None:
        self.calls: list[tuple[str, str]] = []
        self.fail = fail

    def __call__(self, subject_token: str, correlation_id: str) -> str:
        self.calls.append((subject_token, correlation_id))
        if self.fail is not None:
            raise self.fail
        return "prefs-token"


def _prefs(locale: str = "de", appearance: str = "dark", etag: str = "e1") -> httpx.Response:
    body = {"locale": locale, "appearance": appearance, "time_zone": "Europe/Berlin",
            "etag": etag, "updated_at": None}
    return httpx.Response(200, json=body, headers={"ETag": f'"{etag}"'})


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
        settings: Settings, exchange: Exchange, claims: OIDCClaims = PERSON
    ) -> AsyncIterator[tuple[McpClient, PrefsSync]]:
        monkeypatch.setattr(OIDCValidator, "validate", AsyncMock(return_value=claims))
        app = create_app(settings, prefs_exchanger=exchange)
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
async def test_first_call_applies_language_and_appearance(served, tmp_path: Path) -> None:
    _tags()
    prefs_route = respx.get(PREFS_ME).mock(return_value=_prefs("de", "dark"))
    read, write = _paperless_ui()
    exchange = Exchange()
    async with served(_settings(tmp_path), exchange) as (mcp, sync):
        result = await mcp.call("list_tags", {}, headers={"X-Papaia-Correlation-Id": "cid-7"})
        await sync.wait()
    assert result.get("isError") is not True
    assert exchange.calls == [("test-token", "cid-7")]
    assert prefs_route.calls.last.request.headers["Authorization"] == "Bearer prefs-token"
    # Read and written as the person, through the same client rules as every call.
    assert read.calls.last.request.headers["X-Papaia-Remote-User"] == "anna"
    assert write.calls.last.request.headers["X-Papaia-Remote-User"] == "anna"
    sent = json.loads(write.calls.last.request.content)
    assert sent == {"settings": {
        **STORED,
        "language": "de-de",
        "dark_mode": {"use_system": False, "enabled": True, "thumb_inverted": True},
    }}


@respx.mock
async def test_one_sync_per_session_window(served, tmp_path: Path) -> None:
    _tags()
    prefs_route = respx.get(PREFS_ME).mock(return_value=_prefs())
    _, write = _paperless_ui()
    exchange = Exchange()
    async with served(_settings(tmp_path), exchange) as (mcp, sync):
        for _ in range(3):
            await mcp.call("list_tags", {})
            await sync.wait()
    assert len(exchange.calls) == 1
    assert prefs_route.call_count == 1 and write.call_count == 1


@respx.mock
async def test_service_account_is_skipped(served, tmp_path: Path) -> None:
    _tags()
    prefs_route = respx.get(PREFS_ME).mock(return_value=_prefs())
    service = OIDCClaims(sub="svc", preferred_username="service-account-svc-x", azp="svc-x")
    exchange = Exchange()
    async with served(_settings(tmp_path), exchange, service) as (mcp, sync):
        await mcp.call("list_tags", {})
        await sync.wait()
    assert exchange.calls == [] and prefs_route.call_count == 0


@respx.mock
@pytest.mark.parametrize(
    "failure",
    [
        "exchange",
        "prefs_500",
        "prefs_timeout",
        "paperless_403",
        "paperless_write_500",
    ],
)
async def test_failures_never_fail_the_call(
    served, tmp_path: Path, failure: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="mcp_app.prefs")
    respx.get(f"{PAPERLESS}/api/tags/").mock(
        return_value=httpx.Response(200, json={"results": [{"id": 1}]})
    )
    refused = ExchangeError(ErrorClass.FORBIDDEN_OR_NOT_FOUND, "exchange_refused",
                            audience="papaia-prefs", correlation_id="cid")
    exchange = Exchange(refused if failure == "exchange" else None)
    prefs_route = respx.get(PREFS_ME)
    if failure == "prefs_500":
        prefs_route.mock(return_value=httpx.Response(500))
    elif failure == "prefs_timeout":
        prefs_route.mock(side_effect=httpx.ReadTimeout("slow"))
    else:
        prefs_route.mock(return_value=_prefs())
    if failure == "paperless_403":
        respx.get(UI).mock(return_value=httpx.Response(403))
    else:
        respx.get(UI).mock(return_value=httpx.Response(200, json={"settings": {}}))
    respx.post(UI).mock(return_value=httpx.Response(
        500 if failure == "paperless_write_500" else 200, json={}
    ))
    async with served(_settings(tmp_path), exchange) as (mcp, sync):
        result = await mcp.call("list_tags", {})
        await sync.wait()
    assert result.get("isError") is not True
    assert result["structuredContent"]["results"] == [{"id": 1}]
    assert "preference sync:" in caplog.text
    if failure == "exchange":
        assert "exchange refused (exchange_refused)" in caplog.text
    assert "test-token" not in caplog.text and "prefs-token" not in caplog.text


@respx.mock
async def test_without_prefs_url_nothing_happens(served, tmp_path: Path) -> None:
    _tags()
    prefs_route = respx.get(PREFS_ME).mock(return_value=_prefs())
    settings = Settings(oidc_issuer_url="https://kc.example/realms/t", paperless_url=PAPERLESS)
    exchange = Exchange()
    async with served(settings, exchange) as (mcp, sync):
        await mcp.call("list_tags", {})
    assert sync is None and exchange.calls == [] and prefs_route.call_count == 0


# ---------------------------------------------------------------------------
# The sync itself: window, etag, merge
# ---------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _sync(tmp_path: Path, exchange: Exchange, clock: Clock) -> PrefsSync:
    return PrefsSync(
        prefs_url=PREFS,
        exchanger=exchange,
        paperless=paperless_factory(_settings(tmp_path), None),
        session_window=900,
        clock=clock,
    )


@respx.mock
async def test_unchanged_etag_writes_nothing_after_the_window(tmp_path: Path) -> None:
    prefs_route = respx.get(PREFS_ME).mock(return_value=_prefs(etag="e1"))
    _, write = _paperless_ui()
    clock = Clock()
    sync = _sync(tmp_path, Exchange(), clock)
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()
    clock.now += 901
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()
    assert prefs_route.call_count == 2
    assert write.call_count == 1


@respx.mock
async def test_changed_etag_writes_again(tmp_path: Path) -> None:
    respx.get(PREFS_ME).mock(side_effect=[_prefs("de", "dark", "e1"), _prefs("en", "light", "e2")])
    _, write = _paperless_ui()
    clock = Clock()
    sync = _sync(tmp_path, Exchange(), clock)
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()
    clock.now += 901
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()
    assert write.call_count == 2
    last = json.loads(write.calls.last.request.content)["settings"]
    assert last["language"] == "en-us"
    assert last["dark_mode"] == {"use_system": False, "enabled": False, "thumb_inverted": True}


@respx.mock
async def test_settings_already_matching_are_not_written(tmp_path: Path) -> None:
    respx.get(PREFS_ME).mock(return_value=_prefs("de", "system"))
    _, write = _paperless_ui({"language": "de-de", "dark_mode": {"use_system": True}})
    sync = _sync(tmp_path, Exchange(), Clock())
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()
    assert write.call_count == 0


@respx.mock
async def test_one_sync_per_person_at_a_time(tmp_path: Path) -> None:
    respx.get(PREFS_ME).mock(return_value=_prefs())
    _paperless_ui()
    exchange = Exchange()
    sync = _sync(tmp_path, exchange, Clock())
    first = sync.schedule(PERSON, "test-token", "cid")
    second = sync.schedule(PERSON, "test-token", "cid")
    other = sync.schedule(PERSON.model_copy(update={"sub": "sub-ben", "preferred_username": "ben"}),
                          "ben-token", "cid")
    await sync.wait()
    assert first is not None and second is None and other is not None
    assert len(exchange.calls) == 2


@respx.mock
async def test_a_failed_sync_is_tried_again_in_the_next_window(tmp_path: Path) -> None:
    respx.get(PREFS_ME).mock(side_effect=[httpx.Response(503), _prefs()])
    _, write = _paperless_ui()
    clock = Clock()
    sync = _sync(tmp_path, Exchange(), clock)
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()
    assert sync.schedule(PERSON, "test-token", "cid") is None  # same window
    clock.now += 901
    sync.schedule(PERSON, "test-token", "cid")
    await sync.wait()
    assert write.call_count == 1


async def test_close_cancels_running_syncs(tmp_path: Path) -> None:
    import threading

    release = threading.Event()

    def slow_exchange(subject_token: str, correlation_id: str) -> str:
        release.wait(5)
        raise RuntimeError("late")

    sync = PrefsSync(prefs_url=PREFS, exchanger=slow_exchange,
                     paperless=paperless_factory(_settings(tmp_path), None))
    task = sync.schedule(PERSON, "test-token", "cid")
    assert task is not None
    await sync.close()
    release.set()
    assert task.cancelled()


# ---------------------------------------------------------------------------
# Settings and the kit's exchange client
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"prefs_token_endpoint": None}, "PREFS_TOKEN_ENDPOINT"),
        ({"prefs_client_secret_file": None}, "exactly one of"),
        ({"prefs_client_key_file": "/k.pem"}, "exactly one of"),
        ({"prefs_client_secret_file": None, "prefs_client_key_file": "/k.pem"},
         "PREFS_CLIENT_KEY_ID"),
    ],
)
def test_prefs_settings_come_together(tmp_path: Path, values: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _settings(tmp_path, **values)


def test_the_kit_does_not_let_the_bearer_only_client_exchange_yet(tmp_path: Path) -> None:
    """papaia-kit 0.3.1 registers mcp-paperless without token exchange.

    Until the register allows it, switching the sync on stops the start with
    the kit's reason; this test fails once a kit release lifts the limit.
    """
    settings = _settings(tmp_path)
    with pytest.raises(PrefsConfigError, match="has no token exchange"):
        kit_exchanger(settings)
    with pytest.raises(PrefsConfigError):
        create_app(settings)


def test_unreadable_client_secret_is_named_without_content(tmp_path: Path) -> None:
    settings = _settings(tmp_path, prefs_client_secret_file=str(tmp_path / "missing"))
    with pytest.raises(PrefsConfigError, match="PREFS_CLIENT_SECRET_FILE cannot be read"):
        kit_exchanger(settings)


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@pytest.mark.parametrize("kind", ["rsa", "ec"])
def test_key_file_signer_signs_a_verifiable_assertion(tmp_path: Path, kind: str) -> None:
    key: Any = (rsa.generate_private_key(public_exponent=65537, key_size=2048)
                if kind == "rsa" else ec.generate_private_key(ec.SECP256R1()))
    path = tmp_path / "client.key"
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    signer = KeyFileSigner(str(path), "kid-1")
    assert signer.alg == ("RS256" if kind == "rsa" else "ES256") and signer.kid == "kid-1"
    data = b"header.claims"
    signature = signer.sign(data)
    if kind == "rsa":
        key.public_key().verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
    else:
        assert len(signature) == 64
        der = encode_dss_signature(int.from_bytes(signature[:32], "big"),
                                   int.from_bytes(signature[32:], "big"))
        key.public_key().verify(der, data, ec.ECDSA(hashes.SHA256()))


def test_key_file_signer_refuses_other_keys(tmp_path: Path) -> None:
    path = tmp_path / "client.key"
    path.write_text("not a key", encoding="ascii")
    with pytest.raises(PrefsConfigError, match="cannot be read as a PEM private key"):
        KeyFileSigner(str(path), "kid")
    key = ec.generate_private_key(ec.SECP384R1())
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    with pytest.raises(PrefsConfigError, match="RSA or a P-256 key"):
        KeyFileSigner(str(path), "kid")
