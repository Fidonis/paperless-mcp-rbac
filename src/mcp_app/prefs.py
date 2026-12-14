"""Language and appearance from the platform's preference store, applied to Paperless.

Paperless-ngx keeps its own UI settings per user. A person sets language and
appearance once, in the platform's personal area; this module carries the two
values over to the person's Paperless settings:

1. On the first call of a person within a session window
   (``PREFS_SESSION_WINDOW``, 15 minutes by default) the person's verified token
   is exchanged for the audience ``papaia-prefs`` through the kit's
   ``ExchangeClient``, the only place that builds exchange requests.
2. ``GET /api/v1/preferences/me`` returns the person's preferences with an
   ``etag``. An etag already applied for this person ends the sync.
3. Otherwise the person's own ``/api/ui_settings/`` in Paperless is read, the
   two values are merged in, and the whole settings object is written back as
   that person (Paperless replaces the stored object on every write, so the
   person's other settings are kept by sending them back unchanged). Nothing is
   written when Paperless already shows the chosen values.

Mapping: ``locale`` ``de`` and ``en`` become Paperless' ``de-de`` and ``en-us``;
``browser`` leaves the Paperless language as it is. ``appearance`` ``light`` and
``dark`` switch the system setting off and dark mode off or on; ``system``
switches the system setting on.

The sync runs beside the call, never in its way: it is started in the
background, at most one per person at a time, with short timeouts, and every
failure ends in a log line with a fixed reason. A service account (a token
without ``sid``) has no personal preferences and is skipped. Only the person's
own settings are written: the Paperless client acts as the person in the token.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from papaia_kit.correlation import correlation_headers
from papaia_kit.exchange import ClientSecret, ExchangeClient, PrivateKeyJwt

from auth.models import OIDCClaims
from config import Settings

logger = logging.getLogger(__name__)

PREFS_AUDIENCE = "papaia-prefs"
PREFS_PATH = "/api/v1/preferences/me"
UI_SETTINGS_PATH = "/api/ui_settings/"
# The value sets of the preference store (papaia-me, prefs.model).
LOCALES = {"de": "de-de", "en": "en-us"}
APPEARANCES = ("light", "dark", "system")
MAX_PEOPLE = 10_000

# exchange(subject_token, correlation_id) -> access token for papaia-prefs.
Exchanger = Callable[[str, str], str]
# paperless(username, correlation_id) -> a Paperless client acting as that person.
PaperlessFactory = Callable[[str, str], AbstractAsyncContextManager[httpx.AsyncClient]]


class PrefsConfigError(ValueError):
    """The preference sync is switched on but cannot be set up."""


class _Skip(Exception):  # noqa: N818 - an internal signal with a fixed reason
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# ---------------------------------------------------------------------------
# Client authentication for the exchange
# ---------------------------------------------------------------------------


class KeyFileSigner:
    """Signs the client assertion with the private key of a PEM file (RS256 or ES256)."""

    def __init__(self, path: str, kid: str) -> None:
        try:
            key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
        except (OSError, ValueError, TypeError) as exc:
            # The file's content never appears in a message.
            raise PrefsConfigError(
                f"PREFS_CLIENT_KEY_FILE cannot be read as a PEM private key ({type(exc).__name__})"
            ) from None
        if isinstance(key, rsa.RSAPrivateKey):
            self._alg = "RS256"
        elif isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
            self._alg = "ES256"
        else:
            raise PrefsConfigError("PREFS_CLIENT_KEY_FILE must hold an RSA or a P-256 key")
        self._key = key
        self._kid = kid

    @property
    def alg(self) -> str:
        return self._alg

    @property
    def kid(self) -> str:
        return self._kid

    def sign(self, signing_input: bytes) -> bytes:
        if isinstance(self._key, rsa.RSAPrivateKey):
            return self._key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        assert isinstance(self._key, ec.EllipticCurvePrivateKey)
        # JWS wants the raw r || s form, not DER.
        r, s = decode_dss_signature(self._key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _read_secret(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise PrefsConfigError(
            f"PREFS_CLIENT_SECRET_FILE cannot be read ({type(exc).__name__})"
        ) from None


def kit_exchanger(settings: Settings) -> Exchanger:
    """The exchange through the kit's ``ExchangeClient``; refuses what the kit refuses.

    This server receives tokens of other clients (the chat, the workplace) with
    its own audience, so it exchanges them as a chain: ``papaia-prefs`` is its
    one declared downstream audience.
    """
    auth: PrivateKeyJwt | ClientSecret
    if settings.prefs_client_key_file is not None:
        auth = PrivateKeyJwt(
            KeyFileSigner(settings.prefs_client_key_file, str(settings.prefs_client_key_id))
        )
    else:
        auth = ClientSecret(_read_secret(str(settings.prefs_client_secret_file)))
    try:
        client = ExchangeClient(
            token_endpoint=str(settings.prefs_token_endpoint),
            client_id=settings.prefs_client_id,
            auth=auth,
            downstream=[PREFS_AUDIENCE],
            timeout=settings.prefs_http_timeout,
        )
    except (TypeError, ValueError) as exc:
        raise PrefsConfigError(f"token exchange client refused by the kit: {exc}") from None

    def exchange(subject_token: str, correlation_id: str) -> str:
        token = client.exchange(subject_token, PREFS_AUDIENCE, correlation_id=correlation_id)
        return token.access_token

    return exchange


# ---------------------------------------------------------------------------
# The sync
# ---------------------------------------------------------------------------


@dataclass
class _Person:
    checked_at: float
    etag: str | None = None


def ui_settings_changes(
    current: dict[str, Any], locale: object, appearance: object
) -> dict[str, Any] | None:
    """The merged Paperless settings, or None when nothing changes."""
    merged = dict(current)
    if isinstance(locale, str) and locale in LOCALES:
        merged["language"] = LOCALES[locale]
    if isinstance(appearance, str) and appearance in APPEARANCES:
        dark_mode = current.get("dark_mode")
        dark = dict(dark_mode) if isinstance(dark_mode, dict) else {}
        if appearance == "system":
            dark["use_system"] = True
        else:
            dark["use_system"] = False
            dark["enabled"] = appearance == "dark"
        merged["dark_mode"] = dark
    return None if merged == current else merged


class PrefsSync:
    """Carries a person's language and appearance into their Paperless settings."""

    def __init__(
        self,
        *,
        prefs_url: str,
        exchanger: Exchanger,
        paperless: PaperlessFactory,
        session_window: float = 900.0,
        http_timeout: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._prefs_url = prefs_url.rstrip("/")
        self._exchange = exchanger
        self._paperless = paperless
        self._window = session_window
        self._timeout = http_timeout
        self._clock = clock
        self._transport = transport
        self._people: OrderedDict[str, _Person] = OrderedDict()
        self._running: set[str] = set()
        self._tasks: set[asyncio.Task[None]] = set()

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        paperless: PaperlessFactory,
        exchanger: Exchanger | None = None,
    ) -> PrefsSync | None:
        """The sync of the settings, None while PREFS_URL is unset.

        Raises :class:`PrefsConfigError` when the sync is switched on but the
        exchange cannot be set up, so the server does not start with a feature
        the operator asked for silently off.
        """
        if settings.prefs_url is None:
            return None
        sync = cls(
            prefs_url=settings.prefs_url,
            exchanger=exchanger or kit_exchanger(settings),
            paperless=paperless,
            session_window=float(settings.prefs_session_window),
            http_timeout=settings.prefs_http_timeout,
        )
        logger.info("language and appearance are taken from the preference store")
        return sync

    def schedule(
        self, claims: OIDCClaims, token: str | None, correlation_id: str
    ) -> asyncio.Task[None] | None:
        """Start the sync for the caller when one is due; never raises."""
        try:
            if claims.sid is None or not token or not claims.preferred_username:
                return None
            sub = claims.sub
            now = self._clock()
            person = self._people.get(sub)
            if sub in self._running or (
                person is not None and now - person.checked_at < self._window
            ):
                return None
            self._running.add(sub)
            task = asyncio.get_running_loop().create_task(
                self._run(sub, claims.preferred_username, token, correlation_id)
            )
        except Exception as exc:
            logger.warning("preference sync not started (%s)", type(exc).__name__)
            return None
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def wait(self) -> None:
        """Wait for the running syncs (tests and shutdown)."""
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    async def close(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        await self.wait()

    async def _run(self, sub: str, username: str, token: str, correlation_id: str) -> None:
        etag: str | None = None
        reason = "applied"
        try:
            etag = await self._sync(sub, username, token, correlation_id)
        except _Skip as skip:
            reason = skip.reason
        except asyncio.CancelledError:
            reason = "cancelled"
            raise
        except Exception as exc:
            reason = f"failed ({type(exc).__name__})"
        finally:
            self._running.discard(sub)
            self._remember(sub, etag)
            # Fixed reasons only: never a token, a value or the person's name.
            logger.info("preference sync: %s correlation_id=%s", reason, correlation_id)

    def _remember(self, sub: str, etag: str | None) -> None:
        person = self._people.pop(sub, None) or _Person(checked_at=0.0)
        person.checked_at = self._clock()
        if etag is not None:
            person.etag = etag
        self._people[sub] = person
        while len(self._people) > MAX_PEOPLE:
            self._people.popitem(last=False)

    async def _sync(self, sub: str, username: str, token: str, correlation_id: str) -> str:
        try:
            access_token = await asyncio.to_thread(self._exchange, token, correlation_id)
        except Exception as exc:
            reason = getattr(exc, "reason", type(exc).__name__)
            raise _Skip(f"exchange refused ({reason})") from None
        prefs = await self._read_prefs(access_token, correlation_id)
        etag = prefs.get("etag")
        if not isinstance(etag, str) or not etag:
            raise _Skip("no etag")
        person = self._people.get(sub)
        if person is not None and person.etag == etag:
            raise _Skip("unchanged")
        await self._apply(username, correlation_id, prefs.get("locale"), prefs.get("appearance"))
        return etag

    async def _read_prefs(self, access_token: str, correlation_id: str) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
            **correlation_headers(correlation_id),
        }
        async with httpx.AsyncClient(
            timeout=self._timeout, follow_redirects=False, transport=self._transport
        ) as client:
            response = await client.get(self._prefs_url + PREFS_PATH, headers=headers)
        if response.status_code != 200:
            raise _Skip(f"preference store answered {response.status_code}")
        body = response.json()
        if not isinstance(body, dict):
            raise _Skip("preference store answered no object")
        return body

    async def _apply(
        self, username: str, correlation_id: str, locale: object, appearance: object
    ) -> None:
        async with self._paperless(username, correlation_id) as client:
            response = await client.get(UI_SETTINGS_PATH)
            if response.status_code != 200:
                raise _Skip(f"paperless answered {response.status_code} to the read")
            body = response.json()
            current = body.get("settings") if isinstance(body, dict) else None
            if current is None:
                current = {}
            if not isinstance(current, dict):
                raise _Skip("paperless settings are no object")
            merged = ui_settings_changes(current, locale, appearance)
            if merged is None:
                return
            response = await client.post(UI_SETTINGS_PATH, json={"settings": merged})
            if response.status_code not in (200, 201):
                raise _Skip(f"paperless answered {response.status_code} to the write")
