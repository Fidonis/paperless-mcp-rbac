"""Language and appearance from the platform's preference store, applied to Paperless.

Paperless-ngx keeps its own UI settings per user. A person sets language and
appearance once, in the platform's personal area; this module carries the two
values over to the person's Paperless settings:

1. On the first call of a person within a session window
   (``PREFS_SESSION_WINDOW``, 15 minutes by default) the person's verified token
   is exchanged for the audience ``papaia-prefs`` through the kit's
   ``ExchangeClient``, the only place that builds exchange requests. The client
   authenticates with ``private_key_jwt`` (``mcp_app.client_key``).
2. The kit's ``PreferencesClient`` reads the person's preferences with their
   ``etag``. A record the person never saved ends the sync: it holds the
   platform's defaults only. So do a language and appearance already applied for
   this person: a record also changes for other reasons (notifications, welcome
   hints), and that must not replace what they set inside Paperless. What was
   applied is kept in memory.
3. Otherwise the person's own ``/api/ui_settings/`` in Paperless is read, the
   two values are merged in, and the whole settings object is written back as
   that person (Paperless replaces the stored object on every write, so the
   person's other settings are kept by sending them back unchanged). Nothing is
   written when Paperless already shows the chosen values. Each write is one
   ``papaia.audit/1`` row with the names of the changed fields, never a value.

Mapping: ``locale`` ``de`` and ``en`` become Paperless' ``de-de`` and ``en-us``;
``browser`` leaves the Paperless language as it is. ``appearance`` ``light`` and
``dark`` switch the system setting off and dark mode off or on; ``system``
switches the system setting on. Paperless keeps no time zone per user.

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
from papaia_kit.exchange import ExchangeClient, ExchangeError, PrivateKeyJwt
from papaia_kit.exchange.transport import Transport
from papaia_kit.ui.prefs import JsonTransport, Preferences, PreferencesClient, PreferencesError

from auth.models import OIDCClaims
from config import Settings

from . import client_key
from .audit import AuditTrail
from .operations import outcome_of

logger = logging.getLogger(__name__)

PREFS_AUDIENCE = "papaia-prefs"
UI_SETTINGS_PATH = "/api/ui_settings/"
AUDIT_OPERATION = "apply_preferences"
# The value sets of the preference store (papaia-me, prefs.model).
LOCALES = {"de": "de-de", "en": "en-us"}
APPEARANCES = ("light", "dark", "system")
# The etag of a record nobody saved yet: it holds the platform's defaults.
NEVER_SAVED = "0"
MAX_PEOPLE = 10_000

# read(subject_token, correlation_id) -> the person's preferences.
Reader = Callable[[str, str], Preferences]
# paperless(username, correlation_id) -> a Paperless client acting as that person.
PaperlessFactory = Callable[[str, str], AbstractAsyncContextManager[httpx.AsyncClient]]


class PrefsConfigError(ValueError):
    """The preference sync is switched on but cannot be set up."""


class _Skip(Exception):  # noqa: N818 - an internal signal with a fixed reason
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def kit_reader(
    settings: Settings,
    *,
    exchange_transport: Transport | None = None,
    prefs_transport: JsonTransport | None = None,
) -> Reader:
    """Exchange and read through the kit; refuses what the kit refuses.

    This server receives tokens of other clients (the chat, the workplace) with
    its own audience, so it exchanges them as a chain: ``papaia-prefs`` is its
    one declared downstream audience. The transports replace the network (tests).
    """
    try:
        key = client_key.load(Path(str(settings.prefs_client_key_file)))
        exchange = ExchangeClient(
            token_endpoint=str(settings.prefs_token_endpoint),
            client_id=settings.prefs_client_id,
            auth=PrivateKeyJwt(key),
            downstream=[PREFS_AUDIENCE],
            timeout=settings.prefs_http_timeout,
            transport=exchange_transport,
        )
        store = PreferencesClient(
            str(settings.prefs_url),
            transport=prefs_transport,
            timeout=settings.prefs_http_timeout,
        )
    except client_key.ClientKeyError as exc:
        raise PrefsConfigError(f"PREFS_CLIENT_KEY_FILE: {exc}") from None
    except (TypeError, ValueError) as exc:
        raise PrefsConfigError(f"refused by the kit: {exc}") from None

    def read(subject_token: str, correlation_id: str) -> Preferences:
        token = exchange.exchange(subject_token, PREFS_AUDIENCE, correlation_id=correlation_id)
        return store.get(token.access_token, correlation_id=correlation_id)

    return read


# ---------------------------------------------------------------------------
# The sync
# ---------------------------------------------------------------------------


@dataclass
class _Person:
    checked_at: float
    # Language and appearance last applied.
    choice: tuple[str, str] | None = None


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
        reader: Reader,
        paperless: PaperlessFactory,
        audit: AuditTrail,
        session_window: float = 900.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._read = reader
        self._paperless = paperless
        self._audit = audit
        self._window = session_window
        self._clock = clock
        self._people: OrderedDict[str, _Person] = OrderedDict()
        self._running: set[str] = set()
        self._tasks: set[asyncio.Task[None]] = set()

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        paperless: PaperlessFactory,
        audit: AuditTrail,
        reader: Reader | None = None,
    ) -> PrefsSync | None:
        """The sync of the settings, None while it is off.

        Off while PREFS_URL is unset, and off with one warning when the client
        cannot be set up (no key yet, an unusable key or address): the tools
        work without it.
        """
        if settings.prefs_url is None:
            return None
        try:
            reader = reader or kit_reader(settings)
        except PrefsConfigError as exc:
            logger.warning("language and appearance are not applied: %s", exc)
            return None
        logger.info("language and appearance are taken from the preference store")
        return cls(
            reader=reader,
            paperless=paperless,
            audit=audit,
            session_window=float(settings.prefs_session_window),
        )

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
                self._run(claims, token, correlation_id)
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

    async def _run(self, claims: OIDCClaims, token: str, correlation_id: str) -> None:
        choice: tuple[str, str] | None = None
        reason = "applied"
        try:
            choice = await self._sync(claims, token, correlation_id)
        except _Skip as skip:
            reason = skip.reason
        except asyncio.CancelledError:
            reason = "cancelled"
            raise
        except Exception as exc:
            reason = f"failed ({type(exc).__name__})"
        finally:
            self._running.discard(claims.sub)
            self._remember(claims.sub, choice)
            # Fixed reasons only: never a token, a value or the person's name.
            logger.info("preference sync: %s correlation_id=%s", reason, correlation_id)

    def _remember(self, sub: str, choice: tuple[str, str] | None) -> None:
        person = self._people.pop(sub, None) or _Person(checked_at=0.0)
        person.checked_at = self._clock()
        if choice is not None:
            person.choice = choice
        self._people[sub] = person
        while len(self._people) > MAX_PEOPLE:
            self._people.popitem(last=False)

    async def _sync(
        self, claims: OIDCClaims, token: str, correlation_id: str
    ) -> tuple[str, str]:
        try:
            prefs = await asyncio.to_thread(self._read, token, correlation_id)
        except ExchangeError as exc:
            raise _Skip(f"exchange refused ({exc.reason})") from None
        except PreferencesError as exc:
            raise _Skip(f"preference store refused ({exc.reason})") from None
        if prefs.etag == NEVER_SAVED:
            raise _Skip("nothing saved")
        choice = (prefs.locale, prefs.appearance)
        person = self._people.get(claims.sub)
        if person is not None and person.choice == choice:
            raise _Skip("unchanged")
        await self._apply(claims, correlation_id, prefs)
        return choice

    async def _apply(self, claims: OIDCClaims, correlation_id: str, prefs: Preferences) -> None:
        async with self._paperless(str(claims.preferred_username), correlation_id) as client:
            response = await client.get(UI_SETTINGS_PATH)
            if response.status_code != 200:
                raise _Skip(f"paperless answered {response.status_code} to the read")
            body = response.json()
            if not isinstance(body, dict):
                raise _Skip("paperless answered no object")
            current = body.get("settings")
            if current is None:
                current = {}
            if not isinstance(current, dict):
                raise _Skip("paperless settings are no object")
            merged = ui_settings_changes(current, prefs.locale, prefs.appearance)
            if merged is None:
                return
            fields = [
                f"ui_settings.{name}"
                for name in ("language", "dark_mode")
                if merged.get(name) != current.get(name)
            ]
            user = body.get("user")
            user_id = user.get("id") if isinstance(user, dict) else None
            outcome: tuple[str, str | None] = ("error", "cancelled")
            try:
                response = await client.post(UI_SETTINGS_PATH, json={"settings": merged})
                response.raise_for_status()
                outcome = outcome_of(None)
            except httpx.HTTPStatusError as exc:
                outcome = outcome_of(exc)
                raise _Skip(
                    f"paperless answered {exc.response.status_code} to the write"
                ) from None
            except Exception as exc:
                outcome = outcome_of(exc)
                raise
            finally:
                await asyncio.shield(
                    self._record(claims, correlation_id, outcome, fields, user_id)
                )

    async def _record(
        self,
        claims: OIDCClaims,
        correlation_id: str,
        outcome: tuple[str, str | None],
        fields: list[str],
        user_id: object,
    ) -> None:
        """One row per write: the names of the changed fields, never their values."""
        try:
            row = self._audit.row(
                claims,
                correlation_id=correlation_id,
                operation=AUDIT_OPERATION,
                effect="write",
                result=outcome[0],
                error_code=outcome[1],
                object_ref=(
                    {"type": "user", "id": str(user_id)} if isinstance(user_id, int) else None
                ),
                data_class="internal",
                objects=fields,
            )
            await self._audit.record(row)
        except Exception as exc:
            logger.error("audit row not written (%s)", type(exc).__name__)
