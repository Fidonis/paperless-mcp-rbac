"""The personal area of the archive in Mein Bereich (personal-area contract version 1).

Mein Bereich (the platform's ``me-web``) shows what a module keeps about the signed-in
person. For the archive it calls this server on its own TLS port:

- ``GET /api/v1/me/settings``: the module's settings groups; the archive has none.
- ``GET /api/v1/me/data/summary``: per category the number of objects the person owns
  (documents, tags, correspondents, document types, storage paths, OCR templates) and
  the notes the person wrote. Counts only, never content; answered within 1.8 s, because
  Mein Bereich waits 2 s. A category that cannot be counted in time is left out.
- ``GET /api/v1/me/data/export``: those objects as one JSON object
  (``paperless.me-export/1``), metadata only and never a file or its text, built on
  every call and never stored; it needs a sign-in at most 300 s old
  (``403 step_up_required`` with ``max_age`` otherwise).

There is no erasure route: archived documents are business records kept under the
operator's retention rule.

Every request passes the same checks as a tool call: the token (signature, expiry,
issuer, the audience ``mcp-paperless``) and ``preferred_username``, but not the role
check of ``OIDC_REQUIRED_ROLES``, which is the tools' alone. On top, only a
person (a token with a session id) and only the client ``papaia-me`` are admitted.
Paperless is then read as that person through the gate, exactly as the tools do: the
gate admits only holders of a role of the archive, and Paperless' own rights decide
every object counted and exported.

Audit: every request with a valid token writes one ``papaia.audit/1`` row, with the
result. A request without a valid token has no identity to write and is refused
before (as for the tools).

Transport: TLS with the server certificate the platform PKI issues for the service
(``<config>/pki/<add-on>/paperless-mcp/``: ``tls.crt``, ``tls.key``, ``generation``),
mounted read-only into ``ME_TLS_DIR``. A changed ``generation`` loads the renewed
certificate for new connections without a restart.
"""
from __future__ import annotations

import asyncio
import json
import logging
import ssl
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from papaia_kit.correlation import correlation_id_from_headers
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import Receive, Scope, Send

from auth.models import OIDCClaims
from auth.oidc import InvalidTokenError, OIDCValidator
from config import Settings
from paperless import api
from paperless.client import GateRefusedError, paperless_client
from paperless.gate import GateSecret, GateSecretError

from .access import grants_from
from .audit import AuditTrail
from .operations import outcome_of

logger = logging.getLogger(__name__)

CONTRACT = 1
MODULE = "paperless"
ME_CLIENT = "papaia-me"
EXPORT_FORMAT = "paperless.me-export/1"

SETTINGS_PATH = "/api/v1/me/settings"
SUMMARY_PATH = "/api/v1/me/data/summary"
EXPORT_PATH = "/api/v1/me/data/export"
# Operation names in the audit rows' terms.
ROUTES = {
    SETTINGS_PATH: "me_settings",
    SUMMARY_PATH: "me_data_summary",
    EXPORT_PATH: "me_data_export",
}

STEP_UP_MAX_AGE = 300
CLOCK_LEEWAY = 30
# Mein Bereich waits 2 s for a module and 10 s for an export.
SUMMARY_DEADLINE = 1.8
# Longer than the deadline: a slow category is left out at the deadline, while a
# request timeout before it would fail the whole summary.
SUMMARY_REQUEST_TIMEOUT = 2.5
EXPORT_DEADLINE = 8.0
EXPORT_REQUEST_TIMEOUT = 5.0
# Documents per page of the export.
PAGE = 200
EXPORT_LIMIT = 1000
NOTE_LIMIT = 200
MAX_EXPORT_BYTES = 8 * 1024 * 1024
# Tags, correspondents, document types, storage paths and OCR templates have no owner
# filter in Paperless: their whole visible list is read, page by page, and filtered here. Beyond
# SCAN_LIMIT visible objects the summary leaves the kind out and the export cuts it.
SCAN_PAGE = 500
SCAN_LIMIT = 5000
# Notes have no list of their own: documents are read by their number of notes, most
# first, until one without notes; beyond NOTE_SCAN_LIMIT such documents the scan stops.
NOTE_SCAN_PAGE = 100
NOTE_SCAN_LIMIT = 2000

_NO_STORE = {"Cache-Control": "no-store"}
PROBLEM = "application/problem+json"

# Documents and notes: the add-on declares them under the operator's retention rule.
RETENTION_RECORDS = {
    "de": "Nach der Aufbewahrungsregel des Betreibers.",
    "en": "Under the operator's retention rule.",
}
RETENTION_ORGANIZING = {
    "de": "Bis zur Löschung in Paperless.",
    "en": "Until deleted in Paperless.",
}


@dataclass(frozen=True)
class Category:
    """One kind of object the person owns in the summary and the export."""

    id: str
    path: str
    title: dict[str, str]
    purpose: dict[str, str]
    select: tuple[str, ...]
    data_class: str
    retention: dict[str, str]
    # Paperless filters the list by owner (documents); False: the whole visible
    # list is read and filtered here.
    owner_filter: bool = False
    # Only newer releases of Paperless have the kind; an older one leaves it out.
    may_be_absent: bool = False


_MATCHING = ("match", "matching_algorithm", "is_insensitive")

DOCUMENTS = Category(
    "documents",
    "/api/documents/",
    {"de": "Dokumente", "en": "Documents"},
    {
        "de": "Dokumente, deren Eigentümerin oder Eigentümer Sie sind.",
        "en": "Documents you own.",
    },
    (
        "id",
        "title",
        "created",
        "added",
        "modified",
        "correspondent",
        "document_type",
        "storage_path",
        "tags",
        "archive_serial_number",
        "original_file_name",
        "mime_type",
        "page_count",
        "custom_fields",
    ),
    "professional_secret",
    RETENTION_RECORDS,
    owner_filter=True,
)
NOTES = Category(
    "notes",
    "/api/documents/",
    {"de": "Notizen", "en": "Notes"},
    {
        "de": "Notizen, die Sie zu Dokumenten geschrieben haben.",
        "en": "Notes you wrote on documents.",
    },
    ("id", "document", "note", "created"),
    "professional_secret",
    RETENTION_RECORDS,
)
OWNED_KINDS: tuple[Category, ...] = (
    Category(
        "tags",
        "/api/tags/",
        {"de": "Tags", "en": "Tags"},
        {"de": "Tags, deren Eigentümerin oder Eigentümer Sie sind.", "en": "Tags you own."},
        ("id", "name", "color", *_MATCHING, "is_inbox_tag", "parent"),
        "internal",
        RETENTION_ORGANIZING,
    ),
    Category(
        "correspondents",
        "/api/correspondents/",
        {"de": "Korrespondenten", "en": "Correspondents"},
        {
            "de": "Korrespondenten, deren Eigentümerin oder Eigentümer Sie sind.",
            "en": "Correspondents you own.",
        },
        ("id", "name", *_MATCHING),
        "partner_contact",
        RETENTION_ORGANIZING,
    ),
    Category(
        "document_types",
        "/api/document_types/",
        {"de": "Dokumenttypen", "en": "Document types"},
        {
            "de": "Dokumenttypen, deren Eigentümerin oder Eigentümer Sie sind.",
            "en": "Document types you own.",
        },
        ("id", "name", *_MATCHING),
        "internal",
        RETENTION_ORGANIZING,
    ),
    Category(
        "storage_paths",
        "/api/storage_paths/",
        {"de": "Speicherpfade", "en": "Storage paths"},
        {
            "de": "Speicherpfade, deren Eigentümerin oder Eigentümer Sie sind.",
            "en": "Storage paths you own.",
        },
        ("id", "name", "path", *_MATCHING),
        "internal",
        RETENTION_ORGANIZING,
    ),
    # Since Paperless-ngx 3.6.
    Category(
        "ocr_templates",
        "/api/ocr_templates/",
        {"de": "OCR-Vorlagen", "en": "OCR templates"},
        {
            "de": "OCR-Vorlagen, deren Eigentümerin oder Eigentümer Sie sind.",
            "en": "OCR templates you own.",
        },
        (
            "id",
            "name",
            *_MATCHING,
            "enabled",
            "sample_document",
            "combine_formats",
            "created",
            "updated",
            "zones",
        ),
        "internal",
        RETENTION_ORGANIZING,
        may_be_absent=True,
    ),
)
CATEGORIES: tuple[Category, ...] = (DOCUMENTS, NOTES, *OWNED_KINDS)
# The export's audit row: the highest class it can hold (documents, notes).
EXPORT_DATA_CLASS = "professional_secret"


class NoAccessError(Exception):
    """Paperless refuses the person the list of one kind (403)."""


class AccountUnknownError(Exception):
    """Paperless does not tell the person's account id (no "UI settings: view"), so
    nothing the person owns can be told; never answered as "nothing kept"."""


class RefusedError(Exception):
    """An answer other than 200, decided before Paperless is read."""

    def __init__(self, status: int, code: str, audit_code: str, **extra: Any) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.audit_code = audit_code
        self.extra = extra


# ---------------------------------------------------------------------------
# Paperless reads
# ---------------------------------------------------------------------------


def _as_id(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _count(data: Any) -> int | None:
    count = data.get("count") if isinstance(data, dict) else None
    value = _as_id(count)
    return value if value is not None and value >= 0 else None


def _results(data: Any) -> list[dict[str, Any]]:
    rows = data.get("results") if isinstance(data, dict) else None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _clean(category: Category, row: dict[str, Any]) -> dict[str, Any]:
    """Only the selected fields, in the order of the selection."""
    return {key: row.get(key) for key in category.select}


async def _page(
    client: httpx.AsyncClient, path: str, params: dict[str, Any], *, may_be_absent: bool = False
) -> Any:
    """One page of a list; :class:`NoAccessError` when Paperless refuses the list,
    :class:`api.NotOfferedError` when an older Paperless does not have it."""
    data = await api.list_page(client, path, params, may_be_absent=may_be_absent)
    if data is None:
        raise NoAccessError
    return data


async def _user_id(client: httpx.AsyncClient) -> int:
    """The person's Paperless account id; :class:`AccountUnknownError` when Paperless
    does not tell it."""
    uid = grants_from(await api.get_ui_settings(client)).user_id
    if uid is None:
        raise AccountUnknownError
    return uid


async def count_documents(client: httpx.AsyncClient, uid: int) -> int | None:
    """The number of documents the person owns; None when Paperless does not count."""
    data = await _page(
        client, DOCUMENTS.path, {"owner__id": uid, "page_size": 1, "fields": "id"}
    )
    return _count(data)


async def owned_rows(
    client: httpx.AsyncClient,
    category: Category,
    uid: int,
    *,
    fields: tuple[str, ...],
    limit: int,
    stop: Callable[[], bool] = lambda: False,
) -> tuple[list[dict[str, Any]], bool]:
    """The person's objects of a kind without owner filter: ``(rows, complete)``.

    Pages are asked for by number; a ``next`` URL of the answer is never followed.
    ``complete`` is False when the visible list exceeds :data:`SCAN_LIMIT`, the
    person owns more than ``limit`` or ``stop`` ended the scan.
    """
    wanted = ",".join(dict.fromkeys((*fields, "owner")))
    rows: list[dict[str, Any]] = []
    page = 1
    seen = 0
    while True:
        if stop():
            return rows, False
        data = await _page(
            client,
            category.path,
            {"page": page, "page_size": SCAN_PAGE, "fields": wanted},
            may_be_absent=category.may_be_absent and page == 1,
        )
        total = _count(data)
        if page == 1 and total is not None and total > SCAN_LIMIT:
            return rows, False
        results = _results(data)
        seen += len(results)
        for row in results:
            if _as_id(row.get("owner")) == uid:
                if len(rows) >= limit:
                    return rows, False
                rows.append(row)
        if not results or not data.get("next") or seen >= SCAN_LIMIT:
            return rows, seen < SCAN_LIMIT or not data.get("next")
        page += 1


async def own_notes(
    client: httpx.AsyncClient,
    uid: int,
    *,
    limit: int,
    stop: Callable[[], bool] = lambda: False,
) -> tuple[list[dict[str, Any]], bool]:
    """The notes the person wrote on documents the person can see: ``(notes, complete)``.

    Paperless has no list of notes: documents are read with their notes, the most
    notes first, until the first document without notes.
    """
    notes: list[dict[str, Any]] = []
    page = 1
    scanned = 0
    while True:
        if stop():
            return notes, False
        data = await _page(
            client,
            NOTES.path,
            {
                "page": page,
                "page_size": NOTE_SCAN_PAGE,
                "ordering": "-num_notes,id",
                "fields": "id,notes",
            },
        )
        results = _results(data)
        for document in results:
            listed = document.get("notes")
            if not isinstance(listed, list) or not listed:
                return notes, True
            scanned += 1
            for note in listed:
                if not isinstance(note, dict):
                    continue
                user = note.get("user")
                author = _as_id(user.get("id")) if isinstance(user, dict) else _as_id(user)
                if author != uid:
                    continue
                if len(notes) >= limit:
                    return notes, False
                notes.append({**note, "document": document.get("id")})
            if scanned >= NOTE_SCAN_LIMIT:
                return notes, False
        if not results or not data.get("next"):
            return notes, True
        page += 1


async def summary(
    client: httpx.AsyncClient, clock: Callable[[], float] = time.monotonic
) -> dict[str, Any]:
    deadline = clock() + SUMMARY_DEADLINE
    uid = await _within(deadline, clock, _user_id(client))
    categories: list[dict[str, Any]] = []

    def late() -> bool:
        return clock() >= deadline

    async def count(category: Category) -> int | None:
        try:
            if category is DOCUMENTS:
                documents = await count_documents(client, uid)
                found, complete = documents or 0, documents is not None
            elif category is NOTES:
                notes, complete = await own_notes(client, uid, limit=SCAN_LIMIT, stop=late)
                found = len(notes)
            else:
                rows, complete = await owned_rows(
                    client, category, uid, fields=("id",), limit=SCAN_LIMIT, stop=late
                )
                found = len(rows)
        except NoAccessError:
            logger.info("Personal area: category %s left out (no access)", category.id)
            return None
        except api.NotOfferedError:
            logger.info("Personal area: category %s left out (older Paperless)", category.id)
            return None
        if not complete:
            logger.info("Personal area: category %s left out (count unknown)", category.id)
            return None
        return found

    tasks = [asyncio.create_task(count(category)) for category in CATEGORIES]
    _done, pending = await asyncio.wait(tasks, timeout=max(0.0, deadline - clock()))
    for task in pending:
        task.cancel()
    # Collected, so no exception of a task goes unretrieved; the results are read below.
    await asyncio.gather(*tasks, return_exceptions=True)
    for category, task in zip(CATEGORIES, tasks, strict=True):
        if task in pending:
            logger.info("Personal area: category %s left out (too slow)", category.id)
            continue
        # An account the gate does not admit or an unreachable Paperless answers for
        # the whole summary.
        found = task.result()
        if found is None:
            continue
        categories.append(
            {
                "id": category.id,
                "title": category.title,
                "count": found,
                "data_class": category.data_class,
                "purpose": category.purpose,
                "retention": category.retention,
            }
        )
    return {"contract": CONTRACT, "module": MODULE, "categories": categories}


async def export(
    client: httpx.AsyncClient,
    username: str,
    clock: Callable[[], float] = time.monotonic,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> dict[str, Any]:
    deadline = clock() + EXPORT_DEADLINE
    uid = await _within(deadline, clock, _user_id(client))
    size = 0
    sections: dict[str, dict[str, Any]] = {}
    for category in CATEGORIES:
        section: dict[str, Any] = {"title": category.title, "access": True, "truncated": False}
        try:
            records, total, truncated = await _records(client, category, uid, deadline, clock)
        except NoAccessError:
            section.update(access=False, count=0, records=[])
            sections[category.id] = section
            continue
        except api.NotOfferedError:
            logger.info("Personal area: category %s left out (older Paperless)", category.id)
            continue
        kept = []
        for record in records:
            size += len(json.dumps(record, ensure_ascii=False))
            if size > MAX_EXPORT_BYTES:
                truncated = True
                break
            kept.append(record)
        section.update(
            count=total if total is not None else len(kept),
            records=kept,
            truncated=truncated or (total is not None and total > len(kept)),
        )
        sections[category.id] = section
    return {
        "format": EXPORT_FORMAT,
        "contract": CONTRACT,
        "module": MODULE,
        "generated_at": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "user": {"id": uid, "user_name": username},
        "categories": sections,
    }


async def _within(deadline: float, clock: Callable[[], float], call: Awaitable[Any]) -> Any:
    """One Paperless read, cut off at the deadline."""
    return await asyncio.wait_for(call, timeout=max(0.05, deadline - clock()))


async def _records(
    client: httpx.AsyncClient,
    category: Category,
    uid: int,
    deadline: float,
    clock: Callable[[], float],
) -> tuple[list[dict[str, Any]], int | None, bool]:
    """``(records, total, truncated)`` of one category; ``total`` None when unknown."""

    def late() -> bool:
        return clock() >= deadline

    try:
        if category is DOCUMENTS:
            return await _documents(client, uid, deadline, clock)
        if category is NOTES:
            notes, complete = await _within(
                deadline, clock, own_notes(client, uid, limit=NOTE_LIMIT, stop=late)
            )
            rows = notes
        else:
            rows, complete = await _within(
                deadline,
                clock,
                owned_rows(
                    client, category, uid, fields=category.select, limit=EXPORT_LIMIT, stop=late
                ),
            )
    except TimeoutError:
        return [], None, True
    total = len(rows) if complete else None
    return [_clean(category, r) for r in rows], total, not complete


async def _documents(
    client: httpx.AsyncClient,
    uid: int,
    deadline: float,
    clock: Callable[[], float],
) -> tuple[list[dict[str, Any]], int | None, bool]:
    rows: list[dict[str, Any]] = []
    total: int | None = None
    truncated = False
    page = 1
    while len(rows) < EXPORT_LIMIT:
        if clock() >= deadline:
            truncated = True
            break
        params = {
            "owner__id": uid,
            "page": page,
            "page_size": PAGE,
            "ordering": "id",
            "fields": ",".join(DOCUMENTS.select),
        }
        try:
            data = await _within(deadline, clock, _page(client, DOCUMENTS.path, params))
        except TimeoutError:
            truncated = True
            break
        total = _count(data) if total is None else total
        results = _results(data)
        rows += results[: EXPORT_LIMIT - len(rows)]
        if not results or not data.get("next"):
            break
        page += 1
    return [_clean(DOCUMENTS, r) for r in rows], total, truncated


# ---------------------------------------------------------------------------
# The ASGI app
# ---------------------------------------------------------------------------


def _problem(status: int, code: str, **extra: Any) -> JSONResponse:
    headers = dict(_NO_STORE)
    if status == 401:
        headers["WWW-Authenticate"] = 'Bearer realm="mcp", error="invalid_token"'
    return JSONResponse(
        {"status": status, "code": code, **extra},
        status_code=status,
        headers=headers,
        media_type=PROBLEM,
    )


class PersonalArea:
    """The three routes behind the token check; one audit row per request with a token."""

    def __init__(
        self,
        settings: Settings,
        *,
        audit: AuditTrail,
        gate_secret: GateSecret | None = None,
        validator: OIDCValidator | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._settings = settings
        self._audit = audit
        self._gate_secret = gate_secret
        # Its own validator: the listener runs its own event loop, and the
        # validator's locks belong to the loop that first uses them.
        self._validator = validator or OIDCValidator(
            issuer_url=settings.oidc_issuer_url,
            audience=settings.oidc_audience,
            jwks_cache_ttl=settings.oidc_jwks_cache_ttl,
        )
        self._clock = clock

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
        response = await self.answer(Request(scope, receive))
        await response(scope, receive, send)

    async def answer(self, request: Request) -> Response:
        operation = ROUTES.get(request.url.path)
        if operation is None:
            return _problem(404, "unknown_operation")
        if request.method != "GET":
            return _problem(405, "not_allowed_now")
        header = request.headers.get("authorization", "")
        if not header.lower().startswith("bearer ") or not header[7:].strip():
            return _problem(401, "unauthorized")
        try:
            claims = await self._validator.validate(header[7:].strip())
        except InvalidTokenError as exc:
            logger.info("Personal area refused a token: %s (%s)", exc, operation)
            return _problem(401, "unauthorized")
        except Exception as exc:
            logger.error("Personal area token check failed: %s", exc.__class__.__name__)
            return _problem(500, "internal_error")
        correlation_id = correlation_id_from_headers(list(request.headers.items()))
        data_class = EXPORT_DATA_CLASS if operation == ROUTES[EXPORT_PATH] else "internal"
        started = time.monotonic()

        def record(result: str, code: str | None) -> Awaitable[None]:
            return self._record(
                claims, correlation_id, operation, result, code, data_class, started
            )

        try:
            body = await self._run(operation, claims, correlation_id)
        except RefusedError as refused:
            await record("denied", refused.audit_code)
            return _problem(refused.status, refused.code, **refused.extra)
        except TimeoutError:
            await record("error", "paperless_timeout")
            return _problem(502, "unreachable")
        except AccountUnknownError:
            logger.info("Personal area: Paperless does not tell the account id (%s)", operation)
            await record("error", "paperless_account_unknown")
            return _problem(502, "unreachable")
        except GateSecretError:
            await record("error", "paperless_gate_secret_unavailable")
            return _problem(502, "unreachable")
        except GateRefusedError as exc:
            if exc.kind == "name":
                await record("denied", "paperless_unknown_user")
                return _problem(403, "forbidden")
            await record("error", "paperless_gate_refused")
            return _problem(502, "unreachable")
        except Exception as exc:
            result, code = outcome_of(exc)
            await record(result, code)
            if code == "paperless_unknown_user":
                # The gate admits holders of a role of the archive only.
                return _problem(403, "forbidden")
            if code == "internal":
                logger.error(
                    "Personal area failed: %s (%s)", exc.__class__.__name__, operation
                )
                return _problem(500, "internal_error")
            return _problem(502, "unreachable")
        await record("allowed", None)
        return JSONResponse(body, headers=_NO_STORE)

    async def _run(
        self, operation: str, claims: OIDCClaims, correlation_id: str
    ) -> dict[str, Any]:
        username = claims.preferred_username
        if not username:
            raise RefusedError(403, "forbidden", "missing_preferred_username")
        # A token without a session id comes from client credentials: a service
        # account, never a person.
        if claims.sid is None:
            raise RefusedError(403, "forbidden", "service_account")
        if claims.azp != ME_CLIENT:
            raise RefusedError(403, "forbidden", "client_not_admitted")
        if operation == ROUTES[SETTINGS_PATH]:
            return {"contract": CONTRACT, "module": MODULE, "groups": {}}
        if operation == ROUTES[EXPORT_PATH]:
            self._step_up(claims)
        timeout = (
            SUMMARY_REQUEST_TIMEOUT if operation == ROUTES[SUMMARY_PATH] else EXPORT_REQUEST_TIMEOUT
        )
        async with paperless_client(
            self._settings.paperless_url,
            username,
            remote_user_header=self._settings.paperless_remote_user_header,
            http_timeout=min(timeout, self._settings.paperless_http_timeout),
            gate_secret=self._gate_secret,
            correlation_id=correlation_id,
        ) as client:
            if operation == ROUTES[SUMMARY_PATH]:
                return await summary(client)
            return await export(client, username)

    def _step_up(self, claims: OIDCClaims) -> None:
        """The export holds personal data: a sign-in at most 300 s old (contract 3.6)."""
        auth_time = claims.auth_time
        age = self._clock() - auth_time if auth_time else None
        if age is None or not -CLOCK_LEEWAY <= age <= STEP_UP_MAX_AGE:
            raise RefusedError(403, "step_up_required", "step_up_required", max_age=STEP_UP_MAX_AGE)

    async def _record(
        self,
        claims: OIDCClaims,
        correlation_id: str,
        operation: str,
        result: str,
        error_code: str | None,
        data_class: str,
        started: float,
    ) -> None:
        try:
            row = self._audit.row(
                claims,
                correlation_id=correlation_id,
                operation=operation,
                effect="read",
                result=result,
                error_code=error_code,
                duration_ms=int((time.monotonic() - started) * 1000),
                data_class=data_class,
            )
            await asyncio.shield(self._audit.record(row))
        except Exception as exc:
            logger.error("audit row not written (%s)", type(exc).__name__)


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------


class Certificate:
    """The server certificate of the platform PKI, renewed without a restart.

    Each handshake takes the newest context through the SNI callback, so a renewal
    (a changed ``generation`` file) never touches a context in use.
    """

    def __init__(self, folder: Path | str) -> None:
        self._folder = Path(folder)
        self._lock = threading.Lock()
        self._generation: bytes | None = None
        self._current: ssl.SSLContext | None = None

    @property
    def ready(self) -> bool:
        return all((self._folder / name).is_file() for name in ("tls.crt", "tls.key"))

    def _stamp(self) -> bytes:
        try:
            return (self._folder / "generation").read_bytes()
        except OSError:
            return b""

    def _build(self) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self._folder / "tls.crt", self._folder / "tls.key")
        return context

    def reload(self) -> bool:
        """Load the files again when ``generation`` changed; True when a context is ready."""
        stamp = self._stamp()
        with self._lock:
            if self._current is not None and stamp == self._generation:
                return True
            try:
                context = self._build()
            except (OSError, ssl.SSLError) as exc:
                logger.error("Personal area certificate not loaded: %s", exc.__class__.__name__)
                return self._current is not None
            self._current = context
            self._generation = stamp
            logger.info("Personal area certificate loaded")
            return True

    def context(self) -> ssl.SSLContext:
        """The listener's context: it hands every handshake to the newest one."""
        if not self.reload():
            raise RuntimeError("no certificate")
        base = self._build()

        def newest(sock: ssl.SSLObject, _name: str | None, _ctx: ssl.SSLContext) -> None:
            with self._lock:
                if self._current is not None:
                    sock.context = self._current

        base.sni_callback = newest
        return base


def serve(app: PersonalArea, settings: Settings, stop: threading.Event | None = None) -> None:
    """Run the TLS listener (blocking; in its own thread next to the MCP server)."""
    import uvicorn

    stop = stop or threading.Event()
    certificate = Certificate(settings.me_tls_dir or "")
    while not certificate.ready or not certificate.reload():
        logger.warning("Personal area waits for its certificate in %s", settings.me_tls_dir)
        if stop.wait(30):
            return

    def watch() -> None:
        while not stop.wait(60):
            certificate.reload()

    threading.Thread(target=watch, name="me-tls-watch", daemon=True).start()
    config = uvicorn.Config(
        app,
        host=settings.mcp_host,
        port=settings.me_port,
        ssl_certfile=str(Path(settings.me_tls_dir or "") / "tls.crt"),
        ssl_context_factory=lambda _config, _default: certificate.context(),
        log_level=settings.log_level.lower(),
        access_log=False,
        server_header=False,
        lifespan="off",
    )
    logger.info("Personal area on port %d (TLS)", settings.me_port)
    uvicorn.Server(config).run()
