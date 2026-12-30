"""How large a request may be: an upload up to its documented size, the rest as before.

The MCP library refuses a request body above 4 MiB (:data:`SMALL_REQUEST`), which leaves
some 3 MiB for the file of ``upload_document``. This middleware gives an upload the room
its file needs as Base64 and keeps everything else at that limit. It stands behind
:class:`mcp_app.middleware.OIDCAuthMiddleware`, so the token is checked before the first
byte of a body is read, and looks at a request in this order:

1. **Who and what.** Only a ``POST`` of a caller whom the role check of the tools admits
   may be large. ``Content-Length`` refuses early; a body without one is counted.
2. **A place.** At most :data:`LARGE_AT_ONCE` large requests are held at once, one per
   person: a file of 25 MiB takes up to 270 MiB until Paperless has it. A request waits for
   its place before the large part of its body is read. A body that stalls or takes too
   long gives it back; otherwise it is kept until the tool is done, also when the caller
   hung up meanwhile, and until the session let go of the request (:meth:`_let_go`).
3. **What makes it large.** Only the file of an upload does: ``params.arguments.file_base64``
   of one call of ``upload_document``, in Base64. Everything around it holds no more than a
   small request. Many small JSON values take some thirty times their size in memory, so
   35 MiB of them would take a gigabyte; the library keeps what ``initialize`` brings as
   long as the session, and writes a notification it does not know to the log.

For the last reason a request that calls no tool stays below :data:`NO_TOOL_CALL`.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import AsyncExitStack, asynccontextmanager, contextmanager
from typing import Any

from fastmcp.server.dependencies import get_http_request
from mcp.server.transport_security import (
    DEFAULT_MAX_REQUEST_BODY_SIZE,
    RequestBodyLimitMiddleware,
)
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from auth.models import OIDCClaims

from .middleware import STATE_CLAIMS
from .roles import MESSAGE as ROLE_MESSAGE
from .roles import RoleCheck

logger = logging.getLogger(__name__)

# The library's own limit: that of every request but an upload.
SMALL_REQUEST = DEFAULT_MAX_REQUEST_BODY_SIZE
# What every request may bring that calls no tool: opening a session, a notification.
NO_TOOL_CALL = 256 * 1024
# Large requests held at once, over all callers; one person takes one place.
LARGE_AT_ONCE = 2
# Seconds a request waits for a place, a held body may stall and may take in all.
WAIT_FOR_PLACE = 10.0
BODY_STALL = 15.0
BODY_TOTAL = 120.0
# ... and for the answer of a session to a ping of this server.
PING = 5.0

# Key in scope["state"] of the tool call a large request makes.
STATE_CALL = "large_call"
_SESSION = b"mcp-session-id"

# A JSON string of Base64 characters only, long enough to matter.
_TEXT = re.compile(rb'"[A-Za-z0-9+/=]{65536,}+"')
_UPLOAD = "upload_document"
_FILE = "file_base64"


class LibraryLimitError(RuntimeError):
    """The MCP library does not limit a request the way this server knows."""


class _RefusedError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class _Call:
    """The tool call of one large request."""

    def __init__(self) -> None:
        self.done = asyncio.Event()
        self.done.set()


@contextmanager
def tool_call() -> Iterator[None]:
    """Around every tool call, so that a large request keeps its place meanwhile."""
    try:
        call = getattr(get_http_request().state, STATE_CALL, None)
    except RuntimeError:  # no HTTP request
        call = None
    if not isinstance(call, _Call):
        yield
        return
    call.done.clear()
    try:
        yield
    finally:
        call.done.set()


def encoded_size(size: int) -> int:
    """The length of ``size`` bytes as Base64."""
    return (size + 2) // 3 * 4


def in_words(size: int) -> str:
    """``26214400 bytes (25 MiB)``."""
    return f"{size} bytes ({size / 1024 / 1024:.4g} MiB)"


def too_large(max_upload: int) -> str:
    return f"file_too_large: upload_document takes a file of at most {in_words(max_upload)}"


class Places:
    """The places for large requests, one per person."""

    def __init__(self, total: int) -> None:
        self._total = total
        self._taken: set[str] = set()
        self._changed = asyncio.Condition()

    @asynccontextmanager
    async def place(self, person: str) -> AsyncIterator[None]:
        try:
            async with asyncio.timeout(WAIT_FOR_PLACE), self._changed:
                await self._changed.wait_for(
                    lambda: len(self._taken) < self._total and person not in self._taken
                )
                self._taken.add(person)
        except TimeoutError:
            raise _RefusedError(
                503, "busy: other large uploads are running and nothing was run; try again"
            ) from None
        try:
            yield
        finally:
            self._taken.discard(person)
            await asyncio.shield(self._wake())

    async def _wake(self) -> None:
        async with self._changed:
            self._changed.notify_all()


class RequestLimitMiddleware:
    def __init__(self, app: ASGIApp, *, max_upload: int, roles: RoleCheck) -> None:
        self.app = app
        self._max_upload = max_upload
        self._large = encoded_size(max_upload) + SMALL_REQUEST
        self._roles = roles
        self._places = Places(LARGE_AT_ONCE)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        claims = scope.get("state", {}).get(STATE_CLAIMS) if scope["type"] == "http" else None
        if not isinstance(claims, OIDCClaims):
            # Not a request with a verified token: the open health routes.
            await self.app(scope, receive, send)
            return
        # The place is given back after the answer, when nothing of the body is left.
        async with AsyncExitStack() as held:
            try:
                body = await self._read(scope, receive, claims, held)
            except _RefusedError as exc:
                logger.info("Request refused: %s", str(exc).split(":", 1)[0])
                await _refuse(send, exc)
                return
            if body is None:
                return
            heavy = len(body) > NO_TOOL_CALL
            pending = [body]
            del body
            call = _Call()
            session = _header(scope, _SESSION)

            async def replay() -> Message:
                if pending:
                    return {"type": "http.request", "body": pending.pop(), "more_body": False}
                return await receive()

            async def answer(message: Message) -> None:
                nonlocal session
                if message["type"] == "http.response.start":
                    # A request that opens a session learns its id here.
                    session = dict(message.get("headers", [])).get(_SESSION, session)
                await send(message)

            if not heavy:
                await self.app(scope, replay, send)
                return
            scope["state"][STATE_CALL] = call
            try:
                await self.app(scope, replay, answer)
            finally:
                if session is not None:
                    await self._let_go(scope, session)
                await call.done.wait()

    async def _let_go(self, scope: Scope, session: bytes) -> None:
        """Make the session forget the request it answered last.

        An idle session of the library keeps its last request, for an upload the body and
        the file as text, some 70 MiB, for up to 30 minutes, and a caller may open many
        sessions. A ping takes its place. It also comes after the request in the
        session's order: once it is answered, the tool call of the request has begun or
        never will.
        """
        headers = [
            (name, value)
            for name, value in scope["headers"]
            if name not in (_SESSION, b"content-length", b"transfer-encoding")
        ]
        state = {k: v for k, v in scope["state"].items() if k != STATE_CALL}
        ping = {"jsonrpc": "2.0", "id": f"limit-{uuid.uuid4()}", "method": "ping"}
        parts = [json.dumps(ping).encode()]

        async def receive() -> Message:
            if parts:
                return {"type": "http.request", "body": parts.pop(), "more_body": False}
            # A caller that waits for its answer.
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

        async def send(_message: Message) -> None:
            return

        own = {**scope, "headers": [*headers, (_SESSION, session)], "state": state}
        try:
            async with asyncio.timeout(PING):
                await self.app(own, receive, send)
        except TimeoutError:
            logger.warning("a session did not answer the ping after a call")

    async def _read(
        self, scope: Scope, receive: Receive, claims: OIDCClaims, held: AsyncExitStack[bool | None]
    ) -> bytes | None:
        """The whole body, or None when the caller hung up."""
        declared = _content_length(scope)
        started: float | None = None

        async def make_room(size: int) -> None:
            nonlocal started
            if scope["method"] != "POST":
                raise _RefusedError(413, f"request_too_large: at most {in_words(SMALL_REQUEST)}")
            if not self._roles.admits(claims):
                raise _RefusedError(403, ROLE_MESSAGE)
            if size > self._large:
                raise _RefusedError(413, too_large(self._max_upload))
            if started is None:
                await held.enter_async_context(self._places.place(claims.sub))
                started = time.monotonic()

        if declared > SMALL_REQUEST:
            await make_room(declared)
        parts: list[bytes] = []
        size = 0
        while True:
            message = await _next(receive, started)
            if message["type"] != "http.request":
                return None
            part = message.get("body", b"")
            size += len(part)
            if size > SMALL_REQUEST:
                await make_room(size)
            parts.append(part)
            if not message.get("more_body", False):
                break
        body = b"".join(parts)
        if size > SMALL_REQUEST:
            if not _is_upload(body):
                raise _RefusedError(
                    413,
                    f"request_too_large: only the file of {_UPLOAD} may be larger than "
                    f"{in_words(SMALL_REQUEST)}",
                )
        elif size > NO_TOOL_CALL and _called_tool(body) is None:
            raise _RefusedError(
                413,
                "request_too_large: only a tool call may be larger than "
                f"{NO_TOOL_CALL} bytes ({NO_TOOL_CALL // 1024} KiB)",
            )
        return body


async def _next(receive: Receive, started: float | None) -> Message:
    """The next part; within the time limits once the request holds a place."""
    if started is None:
        return await receive()
    left = started + BODY_TOTAL - time.monotonic()
    try:
        return await asyncio.wait_for(receive(), max(0.0, min(BODY_STALL, left)))
    except TimeoutError:
        raise _RefusedError(408, "timeout: the body of the request came too slowly") from None


def _header(scope: Scope, wanted: bytes) -> bytes | None:
    for name, value in scope["headers"]:
        if name.lower() == wanted:
            return bytes(value)
    return None


def _content_length(scope: Scope) -> int:
    value = _header(scope, b"content-length")
    return int(value) if value is not None and value.isdigit() else 0


def _called_tool(body: bytes) -> dict[str, Any] | None:
    """The ``params`` of one JSON-RPC request that calls a tool, None for anything else.

    It has to be a request to the library as well: with an id that is none, or without
    one, the library takes it for a notification, and with ``error`` or ``result`` beside
    the call for an answer.
    """
    try:
        message = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if (
        isinstance(message, dict)
        and message.keys() <= {"jsonrpc", "id", "method", "params"}
        and message.get("jsonrpc") == "2.0"
        and type(message.get("id")) in (int, str)
        and message.get("method") == "tools/call"
        and isinstance(message.get("params"), dict)
    ):
        params: dict[str, Any] = message["params"]
        return params
    return None


def _is_upload(body: bytes) -> bool:
    """Whether the longest Base64 text of ``body`` is the file of an upload, and the rest
    no larger than a small request.

    A mark takes the place of that text and the rest is read as JSON, so nothing large is
    ever parsed here. Some writers send ``/`` as ``\\/``; both are read alike, which
    changes no quotation mark and so not where a text begins or ends.
    """
    plain = body.replace(b"\\/", b"/") if b"\\/" in body else body
    found = max(_TEXT.finditer(plain), key=lambda m: m.end() - m.start(), default=None)
    if found is None or len(plain) - (found.end() - found.start()) > SMALL_REQUEST:
        return False
    mark = uuid.uuid4().hex
    rest = b"".join((plain[: found.start()], b'"', mark.encode(), b'"', plain[found.end() :]))
    params = _called_tool(rest)
    if params is None or params.get("name") != _UPLOAD:
        return False
    arguments = params.get("arguments")
    return isinstance(arguments, dict) and arguments.get(_FILE) == mark


async def _refuse(send: Send, refused: _RefusedError) -> None:
    """The form in which the library refuses a request: a JSON-RPC error."""
    error = {"code": -32600, "message": str(refused)}
    body = json.dumps({"jsonrpc": "2.0", "id": "server-error", "error": error}).encode()
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if refused.status == 503:
        headers.append((b"retry-after", b"5"))
    await send({"type": "http.response.start", "status": refused.status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def raise_library_limit(app: Starlette, path: str, max_upload: int) -> None:
    """Let the library take what :class:`RequestLimitMiddleware` let pass.

    FastMCP builds the library's session manager when the app starts and passes no limit
    on, so it is set there. A library that limits in another way stops the start: a
    server that silently refuses its uploads is what this module mends.
    """
    for route in app.routes:
        if isinstance(route, Route) and route.path == path:
            manager = getattr(route.endpoint, "session_manager", None)
            limiter = getattr(manager, "asgi_app", None)
            if isinstance(limiter, RequestBodyLimitMiddleware):
                limiter.max_body_size = encoded_size(max_upload) + SMALL_REQUEST
                return
    raise LibraryLimitError(
        "the request limit of the installed mcp and fastmcp cannot be set; "
        "upload_document would fail above 3 MiB"
    )
