"""The audit row of a tool call, built from the request and handed to the sink.

One row per call of an operation with effect ``write``, ``send`` or ``delete``
(:attr:`mcp_app.operations.Operation.audited`): ``result`` ``allowed`` when the
call succeeded, ``denied`` when this server or Paperless refused it (invalid
input, no right, not found, a running retention period, another 4xx answer of
Paperless), ``error`` when it failed (Paperless unreachable, a timeout, a 408,
429 or 5xx answer, the gate secret unusable, the call cancelled). The row
names the acting identity by the token's ``sub`` (an opaque id of the identity
provider, never the user name), the operation, the id of the object acted on
and an error code; never a title, a note, a search text, document content or
the token.

Before the call, the sink is checked: an unusable outbox refuses the call with
``audit_unavailable``, so nothing changes while rows cannot be kept. A row that
still fails after the call (a disk that fills up between the check and the
write) is logged as an error by its reason; the answer of the call stands,
because a caller seeing an error would repeat a change that was made.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from typing import Any

import anyio.to_thread
import httpx
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_request
from fastmcp.tools import ToolResult

from audit.outbox import OutboxError
from audit.rows import (
    AUDIT_FORMAT,
    TOKEN_SHAPED,
    InvalidRowError,
    accept_correlation_id,
    event_time,
    new_correlation_id,
)
from audit.sink import AuditSink
from auth.models import OIDCClaims
from config import Settings
from paperless.client import CORRELATION_HEADER

from .middleware import STATE_CLAIMS
from .operations import CATALOG_ID, Operation

logger = logging.getLogger(__name__)

STATE_CORRELATION = "correlation_id"
AUDIT_UNAVAILABLE = (
    "audit_unavailable: this server cannot record the audit row of this call, "
    "so it does not make the change"
)
# Refusals by this server or by Paperless; every other ToolError is an error.
DENIED_CODES = frozenset(
    {
        "invalid_input",
        "forbidden",
        "not_found",
        "paperless_unknown_user",
        "unknown_tags",
        "retention_active",
        "retention_invalid",
        "retention_unverifiable",
        "refused",
    }
)
UNKNOWN_PARTY = "unknown"

_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_SUBJECT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@|+-]{0,254}")
_CLIENT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_OBJECT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,255}")


def correlation_id(generate: bool) -> str | None:
    """The correlation id of the current request.

    The caller's ``X-Papaia-Correlation-Id`` when the format accepts it (sent
    once, or repeated with the same value); otherwise a new UUIDv7 when
    ``generate`` is set, else None. Kept for the request, so Paperless and the
    audit row carry the same id.
    """
    request = get_http_request()
    cached = getattr(request.state, STATE_CORRELATION, None)
    if isinstance(cached, str):
        return cached
    values = set(request.headers.getlist(CORRELATION_HEADER))
    value = accept_correlation_id(values.pop()) if len(values) == 1 else None
    if value is None and generate:
        value = new_correlation_id()
    if value is not None:
        setattr(request.state, STATE_CORRELATION, value)
    return value


def _fits(pattern: re.Pattern[str], value: Any) -> bool:
    return (
        isinstance(value, str)
        and pattern.fullmatch(value) is not None
        and TOKEN_SHAPED.search(value) is None
    )


def _positive(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _reason(exc: Exception) -> str:
    """What a log line may tell of a failure: the outbox and its reason, the rules a row
    broke, otherwise the exception class only (its text could carry row values)."""
    if isinstance(exc, OutboxError | InvalidRowError):
        return str(exc)
    return type(exc).__name__


def subject(sub: str) -> str:
    """The token's ``sub``, or a SHA-256 pseudonym of it when the format cannot hold it."""
    if _fits(_SUBJECT, sub):
        return sub
    return "sha256:" + hashlib.sha256(sub.encode("utf-8")).hexdigest()


def outcome(error: BaseException | None) -> tuple[str, str | None]:
    """``(result, error_code)`` of a call."""
    if error is None:
        return "allowed", None
    if isinstance(error, asyncio.CancelledError):
        # The caller went away; whether Paperless made the change is unknown.
        return "error", "cancelled"
    if isinstance(error, ToolError):
        head = str(error).split(":", 1)[0].strip()
        code = head if _CODE.fullmatch(head) else "refused"
        return ("denied" if code in DENIED_CODES else "error"), code
    if isinstance(error, httpx.HTTPStatusError):
        status = error.response.status_code
        # Paperless refused the request as given (400, 409, 413, ...): denied, as a
        # refusal by this server. A timeout (408), a rate limit (429) and every
        # other status are failures, not decisions on the request.
        verdict = "denied" if 400 <= status < 500 and status not in (408, 429) else "error"
        return verdict, f"paperless_status_{status}"
    if isinstance(error, httpx.TimeoutException):
        return "error", "paperless_timeout"
    if isinstance(error, httpx.TransportError):
        return "error", "paperless_unreachable"
    return "error", "internal_error"


def object_ref(
    operation: Operation, arguments: dict[str, Any], result: ToolResult | None
) -> dict[str, str] | None:
    """``{type, id}`` of the object acted on: the id from the arguments, or for a create
    the id Paperless answered (the consumption task for an upload)."""
    resource = operation.resource
    if resource is None:
        return None
    kind, value = resource.type, None
    if resource.id_field is not None:
        found = arguments.get(resource.id_field)
        value = str(found) if _positive(found) else None
    elif result is not None and isinstance(result.structured_content, dict):
        content = result.structured_content
        if _positive(content.get("id")):
            value = str(content["id"])
        elif isinstance(content.get("task_id"), str):
            kind, value = "task", content["task_id"]
    if value is None or not _fits(_OBJECT_ID, value):
        return None
    return {"type": kind, "id": value}


class AuditTrail:
    """The :class:`mcp_app.operations.CallRecorder` of this server."""

    def __init__(self, sink: AuditSink, settings: Settings) -> None:
        self.sink = sink
        self.writer = settings.audit_source
        audience = settings.oidc_audience
        self.audience = audience if _fits(_CLIENT_ID, audience) else None

    async def ready(self) -> None:
        """Refuse the call before it changes anything when the sink cannot take a row."""
        try:
            await anyio.to_thread.run_sync(self.sink.check)
        except Exception as exc:
            logger.error(
                "Audit outbox unusable (%s); write and delete calls are refused", _reason(exc)
            )
            raise ToolError(AUDIT_UNAVAILABLE) from None

    async def record(
        self,
        operation: Operation,
        arguments: dict[str, Any],
        result: ToolResult | None,
        error: BaseException | None,
    ) -> None:
        claims = getattr(get_http_request().state, STATE_CLAIMS, None)
        if not isinstance(claims, OIDCClaims):
            # The middleware admits no call without claims; nothing to name.
            logger.error("Audit row of %s not recorded: no identity", operation.name)
            return
        # The call has run: a failure here is logged and never replaces the
        # call's own answer or exception (a caller would repeat a change that
        # was made). ready() refused the call already if the sink was unusable.
        try:
            row = self.row(claims, operation, arguments, result, error)
            await anyio.to_thread.run_sync(self.sink.record, row)
        except Exception as exc:
            logger.error("Audit row of %s not recorded: %s", operation.name, _reason(exc))

    def row(
        self,
        claims: OIDCClaims,
        operation: Operation,
        arguments: dict[str, Any],
        result: ToolResult | None,
        error: BaseException | None,
    ) -> dict[str, Any]:
        """The submission without ``source_seq``, which the sink assigns."""
        azp = claims.azp
        if azp is None or not _fits(_CLIENT_ID, azp):
            azp = UNKNOWN_PARTY
        # A person signs in with a session (sid); a service account has none.
        service = not claims.session
        remaining = None
        if claims.exp is not None and claims.checked_at is not None:
            remaining = max(0, claims.exp - claims.checked_at)
        verdict, code = outcome(error)
        return {
            "format": AUDIT_FORMAT,
            "time": event_time(),
            "correlation_id": correlation_id(generate=True),
            "writer": self.writer,
            "role": "server",
            "sub": subject(claims.sub),
            "identity_kind": "service" if service else "person",
            "service_account": azp if service else None,
            "azp": azp,
            "aud": self.audience,
            "catalog_id": CATALOG_ID,
            "operation": operation.name,
            "effect": operation.effect,
            "object_ref": object_ref(operation, arguments, result),
            "data_class": operation.data_class_max,
            "result": verdict,
            "error_code": code,
            "event": "operation",
            "token_iat": claims.iat,
            "token_auth_time": claims.auth_time,
            "token_remaining_s": remaining,
        }
