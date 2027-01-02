"""The server's ``papaia.audit/1`` rows: one per tool call.

A write of the preference sync (``mcp_app.prefs``) is a row of its own, the
operation ``apply_preferences``.

Every call of an operation of ``paperless.documents`` writes exactly one row
with ``role: server`` and ``event: operation``: ``allowed`` when Paperless
answered, ``denied`` when the request was refused as given (invalid input, no
right, unknown account, any other 4xx answer of Paperless) and ``error`` when
the call failed (Paperless unreachable or 5xx, gate secret unusable, a
cancelled call). A row carries identifiers only: never a token, a title, a
note, a search text, a file name or document content.

Each row goes two ways:

- **standard error**, as one JSON line (``AUDIT_STDERR``, on by default), so the
  container log holds every row even without delivery;
- **the platform's audit ingest**, when ``AUDIT_URL`` is set: through the kit's
  ``FileAuditWriter``, an outbox in a SQLite file of its own, and its delivery
  loop, which sends the rows over mutual TLS with the source's client
  certificate and deletes a row only after the ingest acknowledged it. A row the
  ingest refuses for good is set aside and a marker without its content is sent
  in its place.

An audit failure is logged and never replaces the answer of the call. The
writer validates every row against the kit's schema first; an invalid row is
dropped with a log line that names the rule, never a value.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, TextIO

from papaia_kit.audit import AUDIT_FORMAT, AuditEventError, validate_event
from papaia_kit.audit.transport import HttpsIngestTransport
from papaia_kit.audit.writer import FileAuditWriter

from auth.models import OIDCClaims
from config import Settings

logger = logging.getLogger(__name__)

# The patterns papaia.audit/1 gives a subject and a client id.
_SUBJECT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:@|+-")
_CLIENT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-")
UNKNOWN_AZP = "unknown"


class Outbox(Protocol):
    """What the trail needs of the kit's ``FileAuditWriter``."""

    def record(self, event: Mapping[str, Any]) -> int: ...

    def run(self, stop: threading.Event) -> None: ...


def timestamp(now: float | None = None) -> str:
    """UTC time with milliseconds, the form papaia.audit/1 requires."""
    moment = datetime.fromtimestamp(time.time() if now is None else now, UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _subject(sub: str) -> str:
    """``sub`` as the format holds it; anything else becomes a pseudonym."""
    if 0 < len(sub) <= 255 and sub[0].isascii() and sub[0].isalnum() and set(sub) <= _SUBJECT_CHARS:
        return sub
    return "sha256:" + hashlib.sha256(sub.encode("utf-8")).hexdigest()


def _client(value: str | None) -> str | None:
    if (
        value
        and len(value) <= 128
        and value[0].isascii()
        and value[0].isalnum()
        and set(value) <= _CLIENT_CHARS
    ):
        return value
    return None


def identity_fields(claims: OIDCClaims, now: float) -> dict[str, Any]:
    """Identity and token time part of the row; the token itself never appears.

    A token with a session id (``sid``) is a person's; one without comes from
    client credentials and is a service account's, named by its ``azp``.
    """
    azp = _client(claims.azp) or UNKNOWN_AZP
    person = claims.sid is not None
    remaining = max(0, claims.exp - int(now)) if claims.exp is not None else None
    return {
        "role": "server",
        "sub": _subject(claims.sub),
        "identity_kind": "person" if person else "service",
        "service_account": None if person else azp,
        "azp": azp,
        "aud": _client(claims.aud),
        "token_iat": claims.iat,
        "token_auth_time": claims.auth_time,
        "token_remaining_s": remaining,
    }


class AuditTrail:
    """Builds, checks and writes the rows of this server."""

    def __init__(
        self,
        *,
        writer: str,
        catalog_id: str,
        stderr: bool = True,
        outbox: Outbox | None = None,
        stream: TextIO | None = None,
    ) -> None:
        self.writer = writer
        self.catalog_id = catalog_id
        self._stderr = stderr
        self._stream = stream
        self.outbox = outbox
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @classmethod
    def from_settings(cls, settings: Settings, catalog_id: str) -> AuditTrail:
        """The trail of the settings; refuses to start with an unusable outbox or certificate."""
        outbox: Outbox | None = None
        if settings.audit_url is not None:
            transport = HttpsIngestTransport(
                cert_file=str(settings.audit_cert_file),
                key_file=str(settings.audit_key_file),
                ca_file=str(settings.audit_ca_file),
                url=settings.audit_url,
            )
            # With the source's name (the part of the writer before "/") the kit sets a
            # row the ingest refuses for good aside and sends a marker in its place,
            # so it never holds back the later rows.
            outbox = FileAuditWriter(
                Path(settings.audit_outbox_file),
                transport,
                source=settings.audit_writer.split("/", 1)[0],
            )
            logger.info("audit rows are delivered to the audit ingest through the outbox")
        elif not settings.audit_stderr:
            logger.warning("audit rows are neither delivered nor written to standard error")
        return cls(
            writer=settings.audit_writer,
            catalog_id=catalog_id,
            stderr=settings.audit_stderr,
            outbox=outbox,
        )

    # -- rows ----------------------------------------------------------------

    def row(
        self,
        claims: OIDCClaims,
        *,
        correlation_id: str,
        operation: str,
        effect: str,
        result: str,
        error_code: str | None = None,
        object_ref: Mapping[str, str] | None = None,
        duration_ms: int | None = None,
        data_class: str | None = None,
        now: float | None = None,
        objects: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        moment = time.time() if now is None else now
        row: dict[str, Any] = {
            "format": AUDIT_FORMAT,
            "time": timestamp(moment),
            "correlation_id": correlation_id,
            "writer": self.writer,
            "result": result,
            "event": "operation",
            **identity_fields(claims, moment),
            "catalog_id": self.catalog_id,
            "operation": operation,
            "effect": effect,
        }
        if error_code is not None:
            row["error_code"] = error_code
        if object_ref is not None:
            row["object_ref"] = dict(object_ref)
        if data_class is not None:
            row["data_class"] = data_class
        detail: dict[str, Any] = {}
        if duration_ms is not None:
            detail["duration_ms"] = max(0, duration_ms)
        if objects:
            # Names of what was written, never a value.
            detail["objects"] = list(objects)
        if detail:
            row["detail"] = detail
        return row

    async def record(self, row: Mapping[str, Any]) -> None:
        """Write ``row``; a failure is logged and never raised."""
        try:
            # As the writer will submit it: source_seq is assigned in the outbox.
            validate_event({**row, "source_seq": 1})
        except AuditEventError as exc:
            # The kit's message names the rule and the path, never a value.
            logger.error("audit row dropped, it breaks papaia.audit/1: %s", exc)
            return
        if self._stderr:
            self._write_line(row)
        if self.outbox is not None:
            try:
                await asyncio.shield(asyncio.to_thread(self.outbox.record, row))
            except Exception as exc:
                logger.error("audit row not stored in the outbox (%s)", type(exc).__name__)

    def _write_line(self, row: Mapping[str, Any]) -> None:
        line = json.dumps(dict(row), sort_keys=True, separators=(",", ":"))
        stream = self._stream or sys.stderr
        try:
            with self._lock:
                stream.write(line + "\n")
                stream.flush()
        except Exception as exc:  # a closed stream must not fail the call
            logger.error("audit row not written to standard error (%s)", type(exc).__name__)

    # -- delivery ------------------------------------------------------------

    def start(self) -> None:
        """Start the one delivery loop of the outbox, in a thread of its own."""
        if self.outbox is None or self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self.outbox.run, args=(self._stop,), name="audit-delivery", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Stop the delivery loop; rows not yet acknowledged stay in the outbox."""
        thread = self._thread
        if thread is None:
            return
        self._stop.set()
        thread.join(timeout)
        self._thread = None
