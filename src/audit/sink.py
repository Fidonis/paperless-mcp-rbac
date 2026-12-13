"""Where audit rows go: ``AUDIT_SINK`` is ``off`` (default), ``stdout``, ``file`` or
``papaia``.

- ``stdout``: one JSON line per row on standard output, numbered per process.
  The server logs to standard error, so standard output carries rows only.
- ``file``: the outbox file ``AUDIT_OUTBOX`` (JSON lines, gapless ``source_seq``
  across restarts), for a log shipper or later delivery. Nothing removes rows
  from it; move it away only while the server is stopped (the counter next to
  it keeps the numbering), never truncate or rotate it while the server runs.
- ``papaia``: the same outbox, delivered to the papaia audit service at
  ``AUDIT_INGEST_URL`` with the client certificate in ``AUDIT_CLIENT_DIR``.

A configured sink that cannot work stops the server at start. A client
certificate that is missing or unusable does not: the rows wait in the outbox
until it is there.
"""
from __future__ import annotations

import json
import logging
import sys
import threading
from typing import Any, Protocol, TextIO

from config import Settings

from .delivery import Delivery, HttpsIngest, check_client_dir, check_ingest_url
from .outbox import Outbox, OutboxError
from .rows import validate_submission

logger = logging.getLogger(__name__)

DELIVERY_THREAD = "audit-delivery"


class AuditConfigError(Exception):
    """A configured audit sink cannot work; the message names the setting and the cause."""


class AuditSink(Protocol):
    def check(self) -> None:
        """Raise :class:`OutboxError` when a row could not be recorded now."""

    def record(self, row: dict[str, Any]) -> int:
        """Validate ``row``, give it the next ``source_seq`` and keep it; return that number."""

    def start(self) -> None: ...

    def stop(self) -> None: ...


def _checked(row: dict[str, Any]) -> dict[str, Any]:
    # Validated with a stand-in number: the real one is only known under the
    # outbox lock, and any counter value fits the schema.
    validate_submission({**row, "source_seq": 1})
    return row


class StdoutSink:
    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream
        self._lock = threading.Lock()
        self._seq = 0

    def check(self) -> None:
        return None

    def record(self, row: dict[str, Any]) -> int:
        _checked(row)
        with self._lock:
            self._seq += 1
            line = json.dumps({**row, "source_seq": self._seq}, separators=(",", ":"))
            stream = self._stream or sys.stdout
            stream.write(line + "\n")
            stream.flush()
            return self._seq

    def start(self) -> None:
        return None

    def stop(self) -> None:
        return None


class FileSink:
    def __init__(self, outbox: Outbox) -> None:
        self.outbox = outbox

    def check(self) -> None:
        self.outbox.prepare()

    def record(self, row: dict[str, Any]) -> int:
        return self.outbox.append(_checked(row))

    def start(self) -> None:
        return None

    def stop(self) -> None:
        return None


class PapaiaSink(FileSink):
    """The outbox plus a thread that delivers it while the server runs."""

    def __init__(self, outbox: Outbox, delivery: Delivery) -> None:
        super().__init__(outbox)
        self.delivery = delivery
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self.delivery.run, args=(self._stop,), name=DELIVERY_THREAD, daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=15)
            self._thread = None


def build_sink(settings: Settings) -> AuditSink | None:
    """The sink ``settings`` configure, checked; None when auditing is off."""
    kind = settings.audit_sink
    if kind == "off":
        return None
    if kind == "stdout":
        return StdoutSink()
    if not settings.audit_outbox:
        raise AuditConfigError(f"AUDIT_SINK={kind} needs AUDIT_OUTBOX")
    outbox = Outbox(settings.audit_outbox)
    try:
        outbox.prepare()
    except OutboxError as exc:
        raise AuditConfigError(f"AUDIT_OUTBOX: {exc}") from None
    if kind == "file":
        return FileSink(outbox)
    if not settings.audit_ingest_url:
        raise AuditConfigError("AUDIT_SINK=papaia needs AUDIT_INGEST_URL")
    try:
        check_ingest_url(settings.audit_ingest_url)
    except ValueError as exc:
        raise AuditConfigError(f"AUDIT_INGEST_URL: {exc}") from None
    try:
        check_client_dir(settings.audit_client_dir)
    except ValueError as exc:
        # Not a reason to stop: the rows are kept in the outbox, and the delivery
        # reads the certificate again for every batch, so they go once the
        # platform has handed it over (it copies the folder at every start).
        logger.warning("AUDIT_CLIENT_DIR: %s; audit rows wait in the outbox", exc)
    send = HttpsIngest(settings.audit_ingest_url, settings.audit_client_dir)
    return PapaiaSink(outbox, Delivery(outbox.path, send))
