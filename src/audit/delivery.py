"""Delivery of the audit outbox to the papaia audit service.

``POST <ingest URL>`` over TLS with the client certificate of this source
(``client.crt``, ``client.key`` and the CA ``ca.crt`` in the client folder,
read again for every batch so that a replaced certificate counts at once),
``application/x-ndjson``, at most 500 rows per request, in ``source_seq``
order. The service answers with the rows it stored (or had stored before), as
the leading rows of the batch; anything else counts as no acknowledgement.

A row leaves the outbox only after it was acknowledged: once every row in the
file is, the file is emptied in place under the writers' lock, and the counter
is raised to the last acknowledged row first, so no later row reuses a number
the service holds. Until then acknowledged rows are passed over by their
offset; after a restart they are sent again, and the service acknowledges a
repeat with the position it already has. A failed batch keeps every row and is
retried with exponential backoff (1 s doubling up to 60 s, with jitter). While
the service is unreachable, the server keeps working and the outbox grows.

The delivery holds a lock on the outbox file itself, so two processes never
deliver the same outbox. It logs reason codes and counts only, never a row or
an answer.
"""
from __future__ import annotations

import fcntl
import http.client
import json
import logging
import os
import random
import re
import ssl
import stat
import threading
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

from .outbox import CounterLock, counter_path, positive, read_counter, store_counter

logger = logging.getLogger(__name__)

INGEST_CONTENT_TYPE = "application/x-ndjson"
MAX_BATCH = 500
MAX_ACK_BYTES = 256 * 1024
# Far above any row (16 KiB): a longer line is no row of this server.
_ROW_MAX_BYTES = 64 * 1024
_READ_BYTES = 64 * 1024
_INGEST_CODE = re.compile(r"audit\.[a-z_]{1,40}")
CLIENT_FILES = ("client.crt", "client.key", "ca.crt")

Sender = Callable[[bytes], bytes]


class DeliveryError(Exception):
    """A batch was not acknowledged. ``reason`` is a code; ``detail`` a status or an
    exception name, never a body."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail

    def text(self) -> str:
        return f"{self.reason} ({self.detail})" if self.detail else self.reason


def _no_constant(name: str) -> None:
    raise ValueError(f"non-standard JSON constant {name}")


def parse_ack(raw: bytes, sent: list[int]) -> dict[int, int]:
    """``source_seq`` → ``seq`` of the acknowledged rows: the leading rows of ``sent``,
    in order, with rising ``seq``. Anything else is ``bad_ack``."""
    if len(raw) > MAX_ACK_BYTES:
        raise DeliveryError("bad_ack")
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError):
        raise DeliveryError("bad_ack") from None
    if not isinstance(data, dict) or set(data) != {"acknowledged"}:
        raise DeliveryError("bad_ack")
    entries = data["acknowledged"]
    if not isinstance(entries, list) or len(entries) > len(sent):
        raise DeliveryError("bad_ack")
    acknowledged: dict[int, int] = {}
    last = 0
    for expected, entry in zip(sent, entries, strict=False):
        if not isinstance(entry, dict) or set(entry) != {"source_seq", "seq"}:
            raise DeliveryError("bad_ack")
        source_seq, seq = entry["source_seq"], entry["seq"]
        if not (positive(source_seq) and positive(seq)):
            raise DeliveryError("bad_ack")
        if source_seq != expected or seq <= last:
            raise DeliveryError("bad_ack")
        acknowledged[source_seq] = seq
        last = seq
    return acknowledged


def check_ingest_url(url: str) -> None:
    """Raise ValueError unless ``url`` is ``https://host[:port]/path``."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("the ingest URL must be https://host[:port]/path")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("the ingest URL takes no user, query or fragment")
    _ = parts.port  # raises ValueError for a port out of range


class HttpsIngest:
    """POST of one batch over mutual TLS. Only https; the server certificate must
    chain to ``ca.crt`` of the client folder and carry the host name of the URL."""

    def __init__(self, url: str, client_dir: str | Path, timeout: float = 10.0) -> None:
        check_ingest_url(url)
        parts = urlsplit(url)
        self.host = parts.hostname or ""
        self.port = parts.port or 443
        self.path = parts.path or "/"
        self.client_dir = Path(client_dir)
        self.timeout = timeout

    def context(self) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            context.load_verify_locations(cafile=self.client_dir / "ca.crt")
            context.load_cert_chain(
                certfile=self.client_dir / "client.crt", keyfile=self.client_dir / "client.key"
            )
        except (OSError, ssl.SSLError) as error:
            raise DeliveryError("certificate", type(error).__name__) from None
        return context

    def __call__(self, body: bytes) -> bytes:
        conn = http.client.HTTPSConnection(
            self.host, self.port, context=self.context(), timeout=self.timeout
        )
        try:
            conn.request(
                "POST",
                self.path,
                body=body,
                headers={"Content-Type": INGEST_CONTENT_TYPE, "Accept": "application/json"},
            )
            response = conn.getresponse()
            payload = response.read(MAX_ACK_BYTES + 1)
        except ssl.SSLError as error:
            raise DeliveryError("tls", type(error).__name__) from None
        except (OSError, http.client.HTTPException) as error:
            raise DeliveryError("unreachable", type(error).__name__) from None
        finally:
            conn.close()
        if response.status != 200:
            # The service answers a refusal with its reason code alone.
            code = ""
            try:
                found = json.loads(payload.decode("utf-8")).get("error_code")
                if isinstance(found, str) and _INGEST_CODE.fullmatch(found):
                    code = f" {found}"
            except (UnicodeDecodeError, ValueError, AttributeError):
                pass
            raise DeliveryError("rejected", f"status {response.status}{code}")
        return payload


def _row_seq(line: bytes) -> int | None:
    """The ``source_seq`` of one outbox line, or None when the line is no row."""
    if len(line) > _ROW_MAX_BYTES:
        return None
    try:
        row = json.loads(line.decode("utf-8"), parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError):
        return None
    seq = row.get("source_seq") if isinstance(row, dict) else None
    return seq if positive(seq) else None


class Delivery:
    """Delivers one outbox; :meth:`run` is meant for a thread of its own."""

    def __init__(
        self,
        outbox: str | Path,
        send: Sender,
        *,
        idle: float = 1.0,
        base: float = 1.0,
        cap: float = 60.0,
        rng: random.Random | None = None,
    ) -> None:
        self.outbox = Path(outbox)
        self.seq_path = counter_path(self.outbox)
        self._send = send
        self.idle, self.base, self.cap = idle, base, cap
        self._rng = rng or random.Random()  # jitter only, not a secret
        self._fd: int | None = None
        # Bytes at the start of the outbox the service acknowledged, and the
        # highest source_seq it acknowledged.
        self.offset = 0
        self.acknowledged = 0

    def claim(self) -> bool:
        """Open and lock the outbox for this delivery: False while another holds it."""
        if self._fd is not None:
            return True
        fd = os.open(self.outbox, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("the outbox is not a regular file")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        except BaseException:
            os.close(fd)
            raise
        self._fd, self.offset, self.acknowledged = fd, 0, 0
        return True

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)  # releases the lock
            self._fd = None

    def _pending(self, fd: int) -> tuple[list[tuple[int, bytes, int]], str | None]:
        """Up to MAX_BATCH complete rows after the acknowledged ones, each as
        ``(source_seq, line, offset after it)``, and ``corrupt_row`` when a line that is
        no row stops them. A last line without its newline is still being written."""
        size = os.fstat(fd).st_size
        if size < self.offset:
            # Shortened by someone else: read it from the start, as after a restart.
            self.offset, self.acknowledged = 0, 0
        rows: list[tuple[int, bytes, int]] = []
        last = self.acknowledged
        position = end = self.offset
        buffer = b""
        while len(rows) < MAX_BATCH:
            newline = buffer.find(b"\n")
            if newline < 0:
                if len(buffer) > _ROW_MAX_BYTES:
                    return rows, "corrupt_row"
                if position >= size:
                    break
                chunk = os.pread(fd, min(_READ_BYTES, size - position), position)
                if not chunk:
                    break
                position += len(chunk)
                buffer += chunk
                continue
            line, buffer = buffer[:newline], buffer[newline + 1 :]
            end += newline + 1
            seq = _row_seq(line)
            if seq is None or seq <= last:
                return rows, "corrupt_row"
            rows.append((seq, line, end))
            last = seq
        return rows, None

    def _compact(self, fd: int) -> None:
        """Empty the outbox when every row in it is acknowledged, under the writers' lock."""
        with CounterLock(self.seq_path) as counter:
            if os.fstat(fd).st_size != self.offset:
                return
            if read_counter(counter, self.seq_path) < self.acknowledged:
                store_counter(counter, self.acknowledged)
            os.ftruncate(fd, 0)
            os.fsync(fd)
            self.offset = 0

    def deliver_once(self) -> tuple[int, int, str | None]:
        """Send the oldest batch: (rows sent, rows acknowledged, error or None)."""
        fd = self._fd
        if fd is None:
            raise RuntimeError("claim the outbox first")
        rows, problem = self._pending(fd)
        if not rows:
            if problem is None and self.offset:
                self._compact(fd)
            return 0, 0, problem
        seqs = [seq for seq, _, _ in rows]
        body = b"".join(line + b"\n" for _, line, _ in rows)
        try:
            acknowledged = parse_ack(self._send(body), seqs)
        except DeliveryError as error:
            return len(rows), 0, error.text()
        if not acknowledged:
            return len(rows), 0, "not_acknowledged"
        count = len(acknowledged)
        self.offset = rows[count - 1][2]
        self.acknowledged = max(self.acknowledged, seqs[count - 1])
        self._compact(fd)
        return len(rows), count, problem if count == len(rows) else None

    def delay(self, attempt: int) -> float:
        """Exponential backoff with equal jitter."""
        ceiling = min(self.cap, self.base * 2.0 ** min(attempt, 62))
        return ceiling / 2 + self._rng.random() * ceiling / 2

    def run(self, stop: threading.Event) -> None:
        """Deliver until ``stop`` is set."""
        attempt = 0
        while not stop.is_set():
            sent, error = 0, None
            try:
                if not self.claim():
                    stop.wait(self.idle)  # another process delivers this outbox
                    continue
                sent, _, error = self.deliver_once()
            except Exception as exc:  # the loop outlives a broken outbox
                self.close()
                error = f"outbox_unavailable ({type(exc).__name__})"
            if error:
                kept = "rows held" if error == "corrupt_row" else f"{sent} rows kept"
                logger.warning("audit delivery failed: %s, %s", error, kept)
                wait, attempt = self.delay(attempt), attempt + 1
            else:
                wait, attempt = (0.0 if sent == MAX_BATCH else self.idle), 0
            if wait:
                stop.wait(wait)
        self.close()


def check_client_dir(client_dir: str | Path) -> None:
    """Raise ValueError unless the client folder holds a usable certificate, key and CA."""
    directory = Path(client_dir)
    for name in CLIENT_FILES:
        if not (directory / name).is_file():
            raise ValueError(f"the audit client folder {directory} has no {name}")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.load_verify_locations(cafile=directory / "ca.crt")
        context.load_cert_chain(
            certfile=directory / "client.crt", keyfile=directory / "client.key"
        )
    except (OSError, ssl.SSLError) as error:
        raise ValueError(
            f"the audit client folder {directory} holds no usable certificate "
            f"({type(error).__name__})"
        ) from None
