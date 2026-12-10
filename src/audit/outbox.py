"""The audit outbox: a JSON-lines file of rows, numbered without gaps.

Every row gets the next ``source_seq``. The counter lives in a file of its own
next to the outbox (``<outbox>.seq`` for ``<outbox>.jsonl``), so it outlives
an outbox that was delivered and emptied. Numbering and appending happen under
an exclusive ``flock`` on the counter file, so concurrent calls in any number
of threads or processes never reuse or skip a number, and the rows stand in
the file in ``source_seq`` order. Each row and the counter are written with
``fsync`` before the call returns, so a restart loses nothing that was
recorded.

The directory is created with mode 0700, both files with mode 0600; neither
may be a symbolic link or anything but a regular file.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import stat
from pathlib import Path
from typing import Any

# The tail read to find the last row; far above any row (16 KiB).
_TAIL_BYTES = 64 * 1024
_COUNTER_BYTES = 32
_OPEN = os.O_NOFOLLOW | os.O_CLOEXEC


class OutboxError(Exception):
    """The outbox cannot take a row; ``reason`` is a code, never a row."""

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"audit outbox {path} is {reason}")
        self.path = path
        self.reason = reason


def counter_path(outbox: Path) -> Path:
    return outbox.with_suffix(".seq")


def positive(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


class Outbox:
    """Appends rows to ``path`` with the next ``source_seq``."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.seq_path = counter_path(self.path)

    def prepare(self) -> None:
        """Create the directory and both files when missing and check them.

        Raises :class:`OutboxError` when the outbox cannot take rows.
        """
        if self.path.suffix == ".seq":
            raise OutboxError(self.path, "named like its counter (.seq)")
        directory = self.path.parent
        try:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError:
            raise OutboxError(self.path, "in a directory that cannot be created") from None
        for path in (self.path, self.seq_path):
            try:
                fd = os.open(path, os.O_RDWR | os.O_CREAT | _OPEN, 0o600)
            except OSError:
                raise OutboxError(path, "not a writable regular file") from None
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OutboxError(path, "not a regular file")
            finally:
                os.close(fd)
        with self._locked() as counter:
            self._next_seq(counter)

    def append(self, row: dict[str, Any]) -> int:
        """Write ``row`` with the next ``source_seq`` and return that number."""
        with self._locked() as counter:
            seq = self._next_seq(counter)
            line = json.dumps(
                {**row, "source_seq": seq}, ensure_ascii=False, separators=(",", ":")
            )
            try:
                out = os.open(self.path, os.O_WRONLY | os.O_APPEND | _OPEN)
            except OSError:
                raise OutboxError(self.path, "not writable") from None
            try:
                size = os.fstat(out).st_size
                try:
                    _write_all(out, (line + "\n").encode("utf-8"))
                    os.fsync(out)
                except OSError:
                    # Every writer holds the lock, so the bytes after ``size`` are
                    # this row's: cut them off rather than leave a broken line.
                    _truncate_quietly(out, size)
                    raise OutboxError(self.path, "not writable") from None
            finally:
                os.close(out)
            store_counter(counter, seq)
            return seq

    def _locked(self) -> CounterLock:
        return CounterLock(self.seq_path)

    def _next_seq(self, counter: int) -> int:
        stored = read_counter(counter, self.seq_path)
        return max(stored, self._last_seq()) + 1

    def _last_seq(self) -> int:
        """The ``source_seq`` of the last row in the file, 0 for an empty file."""
        try:
            fd = os.open(self.path, os.O_RDONLY | _OPEN)
        except OSError:
            raise OutboxError(self.path, "not readable") from None
        try:
            size = os.fstat(fd).st_size
            start = max(0, size - _TAIL_BYTES)
            tail = os.pread(fd, size - start, start)
        finally:
            os.close(fd)
        if not tail:
            return 0
        if not tail.endswith(b"\n"):
            # A row cut short (a crash while writing); appending would merge the
            # next row into it. The operator repairs the file.
            raise OutboxError(self.path, "ending in an incomplete row")
        last = tail.rstrip(b"\n").rsplit(b"\n", 1)[-1]
        try:
            row = json.loads(last)
        except ValueError:
            raise OutboxError(self.path, "ending in a line that is no row") from None
        seq = row.get("source_seq") if isinstance(row, dict) else None
        if not isinstance(seq, int) or not positive(seq):
            raise OutboxError(self.path, "ending in a row without source_seq")
        return seq


class CounterLock:
    """The counter file, opened and locked exclusively for the ``with`` block.

    Writers and the delivery's compaction take this lock; it serialises every
    change of the outbox."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.fd = -1

    def __enter__(self) -> int:
        try:
            self.fd = os.open(self.path, os.O_RDWR | _OPEN)
        except OSError:
            raise OutboxError(self.path, "not a writable regular file") from None
        try:
            if not stat.S_ISREG(os.fstat(self.fd).st_mode):
                raise OutboxError(self.path, "not a regular file")
            fcntl.flock(self.fd, fcntl.LOCK_EX)
        except BaseException:
            os.close(self.fd)
            raise
        return self.fd

    def __exit__(self, *exc: object) -> None:
        os.close(self.fd)  # releases the lock


def read_counter(fd: int, path: Path) -> int:
    raw = os.pread(fd, _COUNTER_BYTES, 0).decode("ascii", errors="replace").strip()
    if not raw:
        return 0
    if not raw.isascii() or not raw.isdigit():
        raise OutboxError(path, "not a counter")
    return int(raw)


def store_counter(fd: int, seq: int) -> None:
    os.ftruncate(fd, 0)
    os.pwrite(fd, f"{seq}\n".encode("ascii"), 0)
    os.fsync(fd)


def _truncate_quietly(fd: int, size: int) -> None:
    with contextlib.suppress(OSError):
        os.ftruncate(fd, size)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]
