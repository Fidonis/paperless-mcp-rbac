"""Secret for a gate in front of Paperless-ngx.

A gate (for example the one of the papaia add-on `paperless`) passes a request
to Paperless only when the header ``X-Papaia-Gate`` carries the secret of one
of its callers, and forwards the remote-user header only for this server. The
gate writes this server's secret into a file and may replace it at any time
(rotation), so the file is read again for every request: the next call after a
rotation already uses the new value. The value never appears in a log line, an
error message or a tool answer; messages name the file only.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

logger = logging.getLogger(__name__)

GATE_HEADER = "X-Papaia-Gate"
# A secret file is small; anything larger is not one.
MAX_SECRET_FILE_BYTES = 4096
# One line of visible ASCII: the value becomes an HTTP header as it is, so
# whitespace and control characters (a header injection) are refused.
_SECRET = re.compile(r"[\x21-\x7e]+")


class GateSecretError(Exception):
    """The gate secret file cannot be used: missing, unreadable, empty or malformed.

    ``reason`` is one of ``missing``, ``unreadable``, ``empty``, ``malformed``;
    neither it nor the message ever holds the secret.
    """

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"gate secret file {path} is {reason}")
        self.path = path
        self.reason = reason


class GateSecret:
    """The secret in ``path``, read and checked on every call of :meth:`read`."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def read(self) -> str:
        """Return the current secret or raise :class:`GateSecretError`."""
        try:
            with self.path.open("rb") as handle:
                raw = handle.read(MAX_SECRET_FILE_BYTES + 1)
        except FileNotFoundError:
            raise GateSecretError(self.path, "missing") from None
        except OSError:
            raise GateSecretError(self.path, "unreadable") from None
        if len(raw) > MAX_SECRET_FILE_BYTES:
            raise GateSecretError(self.path, "malformed")
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            raise GateSecretError(self.path, "malformed") from None
        # One trailing line break is how the gate and most editors end a file.
        if text.endswith("\r\n"):
            text = text[:-2]
        elif text.endswith("\n"):
            text = text[:-1]
        if not text:
            raise GateSecretError(self.path, "empty")
        if not _SECRET.fullmatch(text):
            raise GateSecretError(self.path, "malformed")
        return text

    def check(self) -> bool:
        """Log whether the secret is usable right now; never raises."""
        try:
            self.read()
        except GateSecretError as exc:
            logger.warning(
                "Gate secret file %s is %s; every call to Paperless fails until it is present",
                exc.path,
                exc.reason,
            )
            return False
        logger.info("Gate secret file %s is present", self.path)
        return True
