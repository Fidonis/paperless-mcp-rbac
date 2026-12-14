"""Application entry point.

Run from inside ``src/`` (which is the uv project root):

    uv run python main.py
"""
from __future__ import annotations

import logging
import sys
import threading

import uvicorn
from papaia_kit.audit.outbox import OutboxError

from config import get_settings
from mcp_app import personal
from mcp_app.prefs import PrefsConfigError
from mcp_app.server import create_app


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=level.upper(),
        format="%(asctime)s %(levelname)-8s %(name)s - %(message)s",
    )
    # httpx logs every request URL at INFO, and a URL to Paperless can carry a
    # search text. Only DEBUG shows them.
    if level.upper() != "DEBUG":
        for name in ("httpx", "httpcore"):
            logging.getLogger(name).setLevel(logging.WARNING)


def main() -> None:
    settings = get_settings()
    _configure_logging(settings.log_level)
    log = logging.getLogger("paperless-rbac")
    log.info(
        "Starting paperless-mcp-rbac on %s:%d (mcp path=%s)",
        settings.mcp_host,
        settings.mcp_port,
        settings.mcp_path,
    )

    try:
        app = create_app(settings)
    except (PrefsConfigError, OutboxError, ValueError) as exc:
        # The messages name settings and causes, never a secret or a key.
        log.error("cannot start: %s", exc)
        sys.exit(2)
    if settings.me_tls_dir is not None:
        # The personal area for Mein Bereich, TLS on its own port. A thread, so
        # that signals stay with the MCP server; the process ends with it.
        threading.Thread(
            target=personal.serve,
            args=(app.state.personal_area, settings),
            name="personal-area",
            daemon=True,
        ).start()
    uvicorn.run(
        app,
        host=settings.mcp_host,
        port=settings.mcp_port,
        log_level=settings.log_level.lower(),
        access_log=False,
    )


if __name__ == "__main__":
    main()
