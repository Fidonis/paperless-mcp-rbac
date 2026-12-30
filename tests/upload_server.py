"""The server as ``main.py`` runs it, in a process of its own, for the tests of large
requests: a real HTTP server whose memory can be read from outside.

Only the check of the token's signature is replaced: the token names the caller,
``<sub>`` or ``<sub>:<role>``; ``bad`` is refused as an invalid token.

    python tests/upload_server.py <port> <url of Paperless> [key=value ...] [CONSTANT=number ...]

A name in capitals shortens a time limit of ``mcp_app.request_limit`` for a test.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import uvicorn

from auth.models import OIDCClaims
from auth.oidc import InvalidTokenError, OIDCValidator
from config import Settings
from mcp_app import request_limit
from mcp_app.server import create_app


async def _validate(_self: OIDCValidator, token: str) -> OIDCClaims:
    if token == "bad":
        raise InvalidTokenError("test")
    sub, _, role = token.partition(":")
    return OIDCClaims(sub=sub, preferred_username=sub, roles=[role] if role else [])


def main() -> None:
    port, paperless, *pairs = sys.argv[1:]
    overrides: dict[str, Any] = dict(p.split("=", 1) for p in pairs)
    for name in [n for n in overrides if n.isupper()]:
        assert hasattr(request_limit, name), name
        setattr(request_limit, name, float(overrides.pop(name)))
    OIDCValidator.validate = _validate  # type: ignore[method-assign]
    settings = Settings(
        _env_file=None,
        oidc_issuer_url="https://keycloak.example.com/realms/test",
        paperless_url=paperless,
        audit_stderr=False,
        **overrides,
    )
    uvicorn.run(create_app(settings), host="127.0.0.1", port=int(port), log_level="warning")


if __name__ == "__main__":
    main()
