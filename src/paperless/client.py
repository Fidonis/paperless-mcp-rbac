"""Per-request Paperless-ngx client factory."""
from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

import httpx

from .gate import GATE_HEADER, GateSecret

logger = logging.getLogger(__name__)

CORRELATION_HEADER = "X-Papaia-Correlation-Id"
# nginx' built-in error page: a gate refuses with it, Paperless never sends it.
_NGINX_ERROR_PAGE = b"<center>nginx</center>"


class GateRefusedError(Exception):
    """The gate in front of Paperless answered instead of Paperless.

    ``kind`` is ``secret`` (403: the gate did not accept this server's secret)
    or ``name`` (400: the gate does not accept the user name as one it could
    forward).
    """

    def __init__(self, kind: str) -> None:
        super().__init__(f"gate refused the request ({kind})")
        self.kind = kind


@asynccontextmanager
async def paperless_client(
    base_url: str,
    username: str,
    *,
    remote_user_header: str,
    http_timeout: float,
    gate_secret: GateSecret | None = None,
    correlation_id: str | None = None,
) -> AsyncIterator[httpx.AsyncClient]:
    """Yield a short-lived httpx client with the remote-user header set.

    Every request made through this client carries ``remote_user_header: username``
    so Paperless-ngx enforces its permission model for that user. The client
    holds no admin credentials.

    With ``gate_secret`` every request also carries the gate secret in
    ``X-Papaia-Gate``, read from its file when the request is sent; a missing
    or unusable file raises :class:`paperless.gate.GateSecretError` before
    anything is sent. A refusal by the gate itself raises
    :class:`GateRefusedError`. The client follows no redirects, so neither
    header ever leaves for another host.
    """
    headers = {remote_user_header: username, "Accept": "application/json"}
    if correlation_id:
        headers[CORRELATION_HEADER] = correlation_id
    event_hooks: dict[str, list[Callable[..., Any]]] = {}
    if gate_secret is not None:
        secret = gate_secret

        async def add_gate_secret(request: httpx.Request) -> None:
            request.headers[GATE_HEADER] = secret.read()

        async def detect_gate_refusal(response: httpx.Response) -> None:
            if response.status_code not in (400, 403):
                return
            body = await response.aread()
            if _NGINX_ERROR_PAGE in body:
                raise GateRefusedError("secret" if response.status_code == 403 else "name")

        event_hooks = {"request": [add_gate_secret], "response": [detect_gate_refusal]}
    client = httpx.AsyncClient(
        base_url=base_url,
        headers=headers,
        timeout=http_timeout,
        follow_redirects=False,
        event_hooks=event_hooks,
    )
    try:
        yield client
    finally:
        try:
            await client.aclose()
        except Exception:
            logger.exception("Failed to close Paperless httpx client cleanly")
