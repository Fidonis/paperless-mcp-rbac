"""Pydantic models used by the auth layer."""
from __future__ import annotations

from pydantic import BaseModel


class OIDCClaims(BaseModel):
    """Subset of OIDC token claims relevant to this server.

    Besides the identity (``sub``, ``preferred_username``) the model keeps the
    claims the server's ``papaia.audit/1`` row records: the authorized party,
    the audience, the session id that tells a person from a service account,
    and the token times. Nothing else of the token is kept.
    """

    sub: str
    preferred_username: str | None = None
    azp: str | None = None
    aud: str | None = None
    # Session id: present for a person signed in, absent for a service account
    # (client credentials).
    sid: str | None = None
    iat: int | None = None
    auth_time: int | None = None
    exp: int | None = None
