"""Pydantic models used by the auth layer."""
from __future__ import annotations

from pydantic import BaseModel


class OIDCClaims(BaseModel):
    """Subset of OIDC token claims relevant to this server.

    Besides the identity, the audit rows name the authorized party (``azp``),
    whether the token belongs to a sign-in session (a person; a service
    account token has no ``sid``) and the token times; never the token.
    """

    sub: str
    preferred_username: str | None = None
    azp: str | None = None
    session: bool = False
    iat: int | None = None
    auth_time: int | None = None
    exp: int | None = None
    # When this server checked the token, in whole seconds since the epoch.
    checked_at: int | None = None
