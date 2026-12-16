"""The role check of the tools (``OIDC_REQUIRED_ROLES``), before anything reaches Paperless.

With roles configured, a person's token must carry one of them; otherwise a tool call is
refused here and neither the gate nor Paperless sees a request. Without roles configured
nothing is checked and Paperless (and a gate in front of it) decides alone.

A service account carries no module role. Its token passes, and the gate decides whether
it is admitted. What counts as such a token is settled in :mod:`auth.oidc`.

The refusal is a tool result with ``isError``: its text reaches the model with every
client, while a client may keep the text of a JSON-RPC error to itself. The platform's
``error.v1`` envelope travels in ``_meta.error`` of that result.
"""
from __future__ import annotations

import logging

from fastmcp.tools import ToolResult
from papaia_kit.errors import build_envelope

from auth.models import OIDCClaims

logger = logging.getLogger(__name__)

ROLE_MISSING = "role_missing"
MESSAGE = (
    f"{ROLE_MISSING}: this person has no permission for the document archive, so nothing "
    "was run. Repeating the call does not help; the administration can assign a role of "
    "the archive."
)
# The kit's code of the class forbidden_or_not_found.
_ENVELOPE_CODE = "PK-ACCESS-001"
META_KEY = "error"


class RoleCheck:
    def __init__(self, required: frozenset[str]) -> None:
        self.required = required

    def admits(self, claims: OIDCClaims | None) -> bool:
        """Whether the tools may run for this token. Fails closed without claims."""
        if not self.required:
            return True
        if claims is None:
            return False
        return claims.service_account or not self.required.isdisjoint(claims.roles)


def refusal(correlation_id: str) -> ToolResult:
    """The answer to a call without a required role."""
    envelope = build_envelope(_ENVELOPE_CODE, correlation_id=correlation_id, lang="en", status=403)
    return ToolResult(content=MESSAGE, meta={META_KEY: envelope.to_dict()}, is_error=True)
