"""The standard operations ``describe_access`` and ``check_access``.

Both answer with the caller's own rights in Paperless-ngx, as Paperless decides
them for the user in the remote-user header: ids and rights only, never a
title, name or content. Paperless lists only the objects the caller may view,
so an object that does not exist and one the caller cannot see look the same:
absent from ``describe_access`` and not allowed in ``check_access``.

The rights of an object follow Paperless' own checks:

- ``read``: Paperless lists the object for the caller (its model permission
  "view" plus ownership, no owner, or a view grant on the object).
- ``write``: the model permission "change" and ``user_can_change`` of the
  object (owner, no owner, or a change grant).
- ``delete``: the model permission "delete" and the caller owns the object or
  it has no owner. Paperless grants no object-level delete through its own
  interface; a grant set otherwise is not reported here.

A superuser holds every right on every object it can see. Model permissions
come from ``/api/ui_settings/``; when Paperless refuses that to the caller
(no "UI settings: view"), ``write`` and ``delete`` are not reported, so an
answer never claims more than Paperless would allow.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx

from paperless import api

RIGHTS = ("read", "write", "delete")
# The resource types of the catalog entry, each with its list endpoint and the
# model name Paperless uses in its permission codenames.
RESOURCE_TYPES: dict[str, tuple[str, str]] = {
    "document": ("/api/documents/", "document"),
    "tag": ("/api/tags/", "tag"),
    "correspondent": ("/api/correspondents/", "correspondent"),
}
# describe_access names at most this many objects per resource type (the most
# recent documents first); check_access answers for any id.
DESCRIBE_MAX = 500
CHECK_MAX = 100


@dataclass(frozen=True)
class Grants:
    """The caller's account and model permissions as Paperless reports them."""

    known: bool
    user_id: int | None = None
    superuser: bool = False
    permissions: frozenset[str] = frozenset()

    def may(self, action: str, model: str) -> bool:
        return self.known and (self.superuser or f"{action}_{model}" in self.permissions)


def grants_from(ui_settings: Any) -> Grants:
    """Read :class:`Grants` from an ``/api/ui_settings/`` answer (None: refused)."""
    if not isinstance(ui_settings, dict):
        return Grants(known=False)
    user = ui_settings.get("user")
    permissions = ui_settings.get("permissions")
    if not isinstance(user, dict) or not isinstance(permissions, list):
        return Grants(known=False)
    return Grants(
        known=True,
        user_id=_as_id(user.get("id")),
        superuser=user.get("is_superuser") is True,
        permissions=frozenset(p for p in permissions if isinstance(p, str)),
    )


def rights_of(row: dict[str, Any], model: str, grants: Grants) -> tuple[str, ...]:
    """The rights the caller holds on one listed object, in the order of :data:`RIGHTS`."""
    if grants.known and grants.superuser:
        return RIGHTS
    held = ["read"]
    if row.get("user_can_change") is True and grants.may("change", model):
        held.append("write")
    # An absent owner field is unknown, never "no owner" and never the caller.
    if "owner" in row:
        owner = row["owner"]
        own = owner is None or (grants.user_id is not None and _as_id(owner) == grants.user_id)
        if own and grants.may("delete", model):
            held.append("delete")
    return tuple(held)


def _as_id(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _row_id(row: dict[str, Any]) -> int | None:
    return _as_id(row.get("id"))


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


async def describe_access(client: httpx.AsyncClient) -> dict[str, Any]:
    """``{scopes, as_of}``: per resource type the ids the caller holds each set of rights on.

    A caller the gate does not admit (no role of the archive) holds no rights:
    the answer says so with no scopes, so a caller tells "no access" from an
    error."""
    try:
        return await _describe_access(client)
    except api.UnknownUserError:
        return no_scopes()


def no_scopes() -> dict[str, Any]:
    """The ``describe_access`` answer of a caller without any right."""
    return {"scopes": [], "as_of": _now()}


async def _describe_access(client: httpx.AsyncClient) -> dict[str, Any]:
    grants = grants_from(await api.get_ui_settings(client))
    scopes: list[dict[str, Any]] = []
    for resource_type, (path, model) in RESOURCE_TYPES.items():
        rows = await api.list_permission_rows(
            client,
            path,
            limit=DESCRIBE_MAX,
            ordering="-id" if resource_type == "document" else None,
        )
        groups: dict[tuple[str, ...], list[int]] = {}
        for row in (rows or [])[:DESCRIBE_MAX]:
            row_id = _row_id(row)
            if row_id is not None:
                groups.setdefault(rights_of(row, model, grants), []).append(row_id)
        # Most rights first; ids newest first, as strings (the contract's form).
        for rights in sorted(groups, key=len, reverse=True):
            ids = sorted(set(groups[rights]), reverse=True)
            scopes.append(
                {
                    "resource_type": resource_type,
                    "ids_or_pattern": [str(i) for i in ids],
                    "rights": list(rights),
                }
            )
    return {"scopes": scopes, "as_of": _now()}


async def check_access(
    client: httpx.AsyncClient, resources: Sequence[int], right: str
) -> dict[str, Any]:
    """``{results}``: for each asked document, in order, whether the caller holds ``right``.

    A caller the gate does not admit holds no right on any document."""
    path, model = RESOURCE_TYPES["document"]
    asked = sorted(set(resources))
    try:
        rows = await api.list_permission_rows(client, path, limit=len(asked), ids=asked)
    except api.UnknownUserError:
        rows = []
    visible = {row_id: row for row in rows or [] if (row_id := _row_id(row)) is not None}
    grants = Grants(known=False)
    if right != "read" and visible:
        grants = grants_from(await api.get_ui_settings(client))

    def allowed(resource: int) -> bool:
        row = visible.get(resource)
        return row is not None and right in rights_of(row, model, grants)

    return _results(resources, allowed)


def none_allowed(resources: Sequence[int]) -> dict[str, Any]:
    """The ``check_access`` answer of a caller without any right."""
    return _results(resources, lambda _resource: False)


def _results(resources: Sequence[int], allowed: Callable[[int], bool]) -> dict[str, Any]:
    return {
        "results": [
            {"type": "document", "id": resource, "allowed": allowed(resource)}
            for resource in resources
        ]
    }
