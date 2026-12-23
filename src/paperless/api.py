"""Typed REST wrappers for the Paperless-ngx API.

All functions take an ``httpx.AsyncClient`` that already has the remote-user
header set; they never add credentials themselves. HTTP 403 and 404 are mapped
to ``ToolError`` so MCP clients receive a structured error instead of a raw
HTTP exception. A 403 that a gate in front of Paperless answers because it
does not admit the user name is mapped to ``paperless_unknown_user``.
"""
from __future__ import annotations

import asyncio
import base64
import email.message
import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import httpx
from fastmcp.exceptions import ToolError

logger = logging.getLogger(__name__)

UNKNOWN_USER = (
    "paperless_unknown_user: the document archive does not admit this account; "
    "ask the administration for a role of the archive"
)


class UnknownUserError(ToolError):
    """The gate does not admit the caller's name: no role of the archive."""

    def __init__(self) -> None:
        super().__init__(UNKNOWN_USER)


# The note may be stored or not: a caller that just repeats the call may store it twice.
NOTE_UNCONFIRMED = (
    "note_unconfirmed: Paperless did not confirm the note, so it may be stored or not; "
    "read the notes with get_notes before adding it again"
)
# Failures before the request reaches Paperless: nothing is stored.
_NOT_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
# The read after a stored note is a convenience: a slow one must not turn the answer of
# a write that succeeded into the caller's timeout.
NOTES_READ_TIMEOUT = 5.0

# What the permission checks read of an object: no title, name or content.
PERMISSION_FIELDS = "id,owner,user_can_change"
# Custom fields read in one page; an archive has a few dozen at most.
CUSTOM_FIELDS_MAX = 1000


def _raise_if_unknown_user(response: httpx.Response) -> None:
    """Raise ``paperless_unknown_user`` for the gate's refusal of an unlisted name.

    The gate answers ``403 {"error": "paperless_unknown_user"}`` before the
    request reaches Paperless, which never sends that body itself.
    """
    if response.status_code != 403:
        return
    try:
        body = response.json()
    except ValueError:
        return
    if isinstance(body, dict) and body.get("error") == "paperless_unknown_user":
        raise UnknownUserError


def _handle_response(response: httpx.Response) -> Any:
    """Check status and return parsed JSON, or raise an appropriate error."""
    _raise_if_unknown_user(response)
    if response.status_code == 403:
        raise ToolError("forbidden")
    if response.status_code == 404:
        raise ToolError("not_found")
    response.raise_for_status()
    if response.status_code == 204:
        return None
    return response.json()


# ---------------------------------------------------------------------------
# Read
# ---------------------------------------------------------------------------


async def search_documents(
    client: httpx.AsyncClient,
    *,
    query: str | None,
    page: int,
    page_size: int,
    ordering: str | None,
    correspondent: int | None = None,
    document_type: int | None = None,
    tags_all: Sequence[int] | None = None,
    added_after: datetime | None = None,
    added_before: datetime | None = None,
    inbox: bool | None = None,
) -> Any:
    """One page of the documents the caller may view that match every given filter.

    ``added_after`` and ``added_before`` are exclusive bounds of ``added``;
    ``tags_all`` lists tags that must all be present; ``inbox`` true keeps the
    documents carrying an inbox tag, false those carrying none.
    """
    params: dict[str, Any] = {"page": page, "page_size": page_size}
    if query:
        params["search"] = query
    if ordering:
        params["ordering"] = ordering
    if correspondent is not None:
        params["correspondent__id"] = correspondent
    if document_type is not None:
        params["document_type__id"] = document_type
    if tags_all:
        params["tags__id__all"] = ",".join(str(t) for t in tags_all)
    if added_after is not None:
        params["added__gt"] = added_after.astimezone(UTC).isoformat()
    if added_before is not None:
        params["added__lt"] = added_before.astimezone(UTC).isoformat()
    if inbox is not None:
        # Paperless compares the value with the strings "true" and "false".
        params["is_in_inbox"] = "true" if inbox else "false"
    response = await client.get("/api/documents/", params=params)
    return _handle_response(response)


async def get_document(client: httpx.AsyncClient, doc_id: int) -> Any:
    response = await client.get(f"/api/documents/{doc_id}/")
    return _handle_response(response)


async def get_document_fields(
    client: httpx.AsyncClient, doc_id: int, fields: Sequence[str]
) -> Any:
    """Only ``fields`` of one document, so that a check never reads its content."""
    response = await client.get(f"/api/documents/{doc_id}/", params={"fields": ",".join(fields)})
    return _handle_response(response)


async def get_document_metadata(client: httpx.AsyncClient, doc_id: int) -> Any:
    response = await client.get(f"/api/documents/{doc_id}/metadata/")
    return _handle_response(response)


async def get_document_content(client: httpx.AsyncClient, doc_id: int) -> Any:
    response = await client.get(f"/api/documents/{doc_id}/")
    data = _handle_response(response)
    return {"id": doc_id, "content": data.get("content")}


async def download_document(
    client: httpx.AsyncClient, doc_id: int, max_bytes: int, original: bool = False
) -> Any:
    # Paperless serves the archived PDF/A by default; ``original=true`` returns the
    # file as it was uploaded (an e-invoice keeps its embedded XML only there).
    params = {"original": "true"} if original else None
    response = await client.get(f"/api/documents/{doc_id}/download/", params=params)
    _raise_if_unknown_user(response)
    if response.status_code == 403:
        raise ToolError("forbidden")
    if response.status_code == 404:
        raise ToolError("not_found")
    response.raise_for_status()
    content = response.content
    if len(content) > max_bytes:
        raise ToolError(
            f"download exceeds limit of {max_bytes} bytes "
            f"(got {len(content)} bytes); use get_document_content for OCR text instead"
        )
    content_type = response.headers.get("content-type", "application/octet-stream")
    result = {
        "id": doc_id,
        "content_type": content_type,
        "size": len(content),
        "data_base64": base64.b64encode(content).decode("ascii"),
        "original": original,
    }
    filename = _attachment_name(response.headers.get("content-disposition", ""))
    if filename:
        result["filename"] = filename
    return result


def _attachment_name(disposition: str) -> str | None:
    """The file name of a Content-Disposition header (RFC 6266), without any path."""
    if not disposition:
        return None
    message = email.message.Message()
    message["content-disposition"] = disposition
    name = message.get_filename()
    if not name:
        return None
    name = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
    return name[:255] or None


async def list_tags(client: httpx.AsyncClient) -> Any:
    response = await client.get("/api/tags/")
    return _handle_response(response)


async def list_correspondents(client: httpx.AsyncClient) -> Any:
    response = await client.get("/api/correspondents/")
    return _handle_response(response)


async def list_document_types(client: httpx.AsyncClient) -> Any:
    response = await client.get("/api/document_types/")
    return _handle_response(response)


CUSTOM_FIELDS_PAGE = 250


async def list_custom_fields(
    client: httpx.AsyncClient, *, limit: int = CUSTOM_FIELDS_MAX
) -> tuple[list[Any], int, bool]:
    """The custom fields the caller may view, page by page up to ``limit``:
    ``(rows, total, truncated)``, ``total`` as Paperless counts them.

    Pages are asked for by number; a ``next`` URL of the answer is never followed.
    """
    rows: list[Any] = []
    total: int | None = None
    page = 1
    while True:
        response = await client.get(
            "/api/custom_fields/",
            params={"page": page, "page_size": CUSTOM_FIELDS_PAGE, "ordering": "id"},
        )
        data = _handle_response(response)
        results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(results, list):
            break
        count = data.get("count")
        if page == 1 and isinstance(count, int) and not isinstance(count, bool) and count >= 0:
            total = count
        rows.extend(results)
        if len(rows) >= limit:
            break
        if not data.get("next") or not results:
            break
        page += 1
    if total is None:
        total = len(rows)
    truncated = len(rows) > limit or total > limit
    return rows[:limit], total, truncated


async def find_custom_fields(client: httpx.AsyncClient, *, name: str) -> Any:
    """The custom fields named ``name`` (any case), or None when Paperless refuses the
    caller the list of custom fields altogether."""
    response = await client.get(
        "/api/custom_fields/", params={"page_size": CUSTOM_FIELDS_MAX, "name__iexact": name}
    )
    _raise_if_unknown_user(response)
    if response.status_code == 403:
        return None
    return _handle_response(response)


async def get_notes(client: httpx.AsyncClient, doc_id: int) -> Any:
    response = await client.get(f"/api/documents/{doc_id}/notes/")
    return _handle_response(response)


# ---------------------------------------------------------------------------
# Write
# ---------------------------------------------------------------------------


async def upload_document(
    client: httpx.AsyncClient,
    *,
    file_bytes: bytes,
    filename: str,
    title: str | None,
    correspondent: int | None,
    document_type: int | None,
    tags: list[int] | None,
    created: str | None,
) -> Any:
    files: dict[str, Any] = {"document": (filename, file_bytes)}
    data: dict[str, Any] = {}
    if title is not None:
        data["title"] = title
    if correspondent is not None:
        data["correspondent"] = str(correspondent)
    if document_type is not None:
        data["document_type"] = str(document_type)
    if tags:
        data["tags"] = [str(t) for t in tags]
    if created is not None:
        data["created"] = created
    response = await client.post("/api/documents/post_document/", files=files, data=data)
    return _handle_response(response)


async def update_document(
    client: httpx.AsyncClient,
    doc_id: int,
    *,
    title: str | None,
    tags: list[int] | None,
    correspondent: int | None,
    document_type: int | None,
    owner: int | None,
    custom_fields: list[dict[str, Any]] | None,
) -> Any:
    body: dict[str, Any] = {}
    if title is not None:
        body["title"] = title
    if tags is not None:
        body["tags"] = tags
    if correspondent is not None:
        body["correspondent"] = correspondent
    if document_type is not None:
        body["document_type"] = document_type
    if owner is not None:
        body["owner"] = owner
    if custom_fields is not None:
        body["custom_fields"] = custom_fields
    response = await client.patch(f"/api/documents/{doc_id}/", json=body)
    return _handle_response(response)


async def modify_tags(
    client: httpx.AsyncClient, doc_id: int, *, add: Sequence[int], remove: Sequence[int]
) -> Any:
    """Add and remove tags of one document through Paperless' bulk edit.

    Only the named tags change: Paperless inserts and deletes the single
    document-tag links in one transaction, so a concurrent change of other
    tags is kept, and adding a present or removing an absent tag changes
    nothing. Paperless 3 runs the change as a task and answers its id.
    """
    body = {
        "documents": [doc_id],
        "method": "modify_tags",
        "parameters": {"add_tags": list(add), "remove_tags": list(remove)},
    }
    response = await client.post("/api/documents/bulk_edit/", json=body)
    return _handle_response(response)


async def delete_document(client: httpx.AsyncClient, doc_id: int) -> Any:
    response = await client.delete(f"/api/documents/{doc_id}/")
    _raise_if_unknown_user(response)
    if response.status_code == 403:
        raise ToolError("forbidden")
    if response.status_code == 404:
        raise ToolError("not_found")
    response.raise_for_status()
    return {"deleted": True}


async def add_note(client: httpx.AsyncClient, doc_id: int, note: str) -> list[Any]:
    """Store the note and return the list Paperless answers with.

    Since Paperless-ngx 3.6 that is the document's notes from before the write, without
    the new one: read them with :func:`read_stored_notes`. Raises ``note_unconfirmed``
    when nothing tells whether the note is stored: Paperless answers 200 with
    ``{"error": ...}`` for a failure while saving, which can come after the note was
    written, and a 5xx, a broken connection or a missing answer says nothing either.
    """
    try:
        response = await client.post(f"/api/documents/{doc_id}/notes/", json={"note": note})
    except _NOT_SENT:
        raise
    except httpx.TransportError as exc:
        raise _note_unconfirmed(type(exc).__name__) from None
    if response.is_server_error:
        raise _note_unconfirmed(f"status {response.status_code}")
    try:
        answer = _handle_response(response)
    except ValueError:
        raise _note_unconfirmed("no JSON") from None
    if not isinstance(answer, list):
        raise _note_unconfirmed("no list")
    return answer


def _note_unconfirmed(reason: str) -> ToolError:
    logger.warning("a note is not confirmed (%s)", reason)
    return ToolError(NOTE_UNCONFIRMED)


async def read_stored_notes(client: httpx.AsyncClient, doc_id: int) -> list[Any] | None:
    """The document's notes after a successful write, or None when they cannot be read.

    Never raises for a failed read: the note is stored, and an error would invite the
    caller to store it again.
    """
    try:
        async with asyncio.timeout(NOTES_READ_TIMEOUT):
            notes = await get_notes(client, doc_id)
    except Exception as exc:
        logger.warning("notes not read after a stored note (%s)", type(exc).__name__)
        return None
    if not isinstance(notes, list):
        # Paperless answers 200 with {"error": ...} when it cannot list the notes.
        logger.warning("notes not read after a stored note (no list)")
        return None
    return notes


async def create_tag(
    client: httpx.AsyncClient, *, name: str, color: str | None
) -> Any:
    body: dict[str, Any] = {"name": name}
    if color is not None:
        body["color"] = color
    response = await client.post("/api/tags/", json=body)
    return _handle_response(response)


async def create_correspondent(client: httpx.AsyncClient, *, name: str) -> Any:
    response = await client.post("/api/correspondents/", json={"name": name})
    return _handle_response(response)


# ---------------------------------------------------------------------------
# Rights of the caller (describe_access, check_access)
# ---------------------------------------------------------------------------


async def get_ui_settings(client: httpx.AsyncClient) -> Any:
    """The caller's account and model permissions, or None when Paperless refuses.

    ``/api/ui_settings/`` is where Paperless reports them (``user`` with ``id``
    and ``is_superuser``, ``permissions`` as codenames). It needs the model
    permission "UI settings: view"; an account without it gets None here.
    """
    response = await client.get("/api/ui_settings/")
    _raise_if_unknown_user(response)
    if response.status_code == 403:
        return None
    return _handle_response(response)


class NotOfferedError(Exception):
    """This Paperless does not know the list: a release from before the kind existed."""


async def list_page(
    client: httpx.AsyncClient, path: str, params: dict[str, Any], *, may_be_absent: bool = False
) -> Any:
    """One page of the list at ``path`` as the caller sees it, or None when Paperless
    refuses the list altogether (no view permission for the kind).

    ``may_be_absent`` marks a kind only newer releases have: :class:`NotOfferedError`
    when this Paperless does not know the path. It answers an unknown path with its web
    interface (a redirect to the sign-in or a page), not with 404.
    """
    response = await client.get(path, params=params)
    _raise_if_unknown_user(response)
    if response.status_code == 403:
        return None
    if may_be_absent and (
        response.status_code == 404
        or response.is_redirect
        or (response.is_success and not _is_json(response))
    ):
        raise NotOfferedError
    return _handle_response(response)


def _is_json(response: httpx.Response) -> bool:
    content_type: str = response.headers.get("content-type", "")
    return content_type.split(";")[0].strip().lower() == "application/json"


async def list_permission_rows(
    client: httpx.AsyncClient,
    path: str,
    *,
    limit: int,
    ids: Sequence[int] | None = None,
    ordering: str | None = None,
) -> list[dict[str, Any]] | None:
    """Objects at ``path`` the caller can see, as ``id``, ``owner``, ``user_can_change``.

    Paperless lists only what the caller may view, so an object that does not
    exist and one the caller cannot see are both absent. None when Paperless
    refuses the list altogether (no view permission for the kind).
    """
    params: dict[str, Any] = {"page_size": limit, "fields": PERMISSION_FIELDS}
    if ids is not None:
        params["id__in"] = ",".join(str(i) for i in ids)
    if ordering:
        params["ordering"] = ordering
    response = await client.get(path, params=params)
    _raise_if_unknown_user(response)
    if response.status_code == 403:
        return None
    data = _handle_response(response)
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        return []
    return [row for row in results if isinstance(row, dict)]
