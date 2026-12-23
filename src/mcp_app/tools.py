"""MCP tool definitions backed by Paperless-ngx REST API calls.

Every tool is an operation of the catalog entry ``paperless.documents``
(:mod:`mcp_app.operations`): its input schema is the declared one and is
checked before the tool runs. The tools act as the person in the token; the
standard operations ``describe_access`` and ``check_access`` answer with that
person's own rights (:mod:`mcp_app.access`).
"""
from __future__ import annotations

import base64
import logging
from collections.abc import Callable, Mapping
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from typing import Any, Literal

import httpx
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_request
from fastmcp.tools import ToolResult
from papaia_kit.correlation import correlation_id_from_headers

from auth.models import OIDCClaims
from config import Settings
from paperless import api, retention
from paperless.client import paperless_client
from paperless.gate import GateSecret

from . import access
from .audit import AuditTrail
from .middleware import STATE_CLAIMS, STATE_CORRELATION_ID, STATE_TOKEN
from .operations import OPERATIONS, Operation, declared_tool
from .prefs import PaperlessFactory, PrefsSync
from .roles import ROLE_MISSING, RoleCheck, refusal

logger = logging.getLogger(__name__)

# Operations that tell the caller's own rights: without a required role the answer is
# "none", as for an account the gate does not admit, and Paperless is not asked.
OWN_RIGHTS = frozenset({"describe_access", "check_access"})

NOTE_STORED = (
    "The note is stored, but the notes could not be read again, so this list may lack it. "
    "Do not add the note again; get_notes lists it."
)


def _clamp_page_size(page_size: int) -> int:
    return min(max(page_size, 1), 100)


def paperless_factory(settings: Settings, gate_secret: GateSecret | None) -> PaperlessFactory:
    """Clients acting as a given person, with the gate secret when one is configured."""

    def factory(
        username: str, correlation_id: str | None
    ) -> AbstractAsyncContextManager[httpx.AsyncClient]:
        return paperless_client(
            settings.paperless_url,
            username,
            remote_user_header=settings.paperless_remote_user_header,
            http_timeout=settings.paperless_http_timeout,
            gate_secret=gate_secret,
            correlation_id=correlation_id,
        )

    return factory


class CallHooks:
    """Around every call: the role check and the preference sync before, the audit
    row after."""

    def __init__(
        self, audit: AuditTrail | None, prefs: PrefsSync | None, roles: RoleCheck
    ) -> None:
        self.audit = audit
        self.prefs = prefs
        self.roles = roles

    def refuse(self, operation: Operation) -> tuple[str, ToolResult] | None:
        # The two operations that tell the caller's own rights answer with none.
        if operation.name in OWN_RIGHTS or self.roles.admits(_claims()):
            return None
        logger.info("Call refused: no required role (%s)", operation.name)
        return ROLE_MISSING, refusal(_correlation_id())

    def before(self, operation: Operation) -> None:
        if self.prefs is None:
            return
        try:
            state = get_http_request().state
            claims = getattr(state, STATE_CLAIMS, None)
            # The sync writes to Paperless, so it needs the role as well.
            if isinstance(claims, OIDCClaims) and self.roles.admits(claims):
                self.prefs.schedule(
                    claims, getattr(state, STATE_TOKEN, None), _correlation_id()
                )
        except Exception as exc:
            logger.warning("preference sync skipped (%s)", type(exc).__name__)

    async def after(
        self,
        operation: Operation,
        arguments: Mapping[str, Any],
        result: str,
        error_code: str | None,
        duration_ms: int,
    ) -> None:
        if self.audit is None:
            return
        try:
            claims = getattr(get_http_request().state, STATE_CLAIMS, None)
            if not isinstance(claims, OIDCClaims):
                logger.error("audit row without a verified identity skipped")
                return
            row = self.audit.row(
                claims,
                correlation_id=_correlation_id(),
                operation=operation.name,
                effect=operation.effect,
                result=result,
                error_code=error_code,
                object_ref=_object_ref(arguments),
                duration_ms=duration_ms,
            )
            await self.audit.record(row)
        except Exception as exc:
            logger.error("audit row not written (%s)", type(exc).__name__)


def _object_ref(arguments: Mapping[str, Any]) -> dict[str, str] | None:
    """The document a call names by ``id``; every operation with an ``id`` acts on one."""
    doc_id = arguments.get("id")
    if isinstance(doc_id, int) and not isinstance(doc_id, bool) and doc_id >= 0:
        return {"type": "document", "id": str(doc_id)}
    return None


def register_tools(
    mcp: FastMCP,
    settings: Settings,
    gate_secret: GateSecret | None = None,
    *,
    audit: AuditTrail | None = None,
    prefs: PrefsSync | None = None,
) -> None:
    """Attach all Paperless-backed tools to the FastMCP instance."""

    max_download_bytes = settings.paperless_max_download_bytes
    table = (
        retention.RetentionTable(settings.paperless_retention_table)
        if settings.paperless_retention_table
        else None
    )
    policy = retention.RetentionPolicy(settings.paperless_retention_field, table)
    as_person = paperless_factory(settings, gate_secret)
    roles = RoleCheck(settings.required_roles)
    hooks = CallHooks(audit, prefs, roles)

    def client() -> AbstractAsyncContextManager[httpx.AsyncClient]:
        """A client acting as the caller, with the gate secret when one is configured."""
        claims = _require_claims()
        return as_person(
            claims.preferred_username,  # type: ignore[arg-type]  # checked by _require_claims
            _correlation_id(),
        )

    # ---------------------------------------------------------------------------
    # Read tools
    # ---------------------------------------------------------------------------

    async def search_documents(
        query: str | None = None,
        page: int = 1,
        page_size: int = 25,
        ordering: str | None = None,
        correspondent: int | None = None,
        document_type: int | None = None,
        tags_all: list[int] | None = None,
        added_after: str | None = None,
        added_before: str | None = None,
        inbox: bool | None = None,
    ) -> dict[str, Any]:
        """Search documents in Paperless-ngx.

        Returns only documents the authenticated user has access to.
        ``page_size`` is at most 100. Every given filter must match:
        ``correspondent`` and ``document_type`` are ids, ``tags_all`` lists tag
        ids the document carries all of, ``added_after`` and ``added_before``
        are ISO 8601 date-times with a time zone (exclusive bounds of the time
        the document was added), ``inbox`` true keeps the documents carrying an
        inbox tag and false those carrying none.
        """
        after = _instant("added_after", added_after)
        before = _instant("added_before", added_before)
        if after is not None and before is not None and after >= before:
            raise ToolError("invalid_input: added_before: range")
        async with client() as c:
            return await api.search_documents(  # type: ignore[no-any-return]
                c,
                query=query,
                page=page,
                page_size=_clamp_page_size(page_size),
                ordering=ordering,
                correspondent=correspondent,
                document_type=document_type,
                tags_all=tags_all,
                added_after=after,
                added_before=before,
                inbox=inbox,
            )

    async def get_document(id: int) -> dict[str, Any]:
        """Retrieve a single document by ID."""
        async with client() as c:
            return await api.get_document(c, id)  # type: ignore[no-any-return]

    async def get_document_metadata(id: int) -> dict[str, Any]:
        """Retrieve metadata for a single document.

        ``retention`` tells the document's effective retention date: ``until``
        (YYYY-MM-DD or null), ``source`` (``field`` or ``table``), ``active``
        (true while ``delete_document`` refuses) and ``error`` (why the date
        cannot be told; deletion is then refused too).
        """
        async with client() as c:
            metadata = await api.get_document_metadata(c, id)
            document = await api.get_document_fields(c, id, retention.DOCUMENT_FIELDS)
            view = await policy.describe(c, document)
        result: dict[str, Any] = dict(metadata) if isinstance(metadata, dict) else {}
        result["retention"] = view
        return result

    async def get_document_content(id: int) -> dict[str, Any]:
        """Return the OCR-extracted text of a document.

        Preferred over ``download_document`` for LLM use: returns plain text
        rather than the binary file.
        """
        async with client() as c:
            return await api.get_document_content(c, id)  # type: ignore[no-any-return]

    async def download_document(id: int, original: bool = False) -> dict[str, Any]:
        """Download a document file (size-capped), base64-encoded.

        By default the archived version Paperless made (PDF/A); ``original`` returns
        the file as it was uploaded, for example an e-invoice with its embedded XML.
        Response size is capped at the server's ``PAPERLESS_MAX_DOWNLOAD_BYTES``
        limit. Use ``get_document_content`` for OCR text instead.
        """
        async with client() as c:
            return await api.download_document(  # type: ignore[no-any-return]
                c, id, max_download_bytes, original
            )

    async def list_tags() -> dict[str, Any]:
        """List all tags visible to the authenticated user."""
        async with client() as c:
            return await api.list_tags(c)  # type: ignore[no-any-return]

    async def list_correspondents() -> dict[str, Any]:
        """List all correspondents visible to the authenticated user."""
        async with client() as c:
            return await api.list_correspondents(c)  # type: ignore[no-any-return]

    async def list_document_types() -> dict[str, Any]:
        """List all document types visible to the authenticated user."""
        async with client() as c:
            return await api.list_document_types(c)  # type: ignore[no-any-return]

    async def list_custom_fields() -> dict[str, Any]:
        """List the custom fields visible to the authenticated user: id, name and
        data type of each (for example to find the id of a retention date field).

        ``count`` is the number of visible fields; at most 1000 are listed, and
        ``truncated`` is true when there are more.
        """
        async with client() as c:
            rows, total, truncated = await api.list_custom_fields(c)
        fields = [
            {"id": row.get("id"), "name": row.get("name"), "data_type": row.get("data_type")}
            for row in rows
            if isinstance(row, dict)
        ]
        return {"count": total, "results": fields, "truncated": truncated}

    async def get_notes(id: int) -> dict[str, Any]:
        """List notes attached to a document."""
        async with client() as c:
            notes = await api.get_notes(c, id)
        # Paperless answers with a list; a tool result is an object.
        return notes if isinstance(notes, dict) else {"id": id, "notes": notes}

    # ---------------------------------------------------------------------------
    # Write tools — all permission-checked by Paperless; 403 → ToolError
    # ---------------------------------------------------------------------------

    async def upload_document(
        file_base64: str,
        filename: str,
        title: str | None = None,
        correspondent: int | None = None,
        document_type: int | None = None,
        tags: list[int] | None = None,
        created: str | None = None,
    ) -> dict[str, Any]:
        """Upload a document to Paperless-ngx.

        ``file_base64`` must be a standard base64-encoded string of the file
        contents. ``created`` is a date (YYYY-MM-DD) if provided.
        """
        try:
            file_bytes = base64.b64decode(file_base64, validate=True)
        except Exception as exc:
            raise ToolError("file_base64 is not valid base64") from exc

        async with client() as c:
            result = await api.upload_document(
                c,
                file_bytes=file_bytes,
                filename=filename,
                title=title,
                correspondent=correspondent,
                document_type=document_type,
                tags=tags,
                created=created,
            )
        # Paperless answers with the id of the consumption task as a string.
        return result if isinstance(result, dict) else {"task_id": result}

    async def update_document(
        id: int,
        title: str | None = None,
        tags: list[int] | None = None,
        correspondent: int | None = None,
        document_type: int | None = None,
        owner: int | None = None,
        custom_fields: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Update metadata of an existing document.

        Only the provided fields are updated (PATCH semantics), but ``tags``
        replaces the document's whole tag list; use ``add_tags`` and
        ``remove_tags`` to change single tags; ``custom_fields`` likewise
        replaces all custom fields. Paperless enforces edit permissions;
        insufficient rights return a ToolError. While a retention period runs,
        a change of ``custom_fields`` or ``document_type`` that would remove
        or bring forward the retention date is refused with
        ``retention_active``; nothing is changed.
        """
        if custom_fields is not None:
            ids = [item.get("field") for item in custom_fields]
            if len(ids) != len(set(ids)):
                # Paperless does not define which of two values it keeps.
                raise ToolError("invalid_input: custom_fields: a field is given more than once")
        async with client() as c:
            changes: dict[str, Any] = {}
            if custom_fields is not None:
                changes["custom_fields"] = custom_fields
            if document_type is not None:
                changes["document_type"] = document_type
            if changes:
                document = await api.get_document_fields(c, id, retention.DOCUMENT_FIELDS)
                try:
                    kept = await policy.shortened_by(c, document, changes)
                except retention.RetentionError as exc:
                    raise ToolError(exc.tool_message()) from None
                if kept is not None:
                    raise ToolError(
                        f"{retention.RETENTION_ACTIVE}: document {id} is kept until "
                        f"{kept.until} (retention {kept.source}); the change would end "
                        "its retention earlier; nothing was changed"
                    )
            return await api.update_document(  # type: ignore[no-any-return]
                c,
                id,
                title=title,
                tags=tags,
                correspondent=correspondent,
                document_type=document_type,
                owner=owner,
                custom_fields=custom_fields,
            )

    async def add_tags(id: int, tags: list[int]) -> dict[str, Any]:
        """Add tags (1 to 100 tag ids) to a document; its other tags stay.

        Repeating the call changes nothing. Paperless also adds the parent
        tags of a nested tag. Needs the right to change the document.
        """
        return await _change_tags(id, add=tags, remove=[])

    async def remove_tags(id: int, tags: list[int]) -> dict[str, Any]:
        """Remove tags (1 to 100 tag ids) from a document; its other tags stay.

        Removing a tag the document does not carry changes nothing. Paperless
        also removes the child tags of a nested tag. Needs the right to change
        the document.
        """
        return await _change_tags(id, add=[], remove=tags)

    async def _change_tags(doc_id: int, *, add: list[int], remove: list[int]) -> dict[str, Any]:
        tags = add or remove
        async with client() as c:
            # Checked first so that a refused call changes nothing and a document
            # the caller cannot see reads the same as one that does not exist.
            rows = await api.list_permission_rows(c, "/api/documents/", limit=1, ids=[doc_id])
            if rows is None:
                raise ToolError("forbidden")
            row = next((r for r in rows if r.get("id") == doc_id), None)
            if row is None:
                raise ToolError("not_found")
            if row.get("user_can_change") is not True:
                raise ToolError("forbidden")
            visible = await api.list_permission_rows(c, "/api/tags/", limit=len(tags), ids=tags)
            if visible is None:
                raise ToolError("forbidden")
            unknown = sorted(set(tags) - {r.get("id") for r in visible})
            if unknown:
                raise ToolError("unknown_tags: " + ", ".join(str(t) for t in unknown))
            result = await api.modify_tags(c, doc_id, add=add, remove=remove)
        answer: dict[str, Any] = {"id": doc_id, "added": add, "removed": remove}
        task_id = result.get("task_id") if isinstance(result, dict) else None
        if isinstance(task_id, str):
            answer["task_id"] = task_id
        return answer

    async def delete_document(id: int) -> dict[str, Any]:
        """Delete a document. Requires delete permission in Paperless.

        Callers confirm the right with ``check_access`` (right ``delete``) first.
        Refused with ``retention_active`` while the document's retention date
        (see ``get_document_metadata``) is today or later; nothing is deleted.
        """
        async with client() as c:
            document = await api.get_document_fields(c, id, retention.DOCUMENT_FIELDS)
            try:
                kept = await policy.evaluate(c, document)
            except retention.RetentionError as exc:
                raise ToolError(exc.tool_message()) from None
            if kept.active(policy.clock()):
                raise ToolError(
                    f"{retention.RETENTION_ACTIVE}: document {id} is kept until "
                    f"{kept.until} (retention {kept.source}); nothing was deleted"
                )
            return await api.delete_document(c, id)  # type: ignore[no-any-return]

    async def add_note(id: int, note: str) -> dict[str, Any]:
        """Add a note to a document and list the document's notes, the new one included.

        ``stored: true`` with a ``message`` means that the note is stored but the list
        could not be read again and may lack it; do not add the note again. The error
        ``note_unconfirmed`` means that it may be stored or not: check ``get_notes``.
        """
        async with client() as c:
            answered = await api.add_note(c, id, note)
            notes = await api.read_stored_notes(c, id)
        if notes is not None:
            return {"id": id, "notes": notes}
        return {"id": id, "notes": answered, "stored": True, "message": NOTE_STORED}

    async def create_tag(name: str, color: str | None = None) -> dict[str, Any]:
        """Create a new tag. ``color`` is a hex color string (e.g. ``#ff0000``)."""
        async with client() as c:
            return await api.create_tag(c, name=name, color=color)  # type: ignore[no-any-return]

    async def create_correspondent(name: str) -> dict[str, Any]:
        """Create a new correspondent."""
        async with client() as c:
            return await api.create_correspondent(c, name=name)  # type: ignore[no-any-return]

    # ---------------------------------------------------------------------------
    # Standard operations: the caller's own rights, ids and rights only
    # ---------------------------------------------------------------------------

    async def describe_access() -> dict[str, Any]:
        """Describe your own rights in Paperless: per kind of object (document, tag,
        correspondent) the ids you may read, write or delete. Ids and rights only,
        never titles or content; at most 500 objects per kind, newest documents first.
        """
        if not roles.admits(_require_claims()):
            return access.no_scopes()
        async with client() as c:
            return await access.describe_access(c)

    async def check_access(
        resources: list[int], right: Literal["read", "write", "delete"]
    ) -> dict[str, Any]:
        """Check one right on up to 100 documents by id: allowed or not for each, in
        the asked order. A document you cannot see is not allowed, whether it exists
        or not; no titles or content.
        """
        if not roles.admits(_require_claims()):
            return access.none_allowed(resources)
        async with client() as c:
            return await access.check_access(c, resources, right)

    tools: list[Callable[..., Any]] = [
        search_documents,
        get_document,
        get_document_metadata,
        get_document_content,
        download_document,
        list_tags,
        list_correspondents,
        list_document_types,
        list_custom_fields,
        get_notes,
        upload_document,
        update_document,
        add_tags,
        remove_tags,
        delete_document,
        add_note,
        create_tag,
        create_correspondent,
        describe_access,
        check_access,
    ]
    missing = set(OPERATIONS) - {fn.__name__ for fn in tools}
    if missing:  # pragma: no cover - a declared operation without a tool is a bug
        raise RuntimeError(f"declared operations without a tool: {sorted(missing)}")
    for fn in tools:
        mcp.add_tool(declared_tool(fn, hooks=hooks))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _claims() -> OIDCClaims | None:
    """The request's verified claims, placed in scope state by the auth middleware."""
    claims = getattr(get_http_request().state, STATE_CLAIMS, None)
    return claims if isinstance(claims, OIDCClaims) else None


def _require_claims() -> OIDCClaims:
    """The request's verified claims; refuses the call without them."""
    claims = _claims()
    if claims is None or not claims.preferred_username:
        logger.error("Tool invoked without valid OIDC claims in scope state")
        raise ToolError("authentication required")
    return claims


def _correlation_id() -> str:
    """The request's correlation id, accepted or created by the auth middleware."""
    request = get_http_request()
    value = getattr(request.state, STATE_CORRELATION_ID, None)
    if isinstance(value, str):
        return value
    # Only without the middleware (never in the assembled app).
    return correlation_id_from_headers(list(request.headers.items()))


def _instant(field: str, value: str | None) -> datetime | None:
    """An ISO 8601 date-time with a time zone; the declared pattern checks its form,
    this its calendar (no 30 February)."""
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            raise ValueError("no time zone")
        return parsed.astimezone(UTC)
    except (ValueError, OverflowError):  # overflow: before year 1 or after 9999 in UTC
        raise ToolError(f"invalid_input: {field}: format") from None
