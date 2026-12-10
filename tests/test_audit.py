"""Audit rows of tool calls: exactly one valid row per write or delete call, whether
allowed, denied or failed; none for reads; never a title, a note, content or the token;
a call whose row could not be recorded makes no change."""
from __future__ import annotations

import asyncio
import json
from datetime import date
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest
import respx
from conftest import PAPERLESS, error_text, make_settings

from audit.rows import validate_submission
from audit.sink import AuditConfigError
from auth.models import OIDCClaims
from mcp_app import audit_trail
from mcp_app.audit_trail import outcome, subject
from mcp_app.operations import OPERATIONS, load_declarations
from mcp_app.server import create_app
from paperless import retention

DOC = f"{PAPERLESS}/api/documents/12/"
PERSON = OIDCClaims(
    sub="4c0a9e1d-2b7f-4f53-9d0e-6a1c2b3d4e5f",
    preferred_username="anna",
    azp="librechat",
    session=True,
    iat=1765360000,
    auth_time=1765359000,
    exp=1765360300,
    checked_at=1765360060,
)
SERVICE = OIDCClaims(sub="service-account-svc-dms-import", preferred_username="svc-dms-import",
                     azp="svc-dms-import")


@pytest.fixture
def outbox(tmp_path: Path) -> Path:
    return tmp_path / "audit" / "mcp-paperless.jsonl"


def audited(outbox: Path, **overrides: Any) -> Any:
    return make_settings(None, audit_sink="file", audit_outbox=str(outbox), **overrides)


def rows(outbox: Path) -> list[dict[str, Any]]:
    if not outbox.exists():
        return []
    return [json.loads(line) for line in outbox.read_text(encoding="utf-8").splitlines()]


def only_row(outbox: Path) -> dict[str, Any]:
    found = rows(outbox)
    assert len(found) == 1, found
    validate_submission(found[0])
    return found[0]


# ---------------------------------------------------------------------------
# Declarations
# ---------------------------------------------------------------------------


def test_every_audited_operation_names_its_data_class_and_resource() -> None:
    for operation in load_declarations():
        assert operation.data_class_max in {"internal", "partner_contact", "professional_secret"}
        if operation.audited:
            assert operation.resource is not None, operation.name
    assert {op.name for op in OPERATIONS.values() if op.audited} == {
        "upload_document", "update_document", "add_tags", "remove_tags", "delete_document",
        "add_note", "create_tag", "create_correspondent",
    }


# ---------------------------------------------------------------------------
# One row per call
# ---------------------------------------------------------------------------


@respx.mock
async def test_an_allowed_delete_leaves_one_row(mcp_client, outbox: Path, monkeypatch) -> None:
    monkeypatch.setattr(retention, "today", lambda: date(2026, 12, 10))
    respx.get(DOC).mock(return_value=httpx.Response(
        200, json={"id": 12, "document_type": None, "created": "2020-01-01", "custom_fields": []}))
    delete = respx.delete(DOC).mock(return_value=httpx.Response(204))
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        result = await mcp.call("delete_document", {"id": 12},
                                headers={"X-Papaia-Correlation-Id": "c0a8-4e2f-91"})
    assert result["structuredContent"] == {"deleted": True}
    row = only_row(outbox)
    assert {k: v for k, v in row.items() if k != "time"} == {
        "format": "papaia.audit/1",
        "source_seq": 1,
        "correlation_id": "c0a8-4e2f-91",
        "writer": "mcp-paperless",
        "role": "server",
        "sub": PERSON.sub,
        "identity_kind": "person",
        "service_account": None,
        "azp": "librechat",
        "aud": "mcp-paperless",
        "catalog_id": "paperless.documents",
        "operation": "delete_document",
        "effect": "delete",
        "object_ref": {"type": "document", "id": "12"},
        "data_class": "professional_secret",
        "result": "allowed",
        "error_code": None,
        "event": "operation",
        "token_iat": 1765360000,
        "token_auth_time": 1765359000,
        "token_remaining_s": 240,
    }
    # Paperless sees the same correlation id.
    assert delete.calls.last.request.headers["x-papaia-correlation-id"] == "c0a8-4e2f-91"


@respx.mock
async def test_a_delete_refused_by_retention_is_a_denied_row(mcp_client, outbox: Path, monkeypatch) -> None:
    monkeypatch.setattr(retention, "today", lambda: date(2026, 12, 10))
    respx.get(DOC).mock(return_value=httpx.Response(200, json={
        "id": 12, "document_type": None, "created": "2020-01-01",
        "custom_fields": [{"field": 5, "value": "2036-12-31"}]}))
    respx.get(f"{PAPERLESS}/api/custom_fields/").mock(return_value=httpx.Response(
        200, json={"count": 1, "results": [{"id": 5, "name": "Retain until", "data_type": "date"}]}))
    delete = respx.delete(DOC).mock(return_value=httpx.Response(204))
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        text = error_text(await mcp.call("delete_document", {"id": 12}))
    assert text.startswith("retention_active:")
    assert delete.call_count == 0
    row = only_row(outbox)
    assert (row["result"], row["error_code"]) == ("denied", "retention_active")
    assert row["object_ref"] == {"type": "document", "id": "12"}


@respx.mock
async def test_a_forbidden_update_is_a_denied_row(mcp_client, outbox: Path) -> None:
    respx.patch(DOC).mock(return_value=httpx.Response(403))
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        assert error_text(await mcp.call("update_document", {"id": 12, "title": "Salary 2026"})) == "forbidden"
    row = only_row(outbox)
    assert (row["operation"], row["result"], row["error_code"]) == ("update_document", "denied", "forbidden")


@respx.mock
async def test_invalid_input_is_a_denied_row_without_an_object(mcp_client, outbox: Path) -> None:
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        error_text(await mcp.call("delete_document", {"id": "twelve"}))
    row = only_row(outbox)
    assert (row["result"], row["error_code"], row["object_ref"]) == ("denied", "invalid_input", None)


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        (httpx.Response(500), "paperless_status_500"),
        (httpx.Response(429), "paperless_status_429"),
        (httpx.ConnectError("refused"), "paperless_unreachable"),
        (httpx.ReadTimeout("slow"), "paperless_timeout"),
    ],
)
@respx.mock
async def test_a_failed_call_is_an_error_row(mcp_client, outbox: Path, answer: Any, code: str) -> None:
    route = respx.post(f"{PAPERLESS}/api/documents/12/notes/")
    if isinstance(answer, Exception):
        route.mock(side_effect=answer)
    else:
        route.mock(return_value=answer)
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        result = await mcp.call("add_note", {"id": 12, "note": "private remark"})
    assert result["isError"] is True
    row = only_row(outbox)
    assert (row["result"], row["error_code"]) == ("error", code)


@respx.mock
async def test_reads_and_checks_leave_no_row(mcp_client, outbox: Path) -> None:
    respx.get(DOC).mock(return_value=httpx.Response(200, json={"id": 12, "title": "x"}))
    respx.get(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(200, json={"count": 0, "results": []}))
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        await mcp.call("get_document", {"id": 12})
        await mcp.call("list_tags", {})
    assert rows(outbox) == []


@respx.mock
async def test_creates_name_the_created_object(mcp_client, outbox: Path) -> None:
    respx.post(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(201, json={"id": 31, "name": "Payroll"}))
    respx.post(f"{PAPERLESS}/api/documents/post_document/").mock(
        return_value=httpx.Response(200, json="0b5c7a3e-9a4f-4f4e-8a59-1d2c3b4a5f60"))
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        await mcp.call("create_tag", {"name": "Payroll"})
        await mcp.call("upload_document", {"file_base64": "JVBERg==", "filename": "salary.pdf",
                                           "title": "Salary statement"})
    first, second = rows(outbox)
    assert (first["object_ref"], first["data_class"]) == ({"type": "tag", "id": "31"}, "internal")
    assert second["object_ref"] == {"type": "task", "id": "0b5c7a3e-9a4f-4f4e-8a59-1d2c3b4a5f60"}
    assert [first["source_seq"], second["source_seq"]] == [1, 2]
    # Each call has its own generated correlation id (UUIDv7).
    assert first["correlation_id"] != second["correlation_id"]
    assert first["correlation_id"][14] == "7"


@respx.mock
async def test_no_title_note_or_token_reaches_the_row(mcp_client, outbox: Path) -> None:
    respx.patch(DOC).mock(return_value=httpx.Response(200, json={"id": 12, "title": "Secret merger plan"}))
    respx.post(f"{PAPERLESS}/api/documents/12/notes/").mock(return_value=httpx.Response(200, json=[]))
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        await mcp.call("update_document", {"id": 12, "title": "Secret merger plan"})
        await mcp.call("add_note", {"id": 12, "note": "call the notary on Monday"})
    text = outbox.read_text(encoding="utf-8")
    for leaked in ("Secret merger plan", "notary", "anna", "test-token"):
        assert leaked not in text
    assert len(rows(outbox)) == 2


@respx.mock
async def test_a_service_account_names_itself(mcp_client, outbox: Path) -> None:
    respx.post(f"{PAPERLESS}/api/correspondents/").mock(return_value=httpx.Response(201, json={"id": 4}))
    async with mcp_client(audited(outbox), claims=SERVICE) as mcp:
        await mcp.call("create_correspondent", {"name": "Example Ltd"})
    row = only_row(outbox)
    assert (row["identity_kind"], row["service_account"], row["azp"]) == (
        "service", "svc-dms-import", "svc-dms-import",
    )
    assert row["token_iat"] is None and row["token_remaining_s"] is None
    assert row["data_class"] == "partner_contact"


@respx.mock
async def test_missing_or_odd_identity_claims_never_become_null(mcp_client, outbox: Path) -> None:
    respx.post(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(201, json={"id": 31}))
    claims = OIDCClaims(sub="user with spaces", preferred_username="anna", azp=None, session=True)
    async with mcp_client(audited(outbox), claims=claims) as mcp:
        await mcp.call("create_tag", {"name": "x"},
                       headers={"X-Papaia-Correlation-Id": "not acceptable!"})
    row = only_row(outbox)
    assert row["sub"].startswith("sha256:") and len(row["sub"]) == 71
    assert (row["azp"], row["identity_kind"], row["service_account"]) == ("unknown", "person", None)
    assert row["correlation_id"] != "not acceptable!"


@respx.mock
async def test_without_a_session_the_caller_is_a_service(mcp_client, outbox: Path) -> None:
    respx.post(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(201, json={"id": 31}))
    claims = OIDCClaims(sub="u-1", preferred_username="anna", azp="librechat", session=False)
    async with mcp_client(audited(outbox), claims=claims) as mcp:
        await mcp.call("create_tag", {"name": "x"})
    row = only_row(outbox)
    assert (row["identity_kind"], row["service_account"]) == ("service", "librechat")


@respx.mock
async def test_concurrent_calls_number_their_rows_gaplessly(mcp_client, outbox: Path) -> None:
    respx.post(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(201, json={"id": 31}))
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        await asyncio.gather(*(mcp.call("create_tag", {"name": f"t{i}"}) for i in range(20)))
    found = rows(outbox)
    assert sorted(r["source_seq"] for r in found) == list(range(1, 21))
    for row in found:
        validate_submission(row)


# ---------------------------------------------------------------------------
# Failure of the audit itself
# ---------------------------------------------------------------------------


@respx.mock
async def test_an_unusable_outbox_refuses_the_change(mcp_client, outbox: Path, caplog) -> None:
    delete = respx.delete(DOC).mock(return_value=httpx.Response(204))
    respx.get(DOC).mock(return_value=httpx.Response(
        200, json={"id": 12, "document_type": None, "created": "2020-01-01", "custom_fields": []}))
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        outbox.write_bytes(b'{"source_seq": 1')  # damaged after the start
        text = error_text(await mcp.call("delete_document", {"id": 12}))
    assert text.startswith("audit_unavailable:")
    assert delete.call_count == 0
    assert "Audit outbox unusable" in caplog.text


@respx.mock
async def test_a_row_lost_after_the_call_is_logged_and_the_answer_stands(
    mcp_client, outbox: Path, monkeypatch, caplog
) -> None:
    respx.post(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(201, json={"id": 31}))
    monkeypatch.setattr(audit_trail, "event_time", lambda: "not a time")
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        result = await mcp.call("create_tag", {"name": "x"})
    assert result["structuredContent"] == {"id": 31}
    assert rows(outbox) == []
    assert "Audit row of create_tag not recorded: audit row rejected: $.time: format" in caplog.text


async def test_off_by_default_leaves_nothing(mcp_client, tmp_path: Path) -> None:
    with respx.mock:
        respx.post(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(201, json={"id": 31}))
        async with mcp_client(make_settings(None), claims=PERSON) as mcp:
            result = await mcp.call("create_tag", {"name": "x"})
            # Without auditing an unusable correlation id is not replaced.
            route = respx.post(f"{PAPERLESS}/api/correspondents/").mock(
                return_value=httpx.Response(201, json={"id": 4}))
            await mcp.call("create_correspondent", {"name": "x"})
    assert result["structuredContent"] == {"id": 31}
    assert "x-papaia-correlation-id" not in route.calls.last.request.headers
    assert list(tmp_path.iterdir()) == []


def test_a_configured_sink_that_cannot_work_stops_the_start() -> None:
    with pytest.raises(AuditConfigError, match="AUDIT_SINK=file needs AUDIT_OUTBOX"):
        create_app(make_settings(None, audit_sink="file"))


@respx.mock
async def test_stdout_sink_carries_rows_only(mcp_client, capsys) -> None:
    respx.post(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(201, json={"id": 31}))
    async with mcp_client(make_settings(None, audit_sink="stdout"), claims=PERSON) as mcp:
        await mcp.call("create_tag", {"name": "x"})
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    validate_submission(json.loads(lines[0]))


def test_the_former_sink_name_stderr_is_refused() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        make_settings(None, audit_sink="stderr")


async def test_the_delivery_runs_with_the_app(mcp_client, outbox: Path, tmp_path: Path, monkeypatch) -> None:
    from audit import sink as sink_module

    sent: list[bytes] = []

    def ingest(body: bytes) -> bytes:
        sent.append(body)
        seqs = [json.loads(line)["source_seq"] for line in body.splitlines()]
        return json.dumps({"acknowledged": [{"source_seq": s, "seq": s} for s in seqs]}).encode()

    monkeypatch.setattr(sink_module, "check_client_dir", lambda directory: None)
    monkeypatch.setattr(sink_module, "HttpsIngest", lambda url, directory: ingest)
    settings = make_settings(None, audit_sink="papaia", audit_outbox=str(outbox),
                             audit_ingest_url="https://papaia-audit:8443/v1/ingest",
                             audit_client_dir=str(tmp_path / "client"))
    with respx.mock:
        respx.post(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(201, json={"id": 31}))
        async with mcp_client(settings, claims=PERSON) as mcp:
            await mcp.call("create_tag", {"name": "x"})
            for _ in range(500):
                if sent and outbox.read_bytes() == b"":
                    break
                await asyncio.sleep(0.01)
    assert len(sent) == 1
    validate_submission(json.loads(sent[0]))
    assert outbox.read_bytes() == b""


# ---------------------------------------------------------------------------
# Pieces
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (None, ("allowed", None)),
        (ValueError("boom"), ("error", "internal_error")),
        (RuntimeError(), ("error", "internal_error")),
    ],
)
def test_outcome(error: BaseException | None, expected: tuple[str, str | None]) -> None:
    assert outcome(error) == expected


def test_tool_errors_map_to_codes() -> None:
    from fastmcp.exceptions import ToolError

    assert outcome(ToolError("paperless_gate_refused: the gate ...")) == ("error", "paperless_gate_refused")
    assert outcome(ToolError("paperless_unknown_user: ...")) == ("denied", "paperless_unknown_user")
    assert outcome(ToolError("file_base64 is not valid base64")) == ("denied", "refused")
    assert outcome(ToolError("download exceeds limit")) == ("denied", "refused")


def test_subject_keeps_ids_and_pseudonymises_the_rest() -> None:
    assert subject("4c0a9e1d-2b7f") == "4c0a9e1d-2b7f"
    assert subject("f:realm:anna") == "f:realm:anna"
    assert subject("").startswith("sha256:")
    assert subject("eyJhbGciOiJIUzI1NiJ9.e30").startswith("sha256:")



class _Recorder:
    def __init__(self) -> None:
        self.recorded: list[tuple[str, BaseException | None]] = []

    async def ready(self) -> None:
        return None

    async def record(self, operation: Any, arguments: Any, result: Any, error: Any) -> None:
        # Awaits like the real recorder (a thread hop); must survive the cancellation.
        await asyncio.sleep(0.01)
        self.recorded.append((operation.name, error))


async def test_a_cancelled_call_still_leaves_its_row() -> None:
    from mcp_app.operations import declared_tool

    started, deleted = asyncio.Event(), asyncio.Event()

    async def delete_document(id: int) -> dict[str, Any]:
        deleted.set()  # Paperless already deleted it when the caller goes away
        started.set()
        await asyncio.sleep(10)
        return {"deleted": True}

    recorder = _Recorder()
    tool = declared_tool(delete_document, recorder=recorder)
    # A cancel scope, as the server cancels a request: every later await of the
    # cancelled task is cancelled too, unless shielded.
    async with anyio.create_task_group() as group:
        group.start_soon(tool.run, {"id": 12})
        await started.wait()
        group.cancel_scope.cancel()
    assert deleted.is_set()
    assert len(recorder.recorded) == 1
    name, error = recorder.recorded[0]
    assert name == "delete_document" and isinstance(error, asyncio.CancelledError)
    assert outcome(error) == ("error", "cancelled")


@respx.mock
async def test_any_failure_of_the_row_after_the_call_keeps_the_answer(
    mcp_client, outbox: Path, monkeypatch, caplog
) -> None:
    from audit.sink import FileSink

    def broken(self: Any, row: dict[str, Any]) -> int:
        raise PermissionError(13, "Permission denied", "/secret/row/text")

    monkeypatch.setattr(FileSink, "record", broken)
    respx.post(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(201, json={"id": 31}))
    respx.post(f"{PAPERLESS}/api/documents/12/notes/").mock(return_value=httpx.Response(500))
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        assert (await mcp.call("create_tag", {"name": "x"}))["structuredContent"] == {"id": 31}
        # A failed call keeps its own error, not the audit failure.
        failed = await mcp.call("add_note", {"id": 12, "note": "n"})
    assert failed["isError"] is True and "PermissionError" not in error_text(failed)
    assert "Audit row of create_tag not recorded: PermissionError" in caplog.text
    assert "Audit row of add_note not recorded: PermissionError" in caplog.text
    assert "/secret/row/text" not in caplog.text


@respx.mock
async def test_any_failure_of_the_check_refuses_the_change(
    mcp_client, outbox: Path, monkeypatch, caplog
) -> None:
    from audit.sink import FileSink

    def broken(self: Any) -> None:
        raise OSError(5, "Input/output error")

    delete = respx.delete(DOC).mock(return_value=httpx.Response(204))
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        monkeypatch.setattr(FileSink, "check", broken)
        text = error_text(await mcp.call("delete_document", {"id": 12}))
    assert text.startswith("audit_unavailable:")
    assert delete.call_count == 0
    assert "Audit outbox unusable (OSError)" in caplog.text


@pytest.mark.parametrize("status", [400, 409, 413])
@respx.mock
async def test_paperless_refusing_the_request_is_a_denied_row(mcp_client, outbox: Path, status: int) -> None:
    respx.post(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(status, json={"name": ["exists"]}))
    async with mcp_client(audited(outbox), claims=PERSON) as mcp:
        assert (await mcp.call("create_tag", {"name": "Payroll"}))["isError"] is True
    row = only_row(outbox)
    assert (row["result"], row["error_code"]) == ("denied", f"paperless_status_{status}")
