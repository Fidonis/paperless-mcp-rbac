"""papaia.audit/1 rows: one per call, through the kit's writer, with a standard error copy."""
from __future__ import annotations

import asyncio
import datetime as dt
import io
import json
import os
import stat
import threading
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
from conftest import PAPERLESS, McpClient, error_text, make_settings
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastmcp.exceptions import ToolError
from papaia_kit.audit import validate_event
from papaia_kit.audit.transport import IngestError
from papaia_kit.audit.writer import FileAuditWriter

from auth.models import OIDCClaims
from auth.oidc import OIDCValidator, _extract_claims
from config import Settings
from mcp_app.audit import AuditTrail, identity_fields
from mcp_app.operations import OPERATIONS, declared_tool, outcome_of
from mcp_app.server import catalog_id, create_app

NOW = 1_800_000_000
PERSON = OIDCClaims(
    sub="4b0c8f3e-1d2a-4c5b-9e6f-7a8b9c0d1e2f",
    preferred_username="anna",
    azp="librechat",
    aud="mcp-paperless",
    sid="session-1",
    iat=NOW - 60,
    auth_time=NOW - 600,
    exp=NOW + 240,
)


class MemoryOutbox:
    """Stands in for FileAuditWriter: keeps the rows it is handed."""

    def __init__(self, fail: bool = False) -> None:
        self.rows: list[dict[str, Any]] = []
        self.fail = fail

    def record(self, event: Mapping[str, Any]) -> int:
        if self.fail:
            raise OSError("disk full")
        self.rows.append(dict(event))
        return len(self.rows)

    def run(self, stop: threading.Event) -> None:
        stop.wait()


def _trail(outbox: MemoryOutbox | None = None) -> tuple[AuditTrail, io.StringIO]:
    stream = io.StringIO()
    trail = AuditTrail(
        writer="mcp-paperless", catalog_id=catalog_id(), outbox=outbox or MemoryOutbox(),
        stream=stream,
    )
    return trail, stream


def _lines(stream: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines()]


@pytest.fixture
def audited(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Any]:
    """``async with audited(trail, claims) as client`` over the real app."""

    @asynccontextmanager
    async def connect(
        trail: AuditTrail, claims: OIDCClaims = PERSON, settings: Settings | None = None
    ) -> AsyncIterator[McpClient]:
        monkeypatch.setattr(OIDCValidator, "validate", AsyncMock(return_value=claims))
        app = create_app(settings or make_settings(None), audit=trail)
        transport = httpx.ASGITransport(app=app)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=transport, base_url="http://testserver") as http,
        ):
            client = McpClient(http)
            await client.initialize()
            yield client

    return connect


# ---------------------------------------------------------------------------
# One row per call
# ---------------------------------------------------------------------------


@respx.mock
async def test_every_call_writes_one_valid_row_to_outbox_and_stderr(audited) -> None:
    respx.get(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(200, json={"results": []}))
    respx.get(f"{PAPERLESS}/api/documents/5/").mock(
        return_value=httpx.Response(200, json={"id": 5, "title": "Lease Anna"})
    )
    respx.post(f"{PAPERLESS}/api/documents/5/notes/").mock(
        return_value=httpx.Response(200, json=[{"id": 1, "note": "pay rent"}])
    )
    outbox = MemoryOutbox()
    trail, stream = _trail(outbox)
    async with audited(trail) as mcp:
        await mcp.call("list_tags", {})
        await mcp.call("get_document", {"id": 5})
        await mcp.call("add_note", {"id": 5, "note": "pay rent"})
    assert [r["operation"] for r in outbox.rows] == ["list_tags", "get_document", "add_note"]
    assert [r["effect"] for r in outbox.rows] == ["read", "read", "write"]
    assert _lines(stream) == outbox.rows
    for row in outbox.rows:
        validate_event({**row, "source_seq": 1})
        assert row["result"] == "allowed"
        assert row["catalog_id"] == "paperless.documents"
        assert row["writer"] == "mcp-paperless"
        assert row["role"] == "server" and row["event"] == "operation"
    assert outbox.rows[0].get("object_ref") is None
    assert outbox.rows[1]["object_ref"] == {"type": "document", "id": "5"}
    # Identifiers only: no title, note or user name in any row.
    text = stream.getvalue()
    for value in ("Lease Anna", "pay rent", "anna", "test-token"):
        assert value not in text


@respx.mock
async def test_row_carries_identity_token_times_and_correlation_id(
    audited, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mcp_app.audit.time.time", lambda: float(NOW))
    respx.get(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(200, json={"results": []}))
    outbox = MemoryOutbox()
    trail, _ = _trail(outbox)
    async with audited(trail) as mcp:
        await mcp.call("list_tags", {}, headers={"X-Papaia-Correlation-Id": "cid-42"})
    (row,) = outbox.rows
    assert row["correlation_id"] == "cid-42"
    assert respx.calls.last.request.headers["X-Papaia-Correlation-Id"] == "cid-42"
    assert row["sub"] == PERSON.sub
    assert row["identity_kind"] == "person" and row["service_account"] is None
    assert row["azp"] == "librechat" and row["aud"] == "mcp-paperless"
    assert row["token_iat"] == NOW - 60
    assert row["token_auth_time"] == NOW - 600
    assert row["token_remaining_s"] == 240
    assert row["time"] == "2027-01-15T08:00:00.000Z"
    assert row["detail"]["duration_ms"] >= 0


@respx.mock
async def test_row_gets_a_new_correlation_id_for_an_invalid_one(audited) -> None:
    respx.get(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(200, json={"results": []}))
    outbox = MemoryOutbox()
    trail, _ = _trail(outbox)
    async with audited(trail) as mcp:
        await mcp.call("list_tags", {}, headers={"X-Papaia-Correlation-Id": "bad value!"})
    (row,) = outbox.rows
    assert row["correlation_id"] != "bad value!"
    assert respx.calls.last.request.headers["X-Papaia-Correlation-Id"] == row["correlation_id"]


@respx.mock
async def test_service_account_row(audited) -> None:
    respx.get(f"{PAPERLESS}/api/tags/").mock(return_value=httpx.Response(200, json={"results": []}))
    service = OIDCClaims(sub="svc-sub", preferred_username="service-account-svc-flow-events",
                         azp="svc-flow-events", aud="mcp-paperless")
    outbox = MemoryOutbox()
    trail, _ = _trail(outbox)
    async with audited(trail, service) as mcp:
        await mcp.call("list_tags", {})
    (row,) = outbox.rows
    assert row["identity_kind"] == "service"
    assert row["service_account"] == "svc-flow-events" == row["azp"]


def test_identity_of_a_token_the_format_cannot_hold() -> None:
    claims = OIDCClaims(sub="anna müller", azp="bad azp!", sid="s")
    fields = identity_fields(claims, NOW)
    assert fields["sub"].startswith("sha256:")
    assert fields["azp"] == "unknown"
    assert fields["token_remaining_s"] is None


def test_claims_keep_what_the_row_needs_and_nothing_else() -> None:
    claims = _extract_claims({
        "sub": "s1", "preferred_username": "anna", "azp": "librechat",
        "aud": ["mcp-paperless"], "sid": "sid-1", "iat": 1, "auth_time": 2, "exp": 3,
        "email": "anna@example.com",
    })
    assert claims.model_dump() == {
        "sub": "s1", "preferred_username": "anna", "azp": "librechat", "aud": "mcp-paperless",
        "sid": "sid-1", "iat": 1, "auth_time": 2, "exp": 3,
        # For the role check of the tools (test_roles.py), never in a row.
        "roles": frozenset(), "service_account": False,
    }
    several = _extract_claims({"sub": "s1", "aud": ["mcp-paperless", "x"], "iat": True})
    assert several.aud is None and several.iat is None


# ---------------------------------------------------------------------------
# Outcomes
# ---------------------------------------------------------------------------


@respx.mock
@pytest.mark.parametrize(
    ("answer", "result", "code"),
    [
        (httpx.Response(403), "denied", "forbidden"),
        (httpx.Response(404), "denied", "not_found"),
        (httpx.Response(403, json={"error": "paperless_unknown_user"}), "denied",
         "paperless_unknown_user"),
        (httpx.Response(409), "denied", "paperless_http_409"),
        (httpx.Response(429), "error", "paperless_http_429"),
        (httpx.Response(500), "error", "paperless_http_500"),
        (httpx.ConnectError("refused"), "error", "paperless_unreachable"),
        (httpx.ReadTimeout("slow"), "error", "paperless_timeout"),
    ],
)
async def test_outcome_of_a_paperless_answer(audited, answer: Any, result: str, code: str) -> None:
    # The retention check reads the document first; it carries no retention date.
    respx.get(f"{PAPERLESS}/api/documents/9/").mock(
        return_value=httpx.Response(
            200, json={"id": 9, "document_type": None, "created": "2020-01-01", "custom_fields": []}
        )
    )
    route = respx.delete(f"{PAPERLESS}/api/documents/9/")
    if isinstance(answer, Exception):
        route.mock(side_effect=answer)
    else:
        route.mock(return_value=answer)
    outbox = MemoryOutbox()
    trail, _ = _trail(outbox)
    async with audited(trail) as mcp:
        answer_of_call = await mcp.call("delete_document", {"id": 9})
    assert answer_of_call.get("isError") is True
    (row,) = outbox.rows
    assert (row["result"], row["error_code"], row["effect"]) == (result, code, "delete")
    assert row["object_ref"] == {"type": "document", "id": "9"}


async def test_invalid_input_is_a_denied_row(audited) -> None:
    outbox = MemoryOutbox()
    trail, _ = _trail(outbox)
    async with audited(trail) as mcp:
        result = await mcp.call("add_note", {"id": 1, "note": ""})
    assert error_text(result).startswith("invalid_input")
    (row,) = outbox.rows
    assert (row["result"], row["error_code"]) == ("denied", "invalid_input")


async def test_unusable_gate_secret_is_an_error_row(audited, tmp_path: Path) -> None:
    outbox = MemoryOutbox()
    trail, _ = _trail(outbox)
    async with audited(trail, settings=make_settings(tmp_path / "missing")) as mcp:
        await mcp.call("list_tags", {})
    (row,) = outbox.rows
    assert (row["result"], row["error_code"]) == ("error", "paperless_gate_secret_unavailable")


@respx.mock
async def test_a_running_retention_is_a_denied_row(audited) -> None:
    respx.get(f"{PAPERLESS}/api/documents/9/").mock(
        return_value=httpx.Response(200, json={
            "id": 9, "document_type": None, "created": "2020-01-01",
            "custom_fields": [{"field": 5, "value": "2999-12-31"}],
        })
    )
    respx.get(f"{PAPERLESS}/api/custom_fields/").mock(
        return_value=httpx.Response(200, json={
            "count": 1, "results": [{"id": 5, "name": "Retain until", "data_type": "date"}],
        })
    )
    delete = respx.delete(f"{PAPERLESS}/api/documents/9/").mock(return_value=httpx.Response(204))
    outbox = MemoryOutbox()
    trail, _ = _trail(outbox)
    async with audited(trail) as mcp:
        result = await mcp.call("delete_document", {"id": 9})
    assert error_text(result).startswith("retention_active")
    assert delete.call_count == 0
    (row,) = outbox.rows
    assert (row["result"], row["error_code"], row["effect"]) == ("denied", "retention_active", "delete")
    assert row["object_ref"] == {"type": "document", "id": "9"}


def _tag_routes(visible_tags: list[int]) -> None:
    respx.get(f"{PAPERLESS}/api/documents/").mock(
        return_value=httpx.Response(200, json={
            "count": 1, "next": None, "results": [{"id": 9, "user_can_change": True}],
        })
    )
    respx.get(f"{PAPERLESS}/api/tags/").mock(
        return_value=httpx.Response(200, json={
            "count": len(visible_tags), "next": None,
            "results": [{"id": t, "user_can_change": True} for t in visible_tags],
        })
    )
    respx.post(f"{PAPERLESS}/api/documents/bulk_edit/").mock(
        return_value=httpx.Response(200, json={"result": "OK"})
    )


@respx.mock
async def test_tag_edits_write_rows_on_their_document(audited) -> None:
    _tag_routes([3])
    outbox = MemoryOutbox()
    trail, _ = _trail(outbox)
    async with audited(trail) as mcp:
        assert (await mcp.call("add_tags", {"id": 9, "tags": [3]})).get("isError") is not True
        assert (await mcp.call("remove_tags", {"id": 9, "tags": [3]})).get("isError") is not True
        unknown = await mcp.call("add_tags", {"id": 9, "tags": [3, 4]})
    assert error_text(unknown) == "unknown_tags: 4"
    assert [(r["operation"], r["effect"], r["result"], r.get("error_code")) for r in outbox.rows] == [
        ("add_tags", "write", "allowed", None),
        ("remove_tags", "write", "allowed", None),
        ("add_tags", "write", "denied", "unknown_tags"),
    ]
    assert all(r["object_ref"] == {"type": "document", "id": "9"} for r in outbox.rows)


@respx.mock
async def test_filtered_search_and_custom_fields_write_read_rows(audited) -> None:
    respx.get(f"{PAPERLESS}/api/documents/").mock(
        return_value=httpx.Response(200, json={"count": 0, "next": None, "results": []})
    )
    respx.get(f"{PAPERLESS}/api/custom_fields/").mock(
        return_value=httpx.Response(200, json={"count": 0, "next": None, "results": []})
    )
    outbox = MemoryOutbox()
    trail, stream = _trail(outbox)
    async with audited(trail) as mcp:
        await mcp.call("search_documents", {"query": "lease anna", "inbox": True, "tags_all": [3]})
        await mcp.call("list_custom_fields", {})
    assert [(r["operation"], r["effect"], r["result"]) for r in outbox.rows] == [
        ("search_documents", "read", "allowed"),
        ("list_custom_fields", "read", "allowed"),
    ]
    assert all("object_ref" not in r or r["object_ref"] is None for r in outbox.rows)
    assert "lease anna" not in stream.getvalue()


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (None, ("allowed", None)),
        (ToolError("file_base64 is not valid base64"), ("denied", "invalid_input")),
        (ToolError("file_too_large: at most 5 bytes"), ("denied", "file_too_large")),
        (ToolError("download exceeds limit of 1 bytes (got 2 bytes)"), ("denied", "too_large")),
        (ToolError("authentication required"), ("denied", "unauthenticated")),
        (ToolError("paperless_gate_refused: rotation"), ("error", "paperless_gate_refused")),
        (ToolError("note_unconfirmed: may be stored"), ("error", "note_unconfirmed")),
        (ToolError("something else"), ("denied", "refused")),
        (asyncio.CancelledError(), ("error", "cancelled")),
        (RuntimeError("boom"), ("error", "internal")),
    ],
)
def test_outcome_codes_are_fixed_words(exc: BaseException | None, expected: Any) -> None:
    assert outcome_of(exc) == expected


async def test_a_cancelled_call_still_writes_its_row() -> None:
    started = asyncio.Event()
    seen: list[tuple[str, str | None]] = []

    async def list_tags() -> dict[str, Any]:
        started.set()
        await asyncio.sleep(60)
        return {}

    class Hooks:
        def refuse(self, operation: Any) -> None:
            return None

        def before(self, operation: Any) -> None:
            pass

        async def after(self, operation, arguments, result, error_code, duration_ms) -> None:
            await asyncio.sleep(0)
            seen.append((result, error_code))

    tool = declared_tool(list_tags, OPERATIONS["list_tags"], Hooks())
    task = asyncio.create_task(tool.run({}))
    async with asyncio.timeout(10):
        await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(0.01)
    assert seen == [("error", "cancelled")]


# ---------------------------------------------------------------------------
# Audit failures never replace the answer
# ---------------------------------------------------------------------------


@respx.mock
async def test_outbox_failure_keeps_the_answer(audited, caplog: pytest.LogCaptureFixture) -> None:
    respx.get(f"{PAPERLESS}/api/tags/").mock(
        return_value=httpx.Response(200, json={"results": [{"id": 1}]})
    )
    trail, stream = _trail(MemoryOutbox(fail=True))
    async with audited(trail) as mcp:
        result = await mcp.call("list_tags", {})
    assert result.get("isError") is not True
    assert result["structuredContent"]["results"] == [{"id": 1}]
    assert len(_lines(stream)) == 1  # the standard error copy is still there
    assert "audit row not stored in the outbox (OSError)" in caplog.text
    assert "disk full" not in caplog.text


async def test_invalid_row_is_dropped_without_its_values(caplog: pytest.LogCaptureFixture) -> None:
    outbox = MemoryOutbox()
    trail, stream = _trail(outbox)
    row = trail.row(PERSON, correlation_id="cid", operation="list_tags", effect="read",
                    result="allowed")
    row["title"] = "Lease Anna"
    await trail.record(row)
    assert outbox.rows == [] and stream.getvalue() == ""
    assert "breaks papaia.audit/1" in caplog.text
    assert "Lease Anna" not in caplog.text


async def test_stderr_copy_can_be_switched_off() -> None:
    outbox = MemoryOutbox()
    stream = io.StringIO()
    trail = AuditTrail(writer="mcp-paperless", catalog_id="paperless.documents",
                       stderr=False, outbox=outbox, stream=stream)
    await trail.record(trail.row(PERSON, correlation_id="cid", operation="list_tags",
                                 effect="read", result="allowed"))
    assert len(outbox.rows) == 1 and stream.getvalue() == ""


# ---------------------------------------------------------------------------
# Settings, outbox file and delivery
# ---------------------------------------------------------------------------


def test_without_ingest_settings_the_trail_writes_stderr_only() -> None:
    trail = AuditTrail.from_settings(make_settings(None), "paperless.documents")
    assert trail.outbox is None
    trail.start()  # nothing to start
    trail.stop()


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"audit_url": "https://papaia-audit:8443/v1/ingest"}, "AUDIT_URL needs AUDIT_CA_FILE"),
        ({"audit_cert_file": "/run/a/client.crt"}, "need AUDIT_URL"),
    ],
)
def test_ingest_settings_come_together(values: dict[str, str], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        Settings(oidc_issuer_url="https://kc.example/realms/t", **values)


def test_empty_ingest_variables_mean_unset() -> None:
    settings = Settings(oidc_issuer_url="https://kc.example/realms/t", audit_url="",
                        audit_cert_file=" ", audit_key_file="", audit_ca_file="")
    assert settings.audit_url is None and settings.audit_cert_file is None


def _pki(tmp_path: Path) -> dict[str, str]:
    """A CA and a client certificate signed by it, as the platform PKI issues them."""
    now = dt.datetime.now(dt.UTC)

    def certificate(subject: str, key: Any, issuer: str, issuer_key: Any, ca: bool) -> bytes:
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .sign(issuer_key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.PEM)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    client_key = ec.generate_private_key(ec.SECP256R1())
    files = {
        "ca": certificate("test ca", ca_key, "test ca", ca_key, True),
        "cert": certificate("mcp-paperless", client_key, "test ca", ca_key, False),
        "key": client_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    }
    paths = {}
    for name, content in files.items():
        path = tmp_path / f"{name}.pem"
        path.write_bytes(content)
        paths[name] = str(path)
    return paths


def _ingest_settings(tmp_path: Path, outbox: Path) -> Settings:
    pki = _pki(tmp_path)
    return Settings(
        oidc_issuer_url="https://kc.example/realms/t",
        paperless_url=PAPERLESS,
        audit_url="https://papaia-audit:8443/v1/ingest",
        audit_cert_file=pki["cert"],
        audit_key_file=pki["key"],
        audit_ca_file=pki["ca"],
        audit_outbox_file=str(outbox),
    )


async def test_ingest_settings_give_a_private_outbox_file(tmp_path: Path) -> None:
    outbox_file = tmp_path / "audit" / "outbox.sqlite3"
    trail = AuditTrail.from_settings(_ingest_settings(tmp_path, outbox_file), "paperless.documents")
    assert isinstance(trail.outbox, FileAuditWriter)
    assert stat.S_IMODE(os.stat(outbox_file).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(outbox_file.parent).st_mode) == 0o700
    await trail.record(trail.row(PERSON, correlation_id="cid", operation="list_tags",
                                 effect="read", result="allowed"))
    assert trail.outbox.status().depth == 1


def test_unusable_client_certificate_stops_the_start(tmp_path: Path) -> None:
    settings = _ingest_settings(tmp_path, tmp_path / "outbox.sqlite3")
    Path(settings.audit_key_file or "").write_text("not a key", encoding="ascii")
    with pytest.raises(ValueError, match="cannot load the client certificate"):
        AuditTrail.from_settings(settings, "paperless.documents")


class AckingTransport:
    """The ingest: acknowledges every line it receives with a seq of its own."""

    def __init__(self) -> None:
        self.bodies: list[bytes] = []

    def send(self, body: bytes) -> bytes:
        self.bodies.append(body)
        lines = [json.loads(line) for line in body.splitlines()]
        acks = [{"source_seq": line["source_seq"], "seq": 100 + line["source_seq"]}
                for line in lines]
        return json.dumps({"acknowledged": acks}).encode()


async def test_rows_are_delivered_in_order_and_leave_the_outbox(tmp_path: Path) -> None:
    transport = AckingTransport()
    writer = FileAuditWriter(tmp_path / "audit" / "outbox.sqlite3", transport, idle_interval=0.01)
    trail = AuditTrail(writer="mcp-paperless", catalog_id="paperless.documents", stderr=False,
                       outbox=writer)
    for operation in ("list_tags", "get_document"):
        await trail.record(trail.row(PERSON, correlation_id="cid", operation=operation,
                                     effect="read", result="allowed"))
    trail.start()
    for _ in range(200):
        if writer.status().depth == 0:
            break
        await asyncio.sleep(0.01)
    trail.stop()
    assert writer.status().depth == 0
    sent = [json.loads(line) for body in transport.bodies for line in body.splitlines()]
    assert [(r["source_seq"], r["operation"]) for r in sent] == [
        (1, "list_tags"), (2, "get_document")
    ]


class RefusingTransport(AckingTransport):
    """Stores the rows before the refused one; 422 once that row comes first."""

    def send(self, body: bytes) -> bytes:
        accepted: list[bytes] = []
        for line in body.splitlines():
            if json.loads(line)["operation"] == "get_document":
                break
            accepted.append(line)
        if not accepted:
            code = "audit.invalid_submission"
            raise IngestError("rejected", f"status 422 {code}", status=422, code=code)
        return super().send(b"\n".join(accepted))


async def test_a_row_refused_for_good_does_not_hold_back_later_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    transport = RefusingTransport()
    monkeypatch.setattr("mcp_app.audit.HttpsIngestTransport", lambda **_: transport)
    settings = _ingest_settings(tmp_path, tmp_path / "audit" / "outbox.sqlite3")
    trail = AuditTrail.from_settings(settings, "paperless.documents")
    assert isinstance(trail.outbox, FileAuditWriter)
    for operation in ("list_tags", "get_document", "list_correspondents"):
        await trail.record(trail.row(PERSON, correlation_id="cid", operation=operation,
                                     effect="read", result="allowed"))
    for _ in range(10):
        if trail.outbox.status().depth == 0:
            break
        trail.outbox.deliver_once()
    sent = [json.loads(line) for body in transport.bodies for line in body.splitlines()]
    assert [(r["source_seq"], r["operation"]) for r in sent] == [
        (1, "list_tags"), (2, "audit_outbox.quarantine"), (3, "list_correspondents")
    ]
    assert sent[1]["writer"] == "mcp-paperless/audit-delivery"
    assert trail.outbox.status().quarantined == 1


async def test_app_lifespan_starts_and_stops_delivery(tmp_path: Path) -> None:
    stopped = threading.Event()

    class Outbox(MemoryOutbox):
        def run(self, stop: threading.Event) -> None:
            stop.wait()
            stopped.set()

    trail = AuditTrail(writer="mcp-paperless", catalog_id="paperless.documents",
                       outbox=Outbox())
    app = create_app(make_settings(None), audit=trail)
    async with app.router.lifespan_context(app):
        assert trail._thread is not None and trail._thread.is_alive()
    assert stopped.is_set() and trail._thread is None
