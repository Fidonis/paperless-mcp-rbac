"""The audit format, the outbox and its delivery: rows checked against the
papaia.audit/1 schema and its test vectors, gapless numbering under concurrency and
across restarts, delivery only of what the audit service acknowledged."""
from __future__ import annotations

import copy
import http.client
import json
import logging
import multiprocessing
import os
import random
import ssl
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import make_settings
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from audit import outbox as outbox_module
from audit.delivery import (
    MAX_BATCH,
    Delivery,
    DeliveryError,
    HttpsIngest,
    check_client_dir,
    check_ingest_url,
    parse_ack,
)
from audit.outbox import Outbox, OutboxError, counter_path
from audit.rows import (
    InvalidRowError,
    accept_correlation_id,
    event_time,
    new_correlation_id,
    schema_version,
    validate_submission,
)
from audit.sink import (
    AuditConfigError,
    FileSink,
    PapaiaSink,
    StdoutSink,
    build_sink,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"
VECTORS = json.loads((FIXTURES / "audit.v1.vectors.json").read_text(encoding="utf-8"))


def row(**changes: Any) -> dict[str, Any]:
    """A valid server row of this server, without source_seq."""
    base: dict[str, Any] = {
        "format": "papaia.audit/1",
        "time": "2026-12-10T09:14:03.120Z",
        "correlation_id": "c0a8-4e2f-91",
        "writer": "mcp-paperless",
        "role": "server",
        "sub": "4c0a9e1d-2b7f-4f53-9d0e-6a1c2b3d4e5f",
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
    }
    base.update(changes)
    return base


def read_rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ---------------------------------------------------------------------------
# The format
# ---------------------------------------------------------------------------


def _vector(item: dict[str, Any], by_name: dict[str, dict[str, Any]]) -> Any:
    if "row" in item:
        return item["row"]
    built = copy.deepcopy(_vector(by_name[item["base"]], by_name))
    built.update(copy.deepcopy(item.get("set", {})))
    for key in item.get("unset", []):
        built.pop(key, None)
    return built


def test_the_vendored_schema_is_version_1_4_0() -> None:
    assert schema_version() == "1.4.0"
    assert VECTORS["schema"] == "audit.v1.schema.json"


@pytest.mark.parametrize("item", [v for v in VECTORS["valid"] if v["stage"] == "submission"],
                         ids=lambda v: v["name"])
def test_valid_vectors_pass(item: dict[str, Any]) -> None:
    by_name = {v["name"]: v for v in VECTORS["valid"] + VECTORS["invalid"]}
    validate_submission(_vector(item, by_name))


@pytest.mark.parametrize("item", [v for v in VECTORS["invalid"] if v["stage"] == "submission"],
                         ids=lambda v: v["name"])
def test_invalid_vectors_fail(item: dict[str, Any]) -> None:
    by_name = {v["name"]: v for v in VECTORS["valid"] + VECTORS["invalid"]}
    with pytest.raises(InvalidRowError):
        validate_submission(_vector(item, by_name))


def test_a_server_row_of_this_server_is_valid() -> None:
    validate_submission({**row(), "source_seq": 1})


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({"sub": None}, "$.sub: type"),
        ({"azp": None}, "$.azp: type"),
        ({"identity_kind": "service", "service_account": None}, "$.service_account: type"),
        ({"title": "Annual report"}, "$: unevaluatedProperties"),
    ],
)
def test_the_known_pitfalls_are_refused(changes: dict[str, Any], problem: str) -> None:
    with pytest.raises(InvalidRowError) as caught:
        validate_submission({**row(**changes), "source_seq": 1})
    assert problem in caught.value.problems


@pytest.mark.parametrize(
    ("event", "problem"),
    [
        ("not a mapping", "$: not a JSON object"),
        ({**row(), "source_seq": 1.0}, "$.source_seq: type"),
        ({**row(), "source_seq": 1, "error_code": "x" * 300}, "$.error_code: too long"),
        ({**row(), "source_seq": 1, 7: "key"}, "$: not plain JSON"),
        ({**row(), "source_seq": 1, "detail": {"objects": [["deep"]]}}, "$.detail.objects[0]: nested too deeply"),
        ({**row(), "source_seq": 1, "detail": {"objects": list(range(600))}}, "$: event too large"),
        ({**row(), "source_seq": 1, "x" * 300: 1}, "$.<key>: too long"),
        ({**row(), "source_seq": 1, "detail": {"objects": ["a" * 200] * 100}}, "$: event too large"),
        ({**row(), "source_seq": 1, "detail": {"rows": float("nan")}}, "$.detail.rows: type"),
        ({**row(time="2026-02-30T09:14:03.120Z"), "source_seq": 1}, "$.time: format"),
    ],
)
def test_checks_beyond_the_schema(event: Any, problem: str) -> None:
    with pytest.raises(InvalidRowError) as caught:
        validate_submission(event)
    assert problem in caught.value.problems


def test_non_json_values_are_refused() -> None:
    with pytest.raises(InvalidRowError) as caught:
        validate_submission({**row(), "source_seq": 1, "detail": {"rows": object()}})
    assert caught.value.problems == ("$: not plain JSON",)


@pytest.mark.parametrize(
    ("value", "accepted"),
    [
        ("c0a8-4e2f-91", True),
        ("a" * 64, True),
        ("a" * 65, False),
        ("", False),
        (None, False),
        ("with space", False),
        ("AKIA" + "A" * 16, False),
        ("x-sk-" + "a" * 20, False),
    ],
)
def test_correlation_ids(value: str | None, accepted: bool) -> None:
    assert accept_correlation_id(value) == (value if accepted else None)


def test_new_correlation_ids_are_uuid7() -> None:
    first, second = new_correlation_id(), new_correlation_id()
    assert first != second
    assert first[14] == "7" and first[19] in "89ab"
    assert accept_correlation_id(first) == first


def test_event_time_has_milliseconds() -> None:
    moment = datetime(2026, 12, 10, 9, 14, 3, 120999, tzinfo=UTC)
    assert event_time(moment) == "2026-12-10T09:14:03.120Z"
    assert event_time(moment.astimezone(UTC) + timedelta(hours=0)) == "2026-12-10T09:14:03.120Z"


# ---------------------------------------------------------------------------
# The outbox
# ---------------------------------------------------------------------------


@pytest.fixture
def outbox_path(tmp_path: Path) -> Path:
    return tmp_path / "audit" / "mcp-paperless.jsonl"


def test_rows_are_numbered_from_1_and_kept_with_fsync(outbox_path: Path) -> None:
    box = Outbox(outbox_path)
    box.prepare()
    assert [box.append(row()) for _ in range(3)] == [1, 2, 3]
    assert [r["source_seq"] for r in read_rows(outbox_path)] == [1, 2, 3]
    assert counter_path(outbox_path).read_text() == "3\n"
    assert stat.S_IMODE(outbox_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(counter_path(outbox_path).stat().st_mode) == 0o600
    assert stat.S_IMODE(outbox_path.parent.stat().st_mode) == 0o700


def test_numbering_survives_a_restart_and_an_emptied_outbox(outbox_path: Path) -> None:
    Outbox(outbox_path).prepare()
    Outbox(outbox_path).append(row())
    Outbox(outbox_path).append(row())
    # Delivered and emptied: the counter keeps the numbering.
    outbox_path.write_bytes(b"")
    assert Outbox(outbox_path).append(row()) == 3
    # A lost counter: the rows in the file keep it.
    counter_path(outbox_path).write_bytes(b"")
    assert Outbox(outbox_path).append(row()) == 4


def test_numbering_is_gapless_under_concurrent_threads(outbox_path: Path) -> None:
    Outbox(outbox_path).prepare()

    def work() -> None:
        box = Outbox(outbox_path)
        for _ in range(25):
            box.append(row())

    # result() raises what a worker raised, so a failing thread fails the test.
    with ThreadPoolExecutor(max_workers=8) as pool:
        for future in [pool.submit(work) for _ in range(8)]:
            future.result()
    assert [r["source_seq"] for r in read_rows(outbox_path)] == list(range(1, 201))


def _append_in_process(path: str, count: int) -> None:
    box = Outbox(path)
    for _ in range(count):
        box.append(row())


def test_numbering_is_gapless_across_processes(outbox_path: Path) -> None:
    Outbox(outbox_path).prepare()
    context = multiprocessing.get_context("spawn")
    processes = [
        context.Process(target=_append_in_process, args=(str(outbox_path), 20)) for _ in range(3)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(timeout=60)
        assert process.exitcode == 0
    assert [r["source_seq"] for r in read_rows(outbox_path)] == list(range(1, 61))


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (b'{"source_seq": 1}\n{"source_seq": 2', "ending in an incomplete row"),
        (b"not json\n", "ending in a line that is no row"),
        (b'{"source_seq": 0}\n', "ending in a row without source_seq"),
        (b'["source_seq"]\n', "ending in a row without source_seq"),
    ],
)
def test_a_damaged_outbox_takes_no_row(outbox_path: Path, content: bytes, reason: str) -> None:
    Outbox(outbox_path).prepare()
    outbox_path.write_bytes(content)
    with pytest.raises(OutboxError) as caught:
        Outbox(outbox_path).append(row())
    assert caught.value.reason == reason
    with pytest.raises(OutboxError):
        Outbox(outbox_path).prepare()
    assert outbox_path.read_bytes() == content


def test_a_damaged_counter_takes_no_row(outbox_path: Path) -> None:
    Outbox(outbox_path).prepare()
    counter_path(outbox_path).write_text("seven\n")
    with pytest.raises(OutboxError) as caught:
        Outbox(outbox_path).append(row())
    assert caught.value.reason == "not a counter"


def test_links_and_odd_paths_are_refused(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere.jsonl"
    target.write_bytes(b"")
    link = tmp_path / "outbox.jsonl"
    link.symlink_to(target)
    with pytest.raises(OutboxError):
        Outbox(link).prepare()
    (tmp_path / "dir.jsonl").mkdir()
    with pytest.raises(OutboxError):
        Outbox(tmp_path / "dir.jsonl").prepare()
    with pytest.raises(OutboxError) as caught:
        Outbox(tmp_path / "x.seq").prepare()
    assert caught.value.reason == "named like its counter (.seq)"
    blocker = tmp_path / "file"
    blocker.write_bytes(b"")
    with pytest.raises(OutboxError) as caught:
        Outbox(blocker / "sub" / "outbox.jsonl").prepare()
    assert caught.value.reason == "in a directory that cannot be created"


def test_a_counter_that_is_no_file_is_refused(outbox_path: Path) -> None:
    Outbox(outbox_path).prepare()
    counter_path(outbox_path).unlink()
    counter_path(outbox_path).mkdir()
    with pytest.raises(OutboxError):
        Outbox(outbox_path).append(row())
    with pytest.raises(OutboxError):
        Outbox(outbox_path).prepare()


def test_a_missing_outbox_file_is_refused_until_prepared(outbox_path: Path) -> None:
    Outbox(outbox_path).prepare()
    outbox_path.unlink()
    with pytest.raises(OutboxError) as caught:
        Outbox(outbox_path).append(row())
    assert caught.value.reason == "not readable"
    Outbox(outbox_path).prepare()
    assert Outbox(outbox_path).append(row()) == 1


def test_a_failed_write_leaves_no_broken_row(
    outbox_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Outbox(outbox_path)
    box.prepare()
    box.append(row())
    before = outbox_path.read_bytes()

    def half_then_fail(fd: int, data: bytes) -> None:
        os.write(fd, data[: len(data) // 2])
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(outbox_module, "_write_all", half_then_fail)
    with pytest.raises(OutboxError) as caught:
        box.append(row())
    assert caught.value.reason == "not writable"
    assert outbox_path.read_bytes() == before
    monkeypatch.undo()
    assert box.append(row()) == 2


# ---------------------------------------------------------------------------
# Sinks
# ---------------------------------------------------------------------------


def test_stdout_sink_numbers_per_process(capsys: pytest.CaptureFixture[str]) -> None:
    sink = StdoutSink()
    sink.check()
    assert [sink.record(row()), sink.record(row())] == [1, 2]
    lines = capsys.readouterr().out.splitlines()
    assert [json.loads(line)["source_seq"] for line in lines] == [1, 2]
    sink.start()
    sink.stop()


def test_sinks_refuse_an_invalid_row(outbox_path: Path) -> None:
    box = Outbox(outbox_path)
    box.prepare()
    for sink in (StdoutSink(), FileSink(box)):
        with pytest.raises(InvalidRowError):
            sink.record(row(sub=None))
    assert outbox_path.read_bytes() == b""


def test_off_by_default() -> None:
    assert build_sink(make_settings(None)) is None
    assert make_settings(None, audit_sink="").audit_sink == "off"
    assert make_settings(None, audit_sink=" FILE ").audit_sink == "file"


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"audit_sink": "file"}, "AUDIT_SINK=file needs AUDIT_OUTBOX"),
        ({"audit_sink": "papaia"}, "AUDIT_SINK=papaia needs AUDIT_OUTBOX"),
        ({"audit_sink": "file", "audit_outbox": "/dev/null/outbox.jsonl"}, "AUDIT_OUTBOX: audit outbox"),
    ],
)
def test_a_sink_that_cannot_work_stops_the_start(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(AuditConfigError, match=message):
        build_sink(make_settings(None, **overrides))


def test_unknown_sink_or_source_names_are_refused() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        make_settings(None, audit_sink="syslog")
    with pytest.raises(ValidationError):
        make_settings(None, audit_source="MCP Paperless")


def test_file_sink(outbox_path: Path) -> None:
    sink = build_sink(make_settings(None, audit_sink="file", audit_outbox=str(outbox_path)))
    assert isinstance(sink, FileSink) and not isinstance(sink, PapaiaSink)
    sink.start()
    assert sink.record(row()) == 1
    sink.stop()


# ---------------------------------------------------------------------------
# Certificates of the source (for the sink papaia)
# ---------------------------------------------------------------------------


def _write_client_dir(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test ingest CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mcp-paperless")]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (directory / "ca.crt").write_bytes(ca.public_bytes(pem))
    (directory / "client.crt").write_bytes(cert.public_bytes(pem))
    (directory / "client.key").write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )


@pytest.fixture
def client_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "client"
    _write_client_dir(directory)
    return directory


def test_papaia_sink_with_a_usable_certificate(outbox_path: Path, client_dir: Path) -> None:
    sink = build_sink(
        make_settings(
            None,
            audit_sink="papaia",
            audit_outbox=str(outbox_path),
            audit_ingest_url="https://papaia-audit:8443/v1/ingest",
            audit_client_dir=str(client_dir),
        )
    )
    assert isinstance(sink, PapaiaSink)


@pytest.mark.parametrize(
    ("url", "message"),
    [
        (None, "AUDIT_SINK=papaia needs AUDIT_INGEST_URL"),
        ("http://papaia-audit:8443/v1/ingest", "AUDIT_INGEST_URL: the ingest URL must be https"),
        ("https://user@papaia-audit/v1/ingest", "AUDIT_INGEST_URL: the ingest URL takes no user"),
        ("https://papaia-audit:99999/v1/ingest", "AUDIT_INGEST_URL: Port out of range"),
    ],
)
def test_papaia_sink_needs_an_https_ingest(
    outbox_path: Path, client_dir: Path, url: str | None, message: str
) -> None:
    settings = make_settings(
        None,
        audit_sink="papaia",
        audit_outbox=str(outbox_path),
        audit_ingest_url=url,
        audit_client_dir=str(client_dir),
    )
    with pytest.raises(AuditConfigError, match=message):
        build_sink(settings)


def test_papaia_sink_starts_without_a_usable_certificate(
    outbox_path: Path, tmp_path: Path, client_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The rows wait in the outbox until the certificate is there; the start goes on."""

    def settings(directory: Path) -> Any:
        return make_settings(
            None,
            audit_sink="papaia",
            audit_outbox=str(outbox_path),
            audit_ingest_url="https://papaia-audit:8443/v1/ingest",
            audit_client_dir=str(directory),
        )

    with caplog.at_level(logging.WARNING, logger="audit.sink"):
        assert isinstance(build_sink(settings(tmp_path / "empty")), PapaiaSink)
    assert "has no client.crt" in caplog.text
    assert "audit rows wait in the outbox" in caplog.text
    caplog.clear()
    (client_dir / "client.key").write_text("not a key")
    with caplog.at_level(logging.WARNING, logger="audit.sink"):
        assert isinstance(build_sink(settings(client_dir)), PapaiaSink)
    assert "holds no usable certificate" in caplog.text
    assert "not a key" not in caplog.text


def test_check_client_dir_accepts_generated_material(client_dir: Path) -> None:
    check_client_dir(client_dir)
    check_ingest_url("https://papaia-audit:8443/v1/ingest")


# ---------------------------------------------------------------------------
# Delivery
# ---------------------------------------------------------------------------


class FakeIngest:
    """The audit service: stores each source_seq once, acknowledges repeats."""

    def __init__(self) -> None:
        self.stored: dict[int, int] = {}
        self.bodies: list[bytes] = []
        self.down = False
        self.limit: int | None = None

    def __call__(self, body: bytes) -> bytes:
        self.bodies.append(body)
        if self.down:
            raise DeliveryError("unreachable", "ConnectionRefusedError")
        acknowledged = []
        for line in body.splitlines()[: self.limit]:
            submitted = json.loads(line)
            validate_submission(submitted)
            seq = submitted["source_seq"]
            if seq not in self.stored:
                if seq != max(self.stored, default=0) + 1:
                    break
                self.stored[seq] = len(self.stored) + 1
            acknowledged.append({"source_seq": seq, "seq": self.stored[seq]})
        return json.dumps({"acknowledged": acknowledged}).encode()


def _filled(outbox_path: Path, count: int) -> Outbox:
    box = Outbox(outbox_path)
    box.prepare()
    for _ in range(count):
        box.append(row())
    return box


def test_delivery_sends_in_order_and_empties_the_outbox(outbox_path: Path) -> None:
    _filled(outbox_path, 3)
    ingest = FakeIngest()
    delivery = Delivery(outbox_path, ingest)
    assert delivery.claim()
    assert delivery.deliver_once() == (3, 3, None)
    assert sorted(ingest.stored) == [1, 2, 3]
    assert outbox_path.read_bytes() == b""
    assert Outbox(outbox_path).append(row()) == 4
    assert delivery.deliver_once() == (1, 1, None)
    assert sorted(ingest.stored) == [1, 2, 3, 4]
    assert delivery.deliver_once() == (0, 0, None)
    delivery.close()


def test_rows_wait_while_the_service_is_unreachable_and_survive_a_restart(outbox_path: Path) -> None:
    _filled(outbox_path, 2)
    ingest = FakeIngest()
    ingest.down = True
    first = Delivery(outbox_path, ingest)
    assert first.claim()
    sent, acknowledged, error = first.deliver_once()
    assert (sent, acknowledged) == (2, 0) and error == "unreachable (ConnectionRefusedError)"
    assert len(read_rows(outbox_path)) == 2
    first.close()
    # Restart: the outbox is the source of truth; the service is back.
    ingest.down = False
    Outbox(outbox_path).append(row())
    second = Delivery(outbox_path, ingest)
    assert second.claim()
    assert second.deliver_once() == (3, 3, None)
    assert sorted(ingest.stored) == [1, 2, 3]
    second.close()


def test_partial_acknowledgement_keeps_the_rest(outbox_path: Path) -> None:
    _filled(outbox_path, 3)
    ingest = FakeIngest()
    ingest.limit = 2
    delivery = Delivery(outbox_path, ingest)
    delivery.claim()
    assert delivery.deliver_once() == (3, 2, None)
    assert len(read_rows(outbox_path)) == 3  # not emptied while a row waits
    ingest.limit = None
    assert delivery.deliver_once() == (1, 1, None)
    assert outbox_path.read_bytes() == b""
    delivery.close()


def test_acknowledged_rows_are_sent_again_after_a_restart_and_acknowledged(outbox_path: Path) -> None:
    _filled(outbox_path, 2)
    ingest = FakeIngest()
    ingest.limit = 1
    first = Delivery(outbox_path, ingest)
    first.claim()
    first.deliver_once()
    first.close()
    ingest.limit = None
    second = Delivery(outbox_path, ingest)
    second.claim()
    assert second.deliver_once() == (2, 2, None)
    assert ingest.stored == {1: 1, 2: 2}
    second.close()


def test_batches_hold_at_most_500_rows(outbox_path: Path) -> None:
    _filled(outbox_path, MAX_BATCH + 2)
    ingest = FakeIngest()
    delivery = Delivery(outbox_path, ingest)
    delivery.claim()
    assert delivery.deliver_once() == (MAX_BATCH, MAX_BATCH, None)
    assert delivery.deliver_once() == (2, 2, None)
    assert len(ingest.bodies[0].splitlines()) == MAX_BATCH
    delivery.close()


@pytest.mark.parametrize(
    "content",
    [
        b"garbage\n",
        (json.dumps({**row(), "source_seq": 1}) + "\n").encode() * 2,
        b"x" * 70_000 + b"\n",
    ],
    ids=["no-json", "repeated-seq", "oversized"],
)
def test_a_line_that_is_no_row_holds_the_delivery(outbox_path: Path, content: bytes) -> None:
    Outbox(outbox_path).prepare()
    outbox_path.write_bytes(content)
    ingest = FakeIngest()
    delivery = Delivery(outbox_path, ingest)
    delivery.claim()
    _, _, error = delivery.deliver_once()
    assert error == "corrupt_row"
    assert outbox_path.read_bytes() == content
    delivery.close()


def test_an_incomplete_last_row_waits(outbox_path: Path) -> None:
    _filled(outbox_path, 1)
    with outbox_path.open("ab") as handle:
        handle.write(b'{"source_seq": 2')
    ingest = FakeIngest()
    delivery = Delivery(outbox_path, ingest)
    delivery.claim()
    assert delivery.deliver_once() == (1, 1, None)
    assert outbox_path.read_bytes().endswith(b'{"source_seq": 2')
    delivery.close()


def test_an_outbox_shortened_elsewhere_is_read_from_the_start(outbox_path: Path) -> None:
    _filled(outbox_path, 2)
    ingest = FakeIngest()
    ingest.limit = 1
    delivery = Delivery(outbox_path, ingest)
    delivery.claim()
    delivery.deliver_once()
    outbox_path.write_bytes(b"")
    ingest.limit = None
    assert delivery.deliver_once() == (0, 0, None)
    assert delivery.offset == 0
    delivery.close()


def test_one_delivery_per_outbox(outbox_path: Path) -> None:
    _filled(outbox_path, 1)
    first, second = Delivery(outbox_path, FakeIngest()), Delivery(outbox_path, FakeIngest())
    assert first.claim()
    assert first.claim()
    assert not second.claim()
    first.close()
    assert second.claim()
    second.close()
    with pytest.raises(RuntimeError):
        second.deliver_once()


def test_delivery_refuses_an_outbox_that_is_no_file(tmp_path: Path) -> None:
    (tmp_path / "dir.jsonl").mkdir()
    with pytest.raises(OSError):
        Delivery(tmp_path / "dir.jsonl", FakeIngest()).claim()


@pytest.mark.parametrize(
    "answer",
    [
        b"not json",
        b"NaN",
        b'{"acknowledged": [], "extra": 1}',
        b'{"acknowledged": {}}',
        b'{"acknowledged": [{"source_seq": 2, "seq": 1}]}',
        b'{"acknowledged": [{"source_seq": 1, "seq": 0}]}',
        b'{"acknowledged": [{"source_seq": 1, "seq": 5}, {"source_seq": 2, "seq": 5}]}',
        b'{"acknowledged": [{"source_seq": 1}]}',
        b'{"acknowledged": ["x"]}',
        b'{"acknowledged": [{"source_seq": true, "seq": 1}]}',
        b'{"acknowledged": [{"source_seq": 1, "seq": 1}, {"source_seq": 2, "seq": 2}, {"source_seq": 3, "seq": 3}]}',
        b'{"acknowledged": []}' + b" " * (256 * 1024),
    ],
)
def test_a_bad_acknowledgement_removes_nothing(outbox_path: Path, answer: bytes) -> None:
    _filled(outbox_path, 2)
    with pytest.raises(DeliveryError) as caught:
        parse_ack(answer, [1, 2])
    assert caught.value.reason == "bad_ack"
    delivery = Delivery(outbox_path, lambda body: answer)
    delivery.claim()
    sent, acknowledged, error = delivery.deliver_once()
    assert (sent, acknowledged, error) == (2, 0, "bad_ack")
    assert len(read_rows(outbox_path)) == 2
    delivery.close()


def test_an_empty_acknowledgement_keeps_the_rows(outbox_path: Path) -> None:
    _filled(outbox_path, 1)
    delivery = Delivery(outbox_path, lambda body: b'{"acknowledged": []}')
    delivery.claim()
    assert delivery.deliver_once() == (1, 0, "not_acknowledged")
    assert len(read_rows(outbox_path)) == 1
    delivery.close()


def test_backoff_doubles_up_to_the_cap() -> None:
    delivery = Delivery("unused.jsonl", FakeIngest(), rng=random.Random(1))
    for attempt, ceiling in [(0, 1.0), (1, 2.0), (3, 8.0), (10, 60.0), (100, 60.0)]:
        wait = delivery.delay(attempt)
        assert ceiling / 2 <= wait <= ceiling


def test_the_delivery_thread_delivers_and_stops(outbox_path: Path) -> None:
    box = _filled(outbox_path, 2)
    ingest = FakeIngest()
    sink = PapaiaSink(box, Delivery(outbox_path, ingest, idle=0.01, base=0.01, cap=0.02))
    sink.start()
    sink.start()  # a running delivery is not started twice
    try:
        sink.record(row())
        _wait_for(lambda: sorted(ingest.stored) == [1, 2, 3])
        ingest.down = True
        sink.record(row())
        time.sleep(0.05)
        assert len(read_rows(outbox_path)) == 1
        ingest.down = False
        _wait_for(lambda: sorted(ingest.stored) == [1, 2, 3, 4])
    finally:
        sink.stop()
    assert outbox_path.read_bytes() == b""


def test_the_delivery_thread_outlives_a_broken_outbox(
    outbox_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    box = _filled(outbox_path, 1)
    ingest = FakeIngest()
    ingest.stored = {1: 1}  # row 1 was delivered before its file went missing
    delivery = Delivery(outbox_path, ingest, idle=0.01, base=0.01, cap=0.02)
    outbox_path.unlink()
    stop = threading.Event()
    thread = threading.Thread(target=delivery.run, args=(stop,))
    thread.start()
    try:
        _wait_for(lambda: "outbox_unavailable (FileNotFoundError)" in caplog.text)
        box.prepare()
        box.append(row())
        _wait_for(lambda: sorted(ingest.stored) == [1, 2])
    finally:
        stop.set()
        thread.join(timeout=5)
    assert "row" not in caplog.text.replace("rows kept", "").replace("rows held", "")


def test_a_second_process_waits_while_one_delivers(outbox_path: Path) -> None:
    _filled(outbox_path, 1)
    holder = Delivery(outbox_path, FakeIngest())
    assert holder.claim()
    ingest = FakeIngest()
    waiting = Delivery(outbox_path, ingest, idle=0.01)
    stop = threading.Event()
    thread = threading.Thread(target=waiting.run, args=(stop,))
    thread.start()
    time.sleep(0.05)
    assert ingest.bodies == []
    holder.close()
    _wait_for(lambda: ingest.stored == {1: 1})
    stop.set()
    thread.join(timeout=5)


def _wait_for(condition: Any, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("condition not reached")
        time.sleep(0.01)


# ---------------------------------------------------------------------------
# The HTTPS request
# ---------------------------------------------------------------------------


class _Response:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self, limit: int) -> bytes:
        return self._body[:limit]


def _fake_connection(
    monkeypatch: pytest.MonkeyPatch, *, response: _Response | None = None, error: BaseException | None = None
) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    class Connection:
        def __init__(self, host: str, port: int, *, context: ssl.SSLContext, timeout: float) -> None:
            calls.append({"host": host, "port": port, "context": context, "timeout": timeout})

        def request(self, method: str, path: str, *, body: bytes, headers: dict[str, str]) -> None:
            calls[-1].update(method=method, path=path, body=body, headers=headers)
            if error is not None:
                raise error

        def getresponse(self) -> _Response:
            assert response is not None
            return response

        def close(self) -> None:
            calls[-1]["closed"] = True

    monkeypatch.setattr(http.client, "HTTPSConnection", Connection)
    return calls


def test_https_ingest_posts_ndjson_with_the_client_certificate(
    monkeypatch: pytest.MonkeyPatch, client_dir: Path
) -> None:
    calls = _fake_connection(monkeypatch, response=_Response(200, b'{"acknowledged": []}'))
    ingest = HttpsIngest("https://papaia-audit:8443/v1/ingest", client_dir)
    assert ingest(b'{"a":1}\n') == b'{"acknowledged": []}'
    call = calls[0]
    assert (call["host"], call["port"], call["method"], call["path"]) == (
        "papaia-audit", 8443, "POST", "/v1/ingest",
    )
    assert call["headers"]["Content-Type"] == "application/x-ndjson"
    assert call["context"].verify_mode == ssl.CERT_REQUIRED and call["context"].check_hostname
    assert call["closed"]


@pytest.mark.parametrize(
    ("response", "error", "text"),
    [
        (_Response(422, b'{"error_code": "audit.source_seq_gap"}'), None, "rejected (status 422 audit.source_seq_gap)"),
        (_Response(503, b"<html>down</html>"), None, "rejected (status 503)"),
        (_Response(403, b'{"error_code": "row text here"}'), None, "rejected (status 403)"),
        (None, ConnectionRefusedError(), "unreachable (ConnectionRefusedError)"),
        (None, ssl.SSLCertVerificationError(), "tls (SSLCertVerificationError)"),
        (None, http.client.RemoteDisconnected(), "unreachable (RemoteDisconnected)"),
    ],
)
def test_https_ingest_failures_carry_codes_only(
    monkeypatch: pytest.MonkeyPatch,
    client_dir: Path,
    response: _Response | None,
    error: BaseException | None,
    text: str,
) -> None:
    _fake_connection(monkeypatch, response=response, error=error)
    with pytest.raises(DeliveryError) as caught:
        HttpsIngest("https://papaia-audit/v1/ingest", client_dir)(b"{}\n")
    assert caught.value.text() == text


def test_https_ingest_without_a_certificate(tmp_path: Path) -> None:
    with pytest.raises(DeliveryError) as caught:
        HttpsIngest("https://papaia-audit/v1/ingest", tmp_path).context()
    assert caught.value.reason == "certificate"


def test_an_outbox_moved_away_while_stopped_continues_the_numbering(outbox_path: Path) -> None:
    _filled(outbox_path, 2)
    outbox_path.rename(outbox_path.with_name("rotated.jsonl"))
    box = Outbox(outbox_path)
    box.prepare()  # at the next start
    assert box.append(row()) == 3
    assert [r["source_seq"] for r in read_rows(outbox_path)] == [3]
