"""Large requests: an upload up to its documented size, everything else at the library's
limit, the token before the body, and bounded memory (#70).

Every test talks HTTP to a server process (``upload_server.py``) with a stand-in of
Paperless behind it, so the order of the checks, the framing of a body and the memory
are those of the running server.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import make_settings

from mcp_app.operations import OPERATIONS
from mcp_app.request_limit import (
    LARGE_AT_ONCE,
    NO_TOOL_CALL,
    SMALL_REQUEST,
    LibraryLimitError,
    encoded_size,
    raise_library_limit,
)
from mcp_app.server import create_app

MIB = 1024 * 1024
HERE = Path(__file__).resolve().parent
NEEDS_PROC = pytest.mark.skipif(
    not Path("/proc/self/status").exists(), reason="reads the memory from /proc"
)


class Paperless:
    """Takes uploads like Paperless and keeps size and checksum of each file. ``hold``
    keeps the answers back until it is released."""

    def __init__(self) -> None:
        self.files: list[tuple[int, str]] = []
        self.arrived = threading.Semaphore(0)
        self.hold = threading.Event()
        self.hold.set()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["content-length"]))
                boundary = self.headers["content-type"].split("boundary=")[1].encode()
                part = next(p for p in body.split(b"--" + boundary) if b"filename=" in p[:300])
                data = part.split(b"\r\n\r\n", 1)[1][:-2]
                outer.files.append((len(data), hashlib.sha256(data).hexdigest()))
                outer.arrived.release()
                outer.hold.wait(30)
                answer = b'"task-1"'
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *_args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"


class Server:
    def __init__(self, paperless: Paperless, **settings: str) -> None:
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            self.port = free.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.log = tempfile.TemporaryFile()  # noqa: SIM115 - closed in stop()
        self.process = subprocess.Popen(
            [
                sys.executable,
                str(HERE / "upload_server.py"),
                str(self.port),
                paperless.url,
                *(f"{k}={v}" for k, v in settings.items()),
            ],
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            stderr=self.log,
        )
        for _ in range(150):
            try:
                if httpx.get(self.url + "/health").status_code == 200:
                    return
            except httpx.TransportError:
                time.sleep(0.1)
        raise AssertionError("the server did not start")

    def memory(self, key: str) -> int:
        """``VmRSS`` (now) or ``VmHWM`` (peak) of the server in MiB."""
        text = Path(f"/proc/{self.process.pid}/status").read_text()
        return int(re.search(rf"{key}:\s+(\d+) kB", text)[1]) // 1024  # type: ignore[index]

    def session(self, token: str = "anna") -> str:
        body = rpc(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "tests", "version": "0"},
            },
        )
        answer = self.post(body, token)
        assert answer.status_code == 200, answer.text
        session = answer.headers["mcp-session-id"]
        self.post(b'{"jsonrpc":"2.0","method":"notifications/initialized"}', token, session)
        return str(session)

    def post(
        self,
        body: bytes | Iterator[bytes],
        token: str | None = "anna",
        session: str | None = None,
        method: str = "POST",
    ) -> httpx.Response:
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if session:
            headers["Mcp-Session-Id"] = session
        return httpx.request(
            method, self.url + "/mcp", content=body, headers=headers, timeout=60
        )

    def upload(self, data: bytes, token: str = "anna", *, chunked: bool = False) -> httpx.Response:
        body = upload_body(data)
        session = self.session(token)
        return self.post(chunks(body) if chunked else body, token, session)

    def stop(self) -> None:
        self.process.terminate()
        self.process.wait(10)
        self.log.close()

    def logged(self) -> bytes:
        self.log.seek(0)
        return self.log.read()


def rpc(method: str, params: dict[str, Any]) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()


def upload_body(data: bytes) -> bytes:
    return rpc(
        "tools/call",
        {
            "name": "upload_document",
            "arguments": {"file_base64": base64.b64encode(data).decode(), "filename": "scan.pdf"},
        },
    )


def chunks(body: bytes, size: int = 65536) -> Iterator[bytes]:
    for start in range(0, len(body), size):
        yield body[start : start + size]


def result(answer: httpx.Response) -> dict[str, Any]:
    assert answer.status_code == 200, answer.text[:300]
    for line in answer.text.splitlines():
        if line.startswith("data:") and '"result"' in line:
            found: dict[str, Any] = json.loads(line[5:])["result"]
            return found
    raise AssertionError(answer.text[:300])


def refusal(answer: httpx.Response) -> str:
    message: str = answer.json()["error"]["message"]
    return message


def scan(mib: float) -> bytes:
    """A file no compression or cache makes smaller."""
    return b"%PDF-1.7\n" + os.urandom(int(mib * MIB) - 9)


@pytest.fixture
def paperless() -> Iterator[Paperless]:
    stand_in = Paperless()
    yield stand_in
    stand_in.hold.set()
    stand_in.server.shutdown()


@pytest.fixture
def serve(paperless: Paperless) -> Iterator[Callable[..., Server]]:
    servers: list[Server] = []

    def start(**settings: str) -> Server:
        servers.append(Server(paperless, **settings))
        return servers[-1]

    yield start
    for server in servers:
        server.stop()


# -- what an upload may bring ---------------------------------------------------------


@pytest.mark.parametrize("chunked", [False, True], ids=["content-length", "chunked"])
@pytest.mark.parametrize("mib", [3.5, 8, 25])
def test_a_file_up_to_the_limit_arrives_unchanged(
    serve: Callable[..., Server], paperless: Paperless, mib: float, chunked: bool
) -> None:
    data = scan(mib)
    answer = result(serve().upload(data, chunked=chunked))
    assert answer["structuredContent"] == {"task_id": "task-1"}
    assert paperless.files == [(len(data), hashlib.sha256(data).hexdigest())]


def test_a_file_above_the_limit_is_refused_with_the_limit(
    serve: Callable[..., Server], paperless: Paperless
) -> None:
    server = serve()
    # A little above the limit the request still fits, and the tool answers.
    answer = result(server.upload(scan(25) + b"x"))
    text = answer["content"][0]["text"]
    assert answer["isError"] and text.startswith("file_too_large: ")
    assert "26214400 bytes (25 MiB)" in text
    # Far above it the request itself is refused, declared or not.
    for chunked in (False, True):
        refused = server.upload(scan(40), chunked=chunked)
        assert refused.status_code == 413
        assert refusal(refused).startswith("file_too_large: ")
        assert "25 MiB" in refusal(refused)
    assert paperless.files == []


def test_a_lower_setting_counts(serve: Callable[..., Server], paperless: Paperless) -> None:
    server = serve(paperless_max_upload_bytes=str(5 * MIB))
    assert result(server.upload(scan(5)))["structuredContent"] == {"task_id": "task-1"}
    answer = result(server.upload(scan(5) + b"x"))
    assert answer["isError"]
    assert "5242880 bytes (5 MiB)" in answer["content"][0]["text"]
    assert server.upload(scan(12)).status_code == 413
    assert len(paperless.files) == 1


def test_an_escaped_slash_in_the_file_is_read(
    serve: Callable[..., Server], paperless: Paperless
) -> None:
    """Some JSON writers send ``/`` as ``\\/``."""
    data, server = scan(8), serve()
    body = upload_body(data).replace(b"/", b"\\/")
    result(server.post(body, "anna", server.session()))
    assert paperless.files == [(len(data), hashlib.sha256(data).hexdigest())]


def test_the_setting_never_exceeds_the_declared_schema() -> None:
    schema = OPERATIONS["upload_document"].input_schema["properties"]["file_base64"]
    default = make_settings().paperless_max_upload_bytes
    assert schema["maxLength"] == encoded_size(default) == 34_952_536
    with pytest.raises(ValueError, match="paperless_max_upload_bytes"):
        make_settings(paperless_max_upload_bytes=default + 1)
    with pytest.raises(ValueError, match="paperless_max_upload_bytes"):
        make_settings(paperless_max_upload_bytes=0)


# -- who gets the larger limit --------------------------------------------------------


def _read_status(sock: socket.socket) -> int:
    return int(sock.makefile("rb").readline().split()[1])


@pytest.mark.parametrize("token", [None, "bad"])
@pytest.mark.parametrize(
    "framing", ["Content-Length: 30000000", "Transfer-Encoding: chunked"]
)
def test_without_a_valid_token_the_answer_comes_before_the_body(
    serve: Callable[..., Server], token: str | None, framing: str
) -> None:
    """Only the head is sent: the answer does not wait for one byte of the body."""
    server = serve()
    auth = f"Authorization: Bearer {token}\r\n" if token else ""
    with socket.create_connection(("127.0.0.1", server.port), timeout=5) as sock:
        sock.sendall(
            f"POST /mcp HTTP/1.1\r\nHost: x\r\n{auth}Content-Type: application/json\r\n"
            f"{framing}\r\n\r\n".encode()
        )
        assert _read_status(sock) == 401


@NEEDS_PROC
def test_a_body_without_a_token_costs_no_memory(serve: Callable[..., Server]) -> None:
    server = serve()
    body, before = upload_body(scan(25)), server.memory("VmHWM")
    for chunked in (False, True):
        assert server.post(chunks(body) if chunked else body, None).status_code == 401
    assert server.memory("VmHWM") - before < 8


@pytest.mark.parametrize("chunked", [False, True])
def test_without_the_role_a_request_stays_small(
    serve: Callable[..., Server], paperless: Paperless, chunked: bool
) -> None:
    server = serve(oidc_required_roles="paperless-user")
    refused = server.upload(scan(8), "ben", chunked=chunked)
    assert refused.status_code == 403
    assert refusal(refused).startswith("role_missing: ")
    # A small one reaches the role check of the tool, as before.
    small = result(server.upload(scan(1), "ben"))
    assert small["isError"] and small["content"][0]["text"].startswith("role_missing: ")
    assert paperless.files == []
    assert not result(server.upload(scan(8), "anna:paperless-user"))["isError"]


def test_only_a_file_makes_a_request_large(serve: Callable[..., Server]) -> None:
    """Many small values take some thirty times their size in memory, a string its own."""
    server, bodies = serve(), []
    objects = b"{}," * (3 * MIB) + b"0"
    bodies.append(b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"a":[' + objects + b"]}}")
    # Beside a file as well, and a text that is no Base64.
    head, tail = upload_body(scan(1)).rsplit(b"}}}", 1)
    bodies.append(head + b',"tags":[' + objects + b"]}}}" + tail)
    note = {"name": "add_note", "arguments": {"id": 1, "note": "ü " * (4 * MIB)}}
    bodies.append(rpc("tools/call", note))
    session = server.session()
    before = server.memory("VmHWM") if Path("/proc/self/status").exists() else 0
    for body in bodies:
        refused = server.post(body, "anna", session)
        assert refused.status_code == 413
        assert refusal(refused).startswith("request_too_large: ")
    if before:
        assert server.memory("VmHWM") - before < 80


FILE = base64.b64encode(bytes(9 * MIB)).decode()


def _call(**changes: Any) -> dict[str, Any]:
    """A valid upload with the file ``x``; ``changes`` replaces fields of the message."""
    arguments = {"file_base64": "x", "filename": "scan.pdf"}
    params = {"name": "upload_document", "arguments": arguments}
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params, **changes}


# Each holds one text of 12 MiB in Base64, which is not the file of an upload.
NO_UPLOADS: dict[str, Any] = {
    "initialize": _call(
        method="initialize",
        params={
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": FILE, "version": "0"},
        },
    ),
    "notification": {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"a": FILE}},
    # Without an id, or with one that is none, the library takes a call for a
    # notification it does not know and logs the whole of it.
    "call-without-id": {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": "upload_document", "arguments": {"file_base64": FILE}},
    },
    "call-with-null-id": _call(
        id=None, params={"name": "upload_document", "arguments": {"file_base64": FILE}}
    ),
    "batch": [_call(params={"name": "upload_document", "arguments": {"file_base64": FILE}})],
    "tool-name": _call(params={"name": FILE, "arguments": {}}),
    "other-tool": _call(params={"name": "add_note", "arguments": {"file_base64": FILE}}),
    "id": _call(id=FILE),
    "other-argument": _call(
        params={"name": "upload_document", "arguments": {"file_base64": "x", "filename": FILE}}
    ),
    "deeper": _call(
        params={"name": "upload_document", "arguments": {"tags": {"file_base64": FILE}}}
    ),
    "beside-the-arguments": _call(
        params={"name": "upload_document", "arguments": {}, "file_base64": FILE}
    ),
    "answer": {"jsonrpc": "2.0", "id": 1, "result": {"file_base64": FILE}},
    # A valid upload besides: the library takes it for an answer, runs no tool and logs
    # the whole of it. The smaller ones are no larger than a tool call may be.
    **{
        f"upload-with-{key}-{size}": _call(
            params={
                "name": "upload_document",
                "arguments": {"file_base64": text, "filename": "scan.pdf"},
            },
            **{key: {"code": 1, "message": "x"}},
        )
        for key in ("error", "result")
        for size, text in (("large", FILE), ("1-mib", FILE[:MIB]))
    },
}


@pytest.mark.parametrize("message", NO_UPLOADS.values(), ids=NO_UPLOADS)
def test_only_the_file_of_an_upload_may_be_large(
    serve: Callable[..., Server], paperless: Paperless, message: Any
) -> None:
    """Refused before the library sees it: nothing reaches a session or the log."""
    server = serve()
    session = None if "initialize" in str(message)[:200] else server.session()
    refused = server.post(json.dumps(message).encode(), "anna", session)
    assert refused.status_code == 413
    assert refusal(refused).startswith("request_too_large: ")
    assert len(server.logged()) < 4096
    assert paperless.files == []


@NEEDS_PROC
def test_opening_sessions_with_much_text_costs_no_memory(serve: Callable[..., Server]) -> None:
    """The library keeps the parameters of ``initialize`` as long as the session."""
    server = serve()
    server.session()
    before = server.memory("VmRSS")
    for size in (25 * MIB, 3 * MIB):
        opening = NO_UPLOADS["initialize"]
        opening["params"]["clientInfo"]["name"] = "A" * (size // 3 * 4)
        body = json.dumps(opening).encode()
        for _ in range(20):
            assert server.post(body).status_code == 413
    assert server.memory("VmRSS") - before < 200


def test_what_is_no_tool_call_stays_far_below_it(serve: Callable[..., Server]) -> None:
    server = serve()
    session = server.session()
    ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"%s}'
    fits = ping % (b" " * (NO_TOOL_CALL - len(ping) + 2))
    assert len(fits) == NO_TOOL_CALL
    assert server.post(fits, "anna", session).status_code == 200
    for body in (fits + b" ", b"{" + b" " * NO_TOOL_CALL):
        refused = server.post(body, "anna", session)
        assert refused.status_code == 413
        assert "256 KiB" in refusal(refused)


@pytest.mark.parametrize("method", ["GET", "DELETE", "PUT"])
def test_another_method_brings_no_large_body(serve: Callable[..., Server], method: str) -> None:
    server = serve()
    answer = server.post(upload_body(scan(8)), "anna", server.session(), method)
    assert answer.status_code == 413


def test_a_small_request_is_read_as_before(serve: Callable[..., Server]) -> None:
    """A call of any tool, up to the limit of the library."""
    server = serve()
    call = rpc("tools/call", {"name": "add_note", "arguments": {"id": "x"}})
    body = call[:-1] + b" " * (SMALL_REQUEST - len(call)) + b"}"
    assert len(body) == SMALL_REQUEST
    answer = result(server.post(body, "anna", server.session()))
    assert answer["content"][0]["text"].startswith("invalid_input: ")
    assert server.post(body + b" ", "anna", server.session()).status_code == 413
    assert httpx.get(server.url + "/healthz").json() == {"status": "ok"}


# -- how many at once -----------------------------------------------------------------


@NEEDS_PROC
def test_large_uploads_share_a_bounded_number_of_places(
    serve: Callable[..., Server], paperless: Paperless
) -> None:
    """Ten persons at once: never more than the places reach Paperless together, all of
    them arrive, and the peak is that of the places, not of the persons."""
    server, data = serve(), scan(25)
    before = server.memory("VmRSS")
    paperless.hold.clear()
    with ThreadPoolExecutor(10) as pool:
        calls = [pool.submit(server.upload, data, f"person{n}") for n in range(10)]
        for _ in range(LARGE_AT_ONCE):
            assert paperless.arrived.acquire(timeout=30)
        assert not paperless.arrived.acquire(timeout=1)
        # Small calls go on meanwhile.
        assert httpx.get(server.url + "/health", timeout=2).status_code == 200
        paperless.hold.set()
        answers = [c.result() for c in calls]
    done = [a for a in answers if a.status_code == 200]
    busy = [a for a in answers if a.status_code == 503]
    assert len(done) + len(busy) == 10 and len(done) >= LARGE_AT_ONCE
    assert all(refusal(a).startswith("busy: ") and a.headers["retry-after"] for a in busy)
    assert len(paperless.files) == len(done)
    peak = server.memory("VmHWM") - before
    assert peak < LARGE_AT_ONCE * 330, peak


def test_one_person_takes_one_place(serve: Callable[..., Server], paperless: Paperless) -> None:
    server, data = serve(), scan(4)
    paperless.hold.clear()
    with ThreadPoolExecutor(3) as pool:
        first = pool.submit(server.upload, data, "anna")
        assert paperless.arrived.acquire(timeout=20)
        second = pool.submit(server.upload, data, "anna")
        # A place is free, but not for her.
        assert not paperless.arrived.acquire(timeout=3)
        assert not second.done()
        other = pool.submit(server.upload, data, "ben")
        assert paperless.arrived.acquire(timeout=20)
        paperless.hold.set()
        for call in (first, second, other):
            assert not result(call.result())["isError"]
    assert len(paperless.files) == 3


def test_a_body_that_never_ends_gives_its_place_back(
    serve: Callable[..., Server], paperless: Paperless
) -> None:
    """Persons who only announce a large body do not keep the others out."""
    server = serve(BODY_STALL="3")
    open_sockets = []
    for n in range(LARGE_AT_ONCE):
        sock = socket.create_connection(("127.0.0.1", server.port), timeout=40)
        sock.sendall(
            f"POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer slow{n}\r\n"
            "Content-Type: application/json\r\nContent-Length: 30000000\r\n\r\n{".encode()
        )
        open_sockets.append(sock)
    time.sleep(0.5)
    # One hangs up: its place is free at once. The other one runs into the time limit.
    open_sockets.pop().close()
    assert not result(server.upload(scan(4)))["isError"]
    with open_sockets.pop() as sock:
        assert _read_status(sock) == 408


def test_a_body_that_only_trickles_in_ends_at_the_total_limit(
    serve: Callable[..., Server],
) -> None:
    """Every part comes long before the body counts as stalled."""
    server = serve(BODY_TOTAL="3", BODY_STALL="60")
    with socket.create_connection(("127.0.0.1", server.port), timeout=0.25) as sock:
        sock.sendall(
            b"POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer slow\r\n"
            b"Content-Type: application/json\r\nContent-Length: 30000000\r\n\r\n{"
        )
        started, answer = time.monotonic(), b""
        while not answer and time.monotonic() - started < 12:
            sock.sendall(b" ")
            with contextlib.suppress(TimeoutError):
                answer = sock.recv(200)
    assert answer.startswith(b"HTTP/1.1 408 ")
    assert 2.5 < time.monotonic() - started < 8


def test_a_caller_who_hangs_up_keeps_the_place_until_the_tool_is_done(
    serve: Callable[..., Server], paperless: Paperless
) -> None:
    """Else sending and hanging up would start any number of uploads."""
    server, body = serve(), upload_body(scan(4))
    paperless.hold.clear()
    for n in range(LARGE_AT_ONCE):
        session = server.session(f"quick{n}")
        with socket.create_connection(("127.0.0.1", server.port), timeout=10) as sock:
            sock.sendall(
                f"POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer quick{n}\r\n"
                "Accept: application/json, text/event-stream\r\n"
                f"Content-Type: application/json\r\nMcp-Session-Id: {session}\r\n"
                f"Content-Length: {len(body)}\r\n\r\n".encode()
            )
            sock.sendall(body)
            assert paperless.arrived.acquire(timeout=20)
    refused = server.upload(scan(4))
    assert refused.status_code == 503
    assert refusal(refused).startswith("busy: ")
    paperless.hold.set()
    assert not result(server.upload(scan(4)))["isError"]


@NEEDS_PROC
def test_the_memory_of_an_upload_is_given_back(serve: Callable[..., Server]) -> None:
    """Every upload opens a session of its own, and none of them is ever closed."""
    server, data = serve(), scan(25)
    # How much the allocator keeps settles with the first ones, depending on the
    # version of Python; a kept upload would add some 70 MiB each time.
    peaks = []
    for _ in range(12):
        result(server.upload(data))
        peaks.append(server.memory("VmHWM"))
    assert peaks[-1] - peaks[5] < 70, peaks


# -- the limit of the library ---------------------------------------------------------


def test_a_library_without_the_known_limit_stops_the_start() -> None:
    app = create_app(make_settings())
    with pytest.raises(LibraryLimitError, match="mcp"):
        # Before the start there is no session manager to set it on.
        raise_library_limit(app, "/mcp", MIB)
