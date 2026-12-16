"""The personal area for Mein Bereich: token check, persons and papaia-me only, counts of
what the person owns, the export (metadata only, step-up), one audit row, TLS."""
from __future__ import annotations

import asyncio
import datetime as dt
import io
import json
import ssl
import threading
import time
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
from conftest import PAPERLESS, SECRET, make_settings
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from papaia_kit.audit import validate_event

from auth.models import OIDCClaims
from auth.oidc import InvalidTokenError, OIDCValidator
from config import Settings
from mcp_app import personal
from mcp_app.audit import AuditTrail
from mcp_app.server import catalog_id, create_app

ANNA = 7
OTHER = 9
NOW = int(time.time())


def claims(**overrides: Any) -> OIDCClaims:
    values: dict[str, Any] = {
        "sub": "4b0c8f3e-1d2a-4c5b-9e6f-7a8b9c0d1e2f",
        "preferred_username": "anna",
        "azp": personal.ME_CLIENT,
        "aud": "mcp-paperless",
        "sid": "session-1",
        "iat": NOW - 30,
        "auth_time": NOW - 60,
        "exp": NOW + 270,
    }
    values.update(overrides)
    return OIDCClaims(**values)


class MemoryOutbox:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def record(self, event: Mapping[str, Any]) -> int:
        self.rows.append(dict(event))
        return len(self.rows)

    def run(self, stop: threading.Event) -> None:
        stop.wait()


def _rows(objects: list[dict[str, Any]], request: httpx.Request) -> httpx.Response:
    """One page of ``objects`` the way Paperless pages them (page number, page size)."""
    params = request.url.params
    page, size = int(params.get("page", "1")), int(params.get("page_size", "25"))
    start = (page - 1) * size
    chunk = objects[start : start + size]
    more = start + size < len(objects)
    next_url = f"{PAPERLESS}{request.url.path}?page={page + 1}" if more else None
    return httpx.Response(200, json={"count": len(objects), "next": next_url, "results": chunk})


class FakePaperless:
    """Paperless as anna sees it through the gate; records every request."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.status: dict[str, int] = {}
        self.answers: dict[str, httpx.Response] = {}
        self.delay: dict[str, float] = {}
        self.ui_settings: httpx.Response = httpx.Response(
            200,
            json={
                "user": {"id": ANNA, "username": "anna", "is_superuser": False},
                "permissions": ["view_document", "view_tag", "view_uisettings"],
            },
        )
        note = {"id": 0, "note": "", "format": "plain", "created": "2026-12-01T09:00:00Z"}
        self.documents: list[dict[str, Any]] = [
            {
                "id": 41,
                "owner": ANNA,
                "title": "Lease",
                "content": "OCR TEXT OF THE LEASE",
                "created": "2026-03-01",
                "tags": [5],
                "permissions": {"view": {"users": [OTHER]}},
                "notes": [
                    {**note, "id": 1, "note": "pay rent", "user": {"id": ANNA}},
                    {**note, "id": 2, "note": "seen", "user": {"id": OTHER}},
                ],
            },
            {"id": 40, "owner": ANNA, "title": "Invoice", "content": "X", "notes": []},
            {
                "id": 33,
                "owner": OTHER,
                "title": "Shared",
                "content": "Y",
                "notes": [{**note, "id": 3, "note": "on a shared one", "user": {"id": ANNA}}],
            },
            {"id": 12, "owner": None, "title": "Unowned", "content": "Z", "notes": []},
        ]
        self.kinds: dict[str, list[dict[str, Any]]] = {
            "tags": [
                {"id": 5, "owner": ANNA, "name": "tax-2026", "color": "#a6cee3", "document_count": 4},
                {"id": 2, "owner": OTHER, "name": "hr-private"},
            ],
            "correspondents": [{"id": 8, "owner": None, "name": "Dr. Example"}],
            "document_types": [{"id": 3, "owner": ANNA, "name": "Invoice"}],
            "storage_paths": [],
            "ocr_templates": [
                {
                    "id": 11,
                    "owner": ANNA,
                    "name": "Invoice head",
                    "match": "invoice",
                    "matching_algorithm": 1,
                    "is_insensitive": True,
                    "source_width": 1000,
                    "sample_document": 40,
                    "enabled": True,
                    "combine_formats": {"title": "{vendor}"},
                    "created": "2026-12-01T09:00:00Z",
                    "updated": "2026-12-02T09:00:00Z",
                    "zones": [{"id": 1, "name": "vendor", "target": "title", "page": 1}],
                    "permissions": {"view": {"users": [OTHER]}},
                },
                {"id": 12, "owner": OTHER, "name": "hr form", "zones": []},
            ],
        }

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        for prefix, seconds in self.delay.items():
            if path.startswith(prefix):
                await asyncio.sleep(seconds)
        for prefix, answer in self.answers.items():
            if path.startswith(prefix):
                return answer
        for prefix, status in self.status.items():
            if path.startswith(prefix):
                return httpx.Response(status, json={})
        if path == "/api/ui_settings/":
            return self.ui_settings
        name = path.strip("/").removeprefix("api/")
        if name == "documents":
            return self._documents(request)
        return _rows(self.kinds[name], request)

    def _documents(self, request: httpx.Request) -> httpx.Response:
        params = request.url.params
        rows = self.documents
        if "owner__id" in params:
            rows = [d for d in rows if d["owner"] == int(params["owner__id"])]
        if params.get("ordering", "").startswith("-num_notes"):
            rows = sorted(rows, key=lambda d: (-len(d["notes"]), d["id"]))
        else:
            rows = sorted(rows, key=lambda d: d["id"])
        return _rows(rows, request)

    def asked(self, path: str) -> list[httpx.QueryParams]:
        return [r.url.params for r in self.requests if r.url.path == path]


@dataclass
class Harness:
    client: httpx.AsyncClient
    paperless: FakePaperless
    outbox: MemoryOutbox
    stream: io.StringIO
    validate: AsyncMock

    def rows(self, operation: str) -> list[dict[str, Any]]:
        return [r for r in self.outbox.rows if r["operation"] == operation]


@pytest.fixture
async def harness(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, secret_file: Path
) -> AsyncIterator[Harness]:
    """The personal area; ``indirect`` parameters are settings on top."""
    validate = AsyncMock(return_value=claims())
    monkeypatch.setattr(OIDCValidator, "validate", validate)
    outbox, stream = MemoryOutbox(), io.StringIO()
    trail = AuditTrail(
        writer="mcp-paperless", catalog_id=catalog_id(), outbox=outbox, stream=stream
    )
    overrides: dict[str, Any] = getattr(request, "param", {})
    app = create_app(make_settings(secret_file, **overrides), audit=trail)
    fake = FakePaperless()
    with respx.mock(base_url=PAPERLESS, assert_all_called=False) as router:
        router.route(method="GET", path__startswith="/api/").mock(side_effect=fake)
        transport = httpx.ASGITransport(app=app.state.personal_area)
        async with httpx.AsyncClient(transport=transport, base_url="https://me.test") as client:
            yield Harness(client, fake, outbox, stream, validate)


async def get(harness: Harness, path: str, token: str | None = "test-token") -> httpx.Response:
    headers = {"x-papaia-correlation-id": "c0a84e2f-91aa-4b3c-8d7e-6f5a4b3c2d1e"}
    if token is not None:
        headers["authorization"] = f"Bearer {token}"
    return await harness.client.get(path, headers=headers)


# -- who may call --------------------------------------------------------------


async def test_settings_for_papaia_me_with_one_audit_row(harness: Harness) -> None:
    answer = await get(harness, personal.SETTINGS_PATH)
    assert answer.status_code == 200
    assert answer.json() == {"contract": 1, "module": "paperless", "groups": {}}
    assert answer.headers["cache-control"] == "no-store"
    rows = harness.rows("me_settings")
    assert [(r["result"], r["azp"], r["effect"], r["data_class"]) for r in rows] == [
        ("allowed", personal.ME_CLIENT, "read", "internal")
    ]
    assert rows[0]["correlation_id"] == "c0a84e2f-91aa-4b3c-8d7e-6f5a4b3c2d1e"
    validate_event({**rows[0], "source_seq": 1})
    assert harness.paperless.requests == []


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        ({"azp": "papaia-work"}, "client_not_admitted"),
        ({"azp": None}, "client_not_admitted"),
        ({"sid": None}, "service_account"),
        ({"preferred_username": None}, "missing_preferred_username"),
    ],
)
async def test_only_a_person_through_papaia_me(
    harness: Harness, overrides: dict[str, Any], code: str
) -> None:
    harness.validate.return_value = claims(**overrides)
    answer = await get(harness, personal.SUMMARY_PATH)
    assert (answer.status_code, answer.json()["code"]) == (403, "forbidden")
    assert answer.headers["content-type"].startswith("application/problem+json")
    rows = harness.rows("me_data_summary")
    assert [(r["result"], r["error_code"]) for r in rows] == [("denied", code)]
    assert harness.paperless.requests == []


@pytest.mark.parametrize(
    "harness", [{"oidc_required_roles": "paperless-user,paperless-admin"}], indirect=True
)
async def test_the_role_check_of_the_tools_does_not_apply_here(harness: Harness) -> None:
    """A token without any role is answered as without the setting; the gate decides."""
    assert claims().roles == frozenset()
    summary = await get(harness, personal.SUMMARY_PATH)
    export = await get(harness, personal.EXPORT_PATH)
    assert (summary.status_code, export.status_code) == (200, 200)
    assert summary.json()["categories"] and export.json()
    assert [r["result"] for r in harness.outbox.rows] == ["allowed", "allowed"]


async def test_a_token_the_validator_refuses(harness: Harness) -> None:
    harness.validate.side_effect = InvalidTokenError("Token audience mismatch")
    answer = await get(harness, personal.SUMMARY_PATH)
    assert (answer.status_code, answer.json()["code"]) == (401, "unauthorized")
    assert "www-authenticate" in answer.headers
    # No identity to write: refused before, as for the tools.
    assert harness.outbox.rows == []
    assert harness.paperless.requests == []


async def test_no_token_is_unauthorized(harness: Harness) -> None:
    answer = await get(harness, personal.SUMMARY_PATH, None)
    assert answer.status_code == 401
    harness.validate.assert_not_called()
    assert harness.paperless.requests == []


async def test_unknown_routes_and_writes(harness: Harness) -> None:
    answer = await get(harness, "/api/v1/me/data/notes/erase")
    assert (answer.status_code, answer.json()["code"]) == (404, "unknown_operation")
    answer = await harness.client.post(personal.SUMMARY_PATH)
    assert (answer.status_code, answer.json()["code"]) == (405, "not_allowed_now")
    harness.validate.assert_not_called()


# -- summary -------------------------------------------------------------------


async def test_summary_counts_what_the_person_owns(harness: Harness) -> None:
    answer = await get(harness, personal.SUMMARY_PATH)
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert (body["contract"], body["module"]) == (1, "paperless")
    counts = {c["id"]: c["count"] for c in body["categories"]}
    assert counts == {
        "documents": 2,
        "notes": 2,
        "tags": 1,
        "correspondents": 0,
        "document_types": 1,
        "storage_paths": 0,
        "ocr_templates": 1,
    }
    classes = {c["id"]: c["data_class"] for c in body["categories"]}
    assert classes["documents"] == classes["notes"] == "professional_secret"
    assert classes["correspondents"] == "partner_contact"
    for category in body["categories"]:
        assert set(category["title"]) == set(category["purpose"]) == {"de", "en"}
        assert set(category["retention"]) == {"de", "en"}
        assert "records" not in category
    # Counts only: no title, note or name reaches the answer.
    for value in ("Lease", "pay rent", "tax-2026"):
        assert value not in answer.text
    documents = harness.paperless.asked("/api/documents/")
    owned = [q for q in documents if "owner__id" in q]
    assert [(q["owner__id"], q["fields"]) for q in owned] == [(str(ANNA), "id")]
    for query in documents:
        assert "content" not in query.get("fields", "").split(",")
    for request in harness.paperless.requests:
        assert request.headers["x-papaia-remote-user"] == "anna"
        assert request.headers["x-papaia-gate"] == SECRET
        assert request.headers["x-papaia-correlation-id"] == "c0a84e2f-91aa-4b3c-8d7e-6f5a4b3c2d1e"
        assert "authorization" not in request.headers
    rows = harness.rows("me_data_summary")
    assert [(r["result"], r["data_class"]) for r in rows] == [("allowed", "internal")]
    assert "Lease" not in harness.stream.getvalue()


async def test_the_note_scan_stops_at_the_first_document_without_notes(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(personal, "NOTE_SCAN_PAGE", 1)
    await get(harness, personal.SUMMARY_PATH)
    scans = [q for q in harness.paperless.asked("/api/documents/") if "owner__id" not in q]
    assert [q["ordering"] for q in scans] == ["-num_notes,id"] * 3
    assert [q["page"] for q in scans] == ["1", "2", "3"]


async def test_summary_leaves_out_what_it_cannot_tell(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    harness.paperless.status["/api/storage_paths/"] = 403
    monkeypatch.setattr(personal, "SCAN_LIMIT", 2)
    harness.paperless.kinds["tags"].append({"id": 6, "owner": OTHER})
    body = (await get(harness, personal.SUMMARY_PATH)).json()
    counts = {c["id"]: c["count"] for c in body["categories"]}
    assert "storage_paths" not in counts, "no access"
    assert "tags" not in counts, "more visible than the scan reads"
    assert counts["document_types"] == 1


async def test_summary_keeps_within_the_deadline(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(personal, "SUMMARY_DEADLINE", 0.2)
    harness.paperless.delay["/api/tags/"] = 1.0
    started = time.monotonic()
    answer = await get(harness, personal.SUMMARY_PATH)
    assert time.monotonic() - started < 0.8
    ids = [c["id"] for c in answer.json()["categories"]]
    assert "tags" not in ids
    assert "documents" in ids


def test_a_slow_category_meets_the_deadline_before_the_request_timeout() -> None:
    assert personal.SUMMARY_REQUEST_TIMEOUT > personal.SUMMARY_DEADLINE


async def test_summary_bounds_the_account_lookup_as_well(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(personal, "SUMMARY_DEADLINE", 0.2)
    harness.paperless.delay["/api/ui_settings/"] = 1.0
    started = time.monotonic()
    answer = await get(harness, personal.SUMMARY_PATH)
    assert time.monotonic() - started < 0.8
    assert (answer.status_code, answer.json()["code"]) == (502, "unreachable")
    rows = harness.rows("me_data_summary")
    assert [(r["result"], r["error_code"]) for r in rows] == [("error", "paperless_timeout")]


@pytest.mark.parametrize("path", [personal.SUMMARY_PATH, personal.EXPORT_PATH])
async def test_without_the_account_id_nothing_passes_for_nothing_kept(
    harness: Harness, path: str
) -> None:
    # No "UI settings: view": the person's objects cannot be told, which must not
    # read as "the archive keeps nothing".
    harness.paperless.ui_settings = httpx.Response(403, json={})
    answer = await get(harness, path)
    assert (answer.status_code, answer.json()["code"]) == (502, "unreachable")
    assert [r.url.path for r in harness.paperless.requests] == ["/api/ui_settings/"]
    assert [(r["result"], r["error_code"]) for r in harness.outbox.rows] == [
        ("error", "paperless_account_unknown")
    ]


async def test_a_person_without_a_role_of_the_archive_is_forbidden(harness: Harness) -> None:
    harness.paperless.ui_settings = httpx.Response(
        403, json={"error": "paperless_unknown_user"}
    )
    answer = await get(harness, personal.SUMMARY_PATH)
    assert (answer.status_code, answer.json()["code"]) == (403, "forbidden")
    rows = harness.rows("me_data_summary")
    assert [(r["result"], r["error_code"]) for r in rows] == [("denied", "paperless_unknown_user")]


async def test_paperless_failing_answers_502(harness: Harness) -> None:
    harness.paperless.status["/api/correspondents/"] = 500
    answer = await get(harness, personal.SUMMARY_PATH)
    assert (answer.status_code, answer.json()["code"]) == (502, "unreachable")
    rows = harness.rows("me_data_summary")
    assert [(r["result"], r["error_code"]) for r in rows] == [("error", "paperless_http_500")]


async def test_a_missing_gate_secret_answers_502(harness: Harness, secret_file: Path) -> None:
    secret_file.unlink()
    answer = await get(harness, personal.SUMMARY_PATH)
    assert (answer.status_code, answer.json()["code"]) == (502, "unreachable")
    rows = harness.rows("me_data_summary")
    assert [r["error_code"] for r in rows] == ["paperless_gate_secret_unavailable"]
    assert harness.paperless.requests == []


# -- export --------------------------------------------------------------------


@pytest.mark.parametrize("auth_time", [NOW - 301, None])
async def test_export_needs_a_fresh_sign_in(harness: Harness, auth_time: int | None) -> None:
    harness.validate.return_value = claims(auth_time=auth_time)
    answer = await get(harness, personal.EXPORT_PATH)
    body = answer.json()
    assert (answer.status_code, body["code"], body["max_age"]) == (403, "step_up_required", 300)
    assert harness.paperless.requests == []
    rows = harness.rows("me_data_export")
    assert [(r["result"], r["error_code"]) for r in rows] == [("denied", "step_up_required")]


async def test_export_holds_metadata_of_what_the_person_owns(harness: Harness) -> None:
    answer = await get(harness, personal.EXPORT_PATH)
    assert answer.status_code == 200, answer.text
    assert answer.headers["cache-control"] == "no-store"
    body = answer.json()
    assert (body["format"], body["contract"], body["module"]) == (
        "paperless.me-export/1",
        1,
        "paperless",
    )
    assert body["user"] == {"id": ANNA, "user_name": "anna"}
    sections = body["categories"]
    assert list(sections) == [
        "documents",
        "notes",
        "tags",
        "correspondents",
        "document_types",
        "storage_paths",
        "ocr_templates",
    ]
    documents = sections["documents"]
    assert [d["id"] for d in documents["records"]] == [40, 41]
    assert (documents["count"], documents["truncated"], documents["access"]) == (2, False, True)
    lease = documents["records"][1]
    assert lease["title"] == "Lease"
    assert tuple(lease) == personal.DOCUMENTS.select
    # Never the text of a file, never other people's grants.
    assert "OCR TEXT" not in answer.text
    assert "content" not in lease and "permissions" not in lease and "notes" not in lease
    notes = sections["notes"]
    assert notes["records"] == [
        {"id": 1, "document": 41, "note": "pay rent", "created": "2026-12-01T09:00:00Z"},
        {"id": 3, "document": 33, "note": "on a shared one", "created": "2026-12-01T09:00:00Z"},
    ]
    assert "seen" not in json.dumps(notes)
    assert sections["tags"]["records"] == [
        {
            "id": 5,
            "name": "tax-2026",
            "color": "#a6cee3",
            "match": None,
            "matching_algorithm": None,
            "is_insensitive": None,
            "is_inbox_tag": None,
            "parent": None,
        }
    ]
    assert sections["correspondents"]["records"] == []
    assert sections["ocr_templates"]["records"] == [
        {
            "id": 11,
            "name": "Invoice head",
            "match": "invoice",
            "matching_algorithm": 1,
            "is_insensitive": True,
            "enabled": True,
            "sample_document": 40,
            "combine_formats": {"title": "{vendor}"},
            "created": "2026-12-01T09:00:00Z",
            "updated": "2026-12-02T09:00:00Z",
            "zones": [{"id": 1, "name": "vendor", "target": "title", "page": 1}],
        }
    ]
    assert "hr form" not in answer.text
    fields = [q.get("fields", "") for q in harness.paperless.asked("/api/documents/")]
    assert all("content" not in f.split(",") for f in fields)
    rows = harness.rows("me_data_export")
    assert [(r["result"], r["data_class"]) for r in rows] == [("allowed", "professional_secret")]
    for value in ("Lease", "pay rent", "tax-2026"):
        assert value not in harness.stream.getvalue()


async def test_export_marks_no_access_and_a_cut_list(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(personal, "EXPORT_LIMIT", 3)
    harness.paperless.status["/api/storage_paths/"] = 403
    harness.paperless.documents += [
        {"id": 100 + i, "owner": ANNA, "title": "t", "notes": []} for i in range(5)
    ]
    body = (await get(harness, personal.EXPORT_PATH)).json()
    assert body["categories"]["storage_paths"]["access"] is False
    documents = body["categories"]["documents"]
    assert (len(documents["records"]), documents["count"], documents["truncated"]) == (3, 7, True)


# Paperless-ngx before 3.6 serves its web interface for a path it does not know.
OLDER_PAPERLESS = [
    pytest.param(
        httpx.Response(302, headers={"location": "/accounts/login/?next=/api/ocr_templates/"}),
        id="redirect-to-the-sign-in",
    ),
    pytest.param(httpx.Response(200, html="<!doctype html><title>Paperless-ngx</title>"), id="page"),
    pytest.param(httpx.Response(404, json={"detail": "Not found."}), id="not-found"),
]


@pytest.mark.parametrize("unknown", OLDER_PAPERLESS)
async def test_a_paperless_without_ocr_templates_answers_without_them(
    harness: Harness, unknown: httpx.Response
) -> None:
    harness.paperless.answers["/api/ocr_templates/"] = unknown
    summary = await get(harness, personal.SUMMARY_PATH)
    export = await get(harness, personal.EXPORT_PATH)
    assert (summary.status_code, export.status_code) == (200, 200)
    counts = {c["id"]: c["count"] for c in summary.json()["categories"]}
    assert "ocr_templates" not in counts and counts["documents"] == 2 and counts["tags"] == 1
    sections = export.json()["categories"]
    assert "ocr_templates" not in sections and sections["storage_paths"]["access"] is True


async def test_ocr_templates_the_person_may_not_view(harness: Harness) -> None:
    harness.paperless.status["/api/ocr_templates/"] = 403
    summary = (await get(harness, personal.SUMMARY_PATH)).json()
    export = (await get(harness, personal.EXPORT_PATH)).json()
    assert "ocr_templates" not in {c["id"] for c in summary["categories"]}
    assert export["categories"]["ocr_templates"]["access"] is False


@pytest.mark.parametrize("unknown", OLDER_PAPERLESS)
async def test_the_other_kinds_are_never_left_out_like_that(
    harness: Harness, unknown: httpx.Response
) -> None:
    harness.paperless.answers["/api/tags/"] = unknown
    answer = await get(harness, personal.SUMMARY_PATH)
    assert answer.status_code in (500, 502)


async def test_export_pages_through_the_documents(harness: Harness) -> None:
    harness.paperless.documents += [
        {"id": 1000 + i, "owner": ANNA, "title": "d", "notes": []} for i in range(450)
    ]
    body = (await get(harness, personal.EXPORT_PATH)).json()
    documents = body["categories"]["documents"]
    assert (len(documents["records"]), documents["truncated"]) == (452, False)
    pages = [q["page"] for q in harness.paperless.asked("/api/documents/") if "owner__id" in q]
    assert pages == ["1", "2", "3"]


# -- settings and TLS ----------------------------------------------------------


def test_the_listener_port_must_differ(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="ME_PORT"):
        make_settings(None, me_tls_dir=str(tmp_path), me_port=8000, mcp_port=8000)
    assert make_settings(None, me_tls_dir="").me_tls_dir is None
    assert isinstance(make_settings(None, me_tls_dir=str(tmp_path)), Settings)


def _certificate(folder: Path, generation: str) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "paperless-mcp")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("paperless-mcp")]), critical=False
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (folder / "tls.crt").write_bytes(pem)
    (folder / "tls.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (folder / "generation").write_text(generation, encoding="utf-8")
    return pem


async def _handshake(port: int, trusted: bytes) -> bool:
    client = ssl.create_default_context(cadata=trusted.decode())
    try:
        _reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=client, server_hostname="paperless-mcp"
        )
    except ssl.SSLError:
        return False
    writer.close()
    return True


async def test_a_renewed_certificate_serves_new_connections(tmp_path: Path) -> None:
    first = _certificate(tmp_path, "1")
    certificate = personal.Certificate(tmp_path)
    assert certificate.ready
    server = await asyncio.start_server(
        lambda _r, w: w.close(), "127.0.0.1", 0, ssl=certificate.context()
    )
    port = server.sockets[0].getsockname()[1]
    try:
        assert await _handshake(port, first)
        second = _certificate(tmp_path, "2")
        assert certificate.reload()
        assert await _handshake(port, second)
        assert not await _handshake(port, first)
    finally:
        server.close()


def test_missing_files_are_not_ready(tmp_path: Path) -> None:
    assert not personal.Certificate(tmp_path).ready
