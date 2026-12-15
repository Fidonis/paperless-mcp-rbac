"""Retention: delete_document refuses while a retention period runs, from the custom
field or the retention table, and fails closed on anything it cannot read for certain;
get_document_metadata shows the effective date."""
from __future__ import annotations

import logging
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from conftest import PAPERLESS, error_text, make_settings

from paperless import retention
from paperless.retention import Retention, RetentionError, RetentionTable

TODAY = date(2026, 12, 10)
DOC = f"{PAPERLESS}/api/documents/12/"
FIELDS = f"{PAPERLESS}/api/custom_fields/"
RETAIN_UNTIL = {"id": 5, "name": "Retain until", "data_type": "date"}


@pytest.fixture(autouse=True)
def _frozen_today(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(retention, "today", lambda: TODAY)


def _document(
    *, field: Any = None, document_type: int | None = 3, created: Any = "2026-03-01", **extra: Any
) -> dict[str, Any]:
    custom_fields = [] if field is None else [{"field": 5, "value": field}]
    return {
        "id": 12,
        "document_type": document_type,
        "created": created,
        "custom_fields": custom_fields,
        **extra,
    }


def _paperless(
    document: dict[str, Any] | None,
    *,
    fields: list[dict[str, Any]] | None = None,
    fields_status: int = 200,
    document_status: int = 200,
) -> tuple[respx.Route, respx.Route, respx.Route]:
    doc = respx.get(DOC).mock(return_value=httpx.Response(document_status, json=document or {}))
    lookup = respx.get(FIELDS).mock(
        return_value=httpx.Response(
            fields_status, json={"count": len(fields or []), "results": fields or []}
        )
    )
    delete = respx.delete(DOC).mock(return_value=httpx.Response(204))
    return doc, lookup, delete


def _table(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "retention.yaml"
    path.write_text(text, encoding="utf-8")
    return path


async def _delete(mcp_client, settings: Any) -> dict[str, Any]:
    async with mcp_client(settings) as mcp:
        result: dict[str, Any] = await mcp.call("delete_document", {"id": 12})
    return result


# ---------------------------------------------------------------------------
# The custom field
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("until", ["2036-12-31", "2026-12-10"])
@respx.mock
async def test_a_future_or_todays_field_date_refuses(mcp_client, until: str) -> None:
    _, _, delete = _paperless(_document(field=until), fields=[RETAIN_UNTIL])
    text = error_text(await _delete(mcp_client, make_settings(None)))
    assert text == (
        f"retention_active: document 12 is kept until {until} (retention field); "
        "nothing was deleted"
    )
    assert delete.call_count == 0


@respx.mock
async def test_a_passed_field_date_lets_the_deletion_through(mcp_client) -> None:
    doc, lookup, delete = _paperless(_document(field="2026-12-09"), fields=[RETAIN_UNTIL])
    result = await _delete(mcp_client, make_settings(None))
    assert result["structuredContent"] == {"deleted": True}
    assert delete.call_count == 1
    # Only what the check needs is read, never the content.
    assert doc.calls.last.request.url.params["fields"] == "id,document_type,created,custom_fields"
    assert lookup.calls.last.request.url.params["name__iexact"] == "Retain until"


@respx.mock
async def test_the_field_name_is_configurable(mcp_client) -> None:
    field = {"id": 5, "name": "Aufbewahren bis", "data_type": "date"}
    _, lookup, delete = _paperless(_document(field="2036-12-31"), fields=[field])
    settings = make_settings(None, paperless_retention_field="Aufbewahren bis")
    assert error_text(await _delete(mcp_client, settings)).startswith("retention_active:")
    assert lookup.calls.last.request.url.params["name__iexact"] == "Aufbewahren bis"
    assert delete.call_count == 0


@respx.mock
async def test_an_empty_field_and_no_table_let_the_deletion_through(mcp_client) -> None:
    _, _, delete = _paperless(_document(field=None, custom_fields=[{"field": 5, "value": None}]),
                              fields=[RETAIN_UNTIL])
    assert (await _delete(mcp_client, make_settings(None)))["structuredContent"] == {"deleted": True}
    assert delete.call_count == 1


@respx.mock
async def test_neither_field_nor_table_needs_no_lookup(mcp_client) -> None:
    _, lookup, delete = _paperless(_document())
    assert (await _delete(mcp_client, make_settings(None)))["structuredContent"] == {"deleted": True}
    assert lookup.call_count == 0
    assert delete.call_count == 1


@respx.mock
async def test_other_custom_fields_do_not_count(mcp_client) -> None:
    document = _document(custom_fields=[{"field": 8, "value": "2099-01-01"}])
    _, _, delete = _paperless(document, fields=[RETAIN_UNTIL])
    assert (await _delete(mcp_client, make_settings(None)))["structuredContent"] == {"deleted": True}
    assert delete.call_count == 1


@respx.mock
async def test_a_field_named_in_another_case_refuses(mcp_client) -> None:
    # Paperless matches the name ignoring case; such a field is not passed over.
    other_case = {"id": 5, "name": "retain until", "data_type": "date"}
    _, _, delete = _paperless(_document(field="2099-01-01"), fields=[other_case])
    text = error_text(await _delete(mcp_client, make_settings(None)))
    assert text == (
        "retention_invalid: the custom field 'Retain until' exists only in a different case "
        "('retain until'); rename it or set PAPERLESS_RETENTION_FIELD"
    )
    assert delete.call_count == 0


@respx.mock
async def test_the_exact_name_among_case_variants_is_not_unique(mcp_client) -> None:
    other_case = {"id": 6, "name": "RETAIN UNTIL", "data_type": "date"}
    _, _, delete = _paperless(_document(field="2020-01-01"), fields=[RETAIN_UNTIL, other_case])
    text = error_text(await _delete(mcp_client, make_settings(None)))
    assert text == "retention_invalid: the custom field 'Retain until' is not unique"
    assert delete.call_count == 0


@respx.mock
async def test_a_paperless_without_the_field_has_no_field_date(mcp_client) -> None:
    _, _, delete = _paperless(_document(field="2099-01-01"), fields=[])
    assert (await _delete(mcp_client, make_settings(None)))["structuredContent"] == {"deleted": True}
    assert delete.call_count == 1


@pytest.mark.parametrize(
    ("value", "fields", "message"),
    [
        ("31.12.2030", [RETAIN_UNTIL], "the value of the custom field 'Retain until' of document 12 is not a date"),
        ("2030-02-30", [RETAIN_UNTIL], "the value of the custom field 'Retain until' of document 12 is not a date"),
        (20301231, [RETAIN_UNTIL], "the value of the custom field 'Retain until' of document 12 is not a date"),
        ("2030-12-31", [{**RETAIN_UNTIL, "data_type": "string"}],
         "the custom field 'Retain until' is not of data type date"),
        ("2030-12-31", [RETAIN_UNTIL, {**RETAIN_UNTIL, "id": 6}], "the custom field 'Retain until' is not unique"),
        ("2030-12-31", [{**RETAIN_UNTIL, "id": "5"}], "the custom field 'Retain until' is not unique"),
    ],
)
@respx.mock
async def test_a_malformed_field_refuses(
    mcp_client, value: Any, fields: list[dict[str, Any]], message: str
) -> None:
    _, _, delete = _paperless(_document(field=value), fields=fields)
    text = error_text(await _delete(mcp_client, make_settings(None)))
    assert text == f"retention_invalid: {message}"
    assert delete.call_count == 0


@pytest.mark.parametrize(
    "document",
    [
        _document(custom_fields="not a list"),
        "not a document",
    ],
)
@respx.mock
async def test_a_malformed_document_answer_refuses(mcp_client, document: Any) -> None:
    respx.get(DOC).mock(return_value=httpx.Response(200, json=document))
    respx.get(FIELDS).mock(return_value=httpx.Response(200, json={"results": [RETAIN_UNTIL]}))
    delete = respx.delete(DOC).mock(return_value=httpx.Response(204))
    text = error_text(await _delete(mcp_client, make_settings(None)))
    assert text.startswith("retention_invalid: Paperless answered")
    assert delete.call_count == 0


@respx.mock
async def test_a_malformed_custom_field_list_refuses(mcp_client) -> None:
    respx.get(DOC).mock(return_value=httpx.Response(200, json=_document(field="2030-01-01")))
    respx.get(FIELDS).mock(return_value=httpx.Response(200, json={"results": "nothing"}))
    delete = respx.delete(DOC).mock(return_value=httpx.Response(204))
    text = error_text(await _delete(mcp_client, make_settings(None)))
    assert text == "retention_invalid: Paperless answered malformed custom fields"
    assert delete.call_count == 0


@respx.mock
async def test_custom_fields_the_caller_may_not_look_up_refuse(mcp_client) -> None:
    _, _, delete = _paperless(_document(field="2020-01-01"), fields_status=403)
    text = error_text(await _delete(mcp_client, make_settings(None)))
    assert text.startswith("retention_unverifiable: the document carries custom fields")
    assert delete.call_count == 0


@pytest.mark.parametrize(("status", "message"), [(403, "forbidden"), (404, "not_found")])
@respx.mock
async def test_a_document_the_caller_cannot_see_is_not_deleted(
    mcp_client, status: int, message: str
) -> None:
    _, _, delete = _paperless(None, document_status=status)
    assert error_text(await _delete(mcp_client, make_settings(None))) == message
    assert delete.call_count == 0


@pytest.mark.parametrize(("status", "message"), [(403, "forbidden"), (404, "not_found")])
@respx.mock
async def test_paperless_refusing_the_deletion_itself(mcp_client, status: int, message: str) -> None:
    respx.get(DOC).mock(return_value=httpx.Response(200, json=_document()))
    respx.delete(DOC).mock(return_value=httpx.Response(status, json={}))
    assert error_text(await _delete(mcp_client, make_settings(None))) == message


# ---------------------------------------------------------------------------
# The retention table
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("created", "years", "until"),
    [
        ("2026-03-01", 10, "2036-12-31"),
        ("2016-12-31", 10, "2026-12-31"),
        # Paperless before 2.16 answers a date-time.
        ("2016-06-01T00:00:00+02:00", 10, "2026-12-31"),
    ],
)
@respx.mock
async def test_a_running_table_period_refuses_when_the_field_is_empty(
    mcp_client, tmp_path: Path, created: str, years: int, until: str
) -> None:
    table = _table(tmp_path, f"document_types:\n  3: {years}\n")
    _, _, delete = _paperless(_document(created=created), fields=[RETAIN_UNTIL])
    settings = make_settings(None, paperless_retention_table=str(table))
    text = error_text(await _delete(mcp_client, settings))
    assert text == (
        f"retention_active: document 12 is kept until {until} (retention table); "
        "nothing was deleted"
    )
    assert delete.call_count == 0


@pytest.mark.parametrize(
    ("document", "table"),
    [
        (_document(created="2015-12-31"), "document_types:\n  3: 10\n"),
        (_document(document_type=4), "document_types:\n  3: 10\n"),
        (_document(document_type=None), "document_types:\n  3: 10\n"),
        (_document(), "# examples only\n# document_types:\n#   3: 10\n"),
        (_document(), "document_types:\n"),
    ],
)
@respx.mock
async def test_a_table_without_a_running_period_lets_the_deletion_through(
    mcp_client, tmp_path: Path, document: dict[str, Any], table: str
) -> None:
    _, _, delete = _paperless(document)
    settings = make_settings(None, paperless_retention_table=str(_table(tmp_path, table)))
    assert (await _delete(mcp_client, settings))["structuredContent"] == {"deleted": True}
    assert delete.call_count == 1


@pytest.mark.parametrize(
    ("field", "allowed"),
    [("2026-01-01", True), ("2040-01-01", False)],
)
@respx.mock
async def test_with_both_the_field_decides(mcp_client, tmp_path: Path, field: str, allowed: bool) -> None:
    table = _table(tmp_path, "document_types:\n  3: 30\n")
    _, _, delete = _paperless(_document(field=field), fields=[RETAIN_UNTIL])
    result = await _delete(mcp_client, make_settings(None, paperless_retention_table=str(table)))
    if allowed:
        assert result["structuredContent"] == {"deleted": True}
    else:
        assert error_text(result).endswith("is kept until 2040-01-01 (retention field); nothing was deleted")
    assert delete.call_count == (1 if allowed else 0)


@pytest.mark.parametrize("created", [None, "", "yesterday", 20260301])
@respx.mock
async def test_no_usable_created_date_refuses_where_the_table_applies(
    mcp_client, tmp_path: Path, created: Any
) -> None:
    table = _table(tmp_path, "document_types:\n  3: 10\n")
    _, _, delete = _paperless(_document(created=created))
    text = error_text(await _delete(mcp_client, make_settings(None, paperless_retention_table=str(table))))
    assert text == "retention_invalid: document 12 has no usable created date for the retention table"
    assert delete.call_count == 0


@respx.mock
async def test_a_period_beyond_the_calendar_refuses(mcp_client, tmp_path: Path) -> None:
    table = _table(tmp_path, "document_types:\n  3: 200\n")
    _, _, delete = _paperless(_document(created="9900-01-01"))
    text = error_text(await _delete(mcp_client, make_settings(None, paperless_retention_table=str(table))))
    assert text == "retention_invalid: the retention period ends after the year 9999"
    assert delete.call_count == 0


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        ("document_types: [3, 10]\n", "malformed (document_types is not a mapping)"),
        ("- 3\n", "malformed (only the key document_types is allowed)"),
        ("document_types: {}\nextra: 1\n", "malformed (only the key document_types is allowed)"),
        ("document_types:\n  invoices: 10\n", "malformed (a key is not a document type id)"),
        ("document_types:\n  0: 10\n", "malformed (a key is not a document type id)"),
        ('document_types:\n  "0": 10\n', "malformed (a key is not a document type id)"),
        ("document_types:\n  true: 10\n", "malformed (a key is not a document type id)"),
        ("document_types:\n  3: 10\n  3: 6\n", "malformed (a key is given twice)"),
        ("document_types:\n  3: 10\ndocument_types:\n  4: 6\n", "malformed (a key is given twice)"),
        ("document_types:\n  [1, 2]: 10\n", "malformed (not YAML)"),
        ('document_types:\n  3: 10\n  "3": 6\n', "malformed (document type 3 is given twice)"),
        ("document_types:\n  3: 0\n", "malformed (the period of document type 3 is not a whole number of years from 1 to 200)"),
        ("document_types:\n  3: 201\n", "malformed (the period of document type 3 is not a whole number of years from 1 to 200)"),
        ("document_types:\n  3: 1.5\n", "malformed (the period of document type 3 is not a whole number of years from 1 to 200)"),
        ('document_types:\n  3: "10"\n', "malformed (the period of document type 3 is not a whole number of years from 1 to 200)"),
        ("document_types:\n  3: true\n", "malformed (the period of document type 3 is not a whole number of years from 1 to 200)"),
        ("document_types: [unclosed\n", "malformed (not YAML)"),
        (f"document_types:\n  {'9' * 5000}: 10\n", "malformed (not YAML)"),
        ("document_types:\n  3: 2026-13-45\n", "malformed (not YAML)"),
        ("document_types: " + "[" * 5000, "malformed (not YAML)"),
    ],
)
def test_a_malformed_table_is_refused(tmp_path: Path, content: str, reason: str) -> None:
    path = _table(tmp_path, content)
    with pytest.raises(RetentionError) as caught:
        RetentionTable(path).load()
    assert caught.value.code == "retention_invalid"
    assert str(caught.value) == f"the retention table {path} is {reason}"


def test_table_limits_and_files(tmp_path: Path) -> None:
    big = tmp_path / "big.yaml"
    big.write_bytes(b"#" * (retention.MAX_TABLE_BYTES + 1))
    binary = tmp_path / "binary.yaml"
    binary.write_bytes(b"\xff\xfe")
    cases = {
        tmp_path / "absent.yaml": "missing",
        tmp_path: "unreadable",
        big: "malformed (too large)",
        binary: "malformed (not YAML)",
    }
    for path, reason in cases.items():
        with pytest.raises(RetentionError) as caught:
            RetentionTable(path).load()
        assert str(caught.value) == f"the retention table {path} is {reason}"


def test_a_valid_table(tmp_path: Path) -> None:
    path = _table(tmp_path, "# periods\ndocument_types:\n  3: 10   # booking records\n  '7': 6\n")
    assert RetentionTable(path).load() == {3: 10, 7: 6}
    assert RetentionTable(_table(tmp_path, "")).load() == {}


@respx.mock
async def test_a_malformed_or_missing_table_refuses_every_deletion(mcp_client, tmp_path: Path) -> None:
    _, _, delete = _paperless(_document())
    for table in (_table(tmp_path, "document_types: nope\n"), tmp_path / "absent.yaml"):
        settings = make_settings(None, paperless_retention_table=str(table))
        assert error_text(await _delete(mcp_client, settings)).startswith(
            f"retention_invalid: the retention table {table} is"
        )
    assert delete.call_count == 0


@respx.mock
async def test_an_edited_table_applies_without_a_restart(mcp_client, tmp_path: Path) -> None:
    table = _table(tmp_path, "document_types:\n  3: 10\n")
    respx.get(DOC).mock(return_value=httpx.Response(200, json=_document()))
    delete = respx.delete(DOC).mock(return_value=httpx.Response(204))
    async with mcp_client(make_settings(None, paperless_retention_table=str(table))) as mcp:
        assert error_text(await mcp.call("delete_document", {"id": 12})).startswith("retention_active:")
        table.write_text("document_types:\n  4: 10\n", encoding="utf-8")
        result = await mcp.call("delete_document", {"id": 12})
    assert result["structuredContent"] == {"deleted": True}
    assert delete.call_count == 1


def test_a_broken_table_is_logged_at_start(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    from mcp_app.server import create_app

    caplog.set_level(logging.INFO)
    create_app(make_settings(None, paperless_retention_table=str(tmp_path / "absent.yaml")))
    assert "is missing; delete_document refuses every deletion" in caplog.text
    create_app(make_settings(None, paperless_retention_table=str(_table(tmp_path, "document_types:\n  3: 1\n"))))
    assert "holds 1 document types" in caplog.text


def test_settings_keep_the_safeguard_when_rendered_empty() -> None:
    settings = make_settings(None, paperless_retention_field="  ", paperless_retention_table="")
    assert settings.paperless_retention_field == "Retain until"
    assert settings.paperless_retention_table is None


def test_retention_is_inclusive_of_its_last_day() -> None:
    kept = Retention(date(2026, 12, 10), "field")
    assert kept.active(date(2026, 12, 10))
    assert not kept.active(date(2026, 12, 11))
    assert not Retention().active(TODAY)


# ---------------------------------------------------------------------------
# get_document_metadata shows the effective date
# ---------------------------------------------------------------------------


METADATA = {"original_checksum": "abc", "original_size": 10, "has_archive_version": False}


@pytest.mark.parametrize(
    ("document", "table", "fields_status", "expected"),
    [
        (_document(field="2036-12-31"), None, 200,
         {"until": "2036-12-31", "source": "field", "active": True, "error": None}),
        (_document(field="2020-01-01"), None, 200,
         {"until": "2020-01-01", "source": "field", "active": False, "error": None}),
        (_document(), "document_types:\n  3: 10\n", 200,
         {"until": "2036-12-31", "source": "table", "active": True, "error": None}),
        (_document(), None, 200, {"until": None, "source": None, "active": False, "error": None}),
        (_document(field="soon"), None, 200,
         {"until": None, "source": None, "active": True, "error": "retention_invalid"}),
        (_document(field="2020-01-01"), None, 403,
         {"until": None, "source": None, "active": True, "error": "retention_unverifiable"}),
    ],
)
@respx.mock
async def test_metadata_shows_the_retention(
    mcp_client, tmp_path: Path, document: dict[str, Any], table: str | None, fields_status: int,
    expected: dict[str, Any],
) -> None:
    respx.get(f"{DOC}metadata/").mock(return_value=httpx.Response(200, json=METADATA))
    _, _, delete = _paperless(document, fields=[RETAIN_UNTIL], fields_status=fields_status)
    overrides = {"paperless_retention_table": str(_table(tmp_path, table))} if table else {}
    async with mcp_client(make_settings(None, **overrides)) as mcp:
        result = await mcp.call("get_document_metadata", {"id": 12})
    assert result["structuredContent"] == {**METADATA, "retention": expected}
    assert delete.call_count == 0


@pytest.mark.parametrize(("status", "message"), [(403, "forbidden"), (404, "not_found")])
@respx.mock
async def test_metadata_errors(mcp_client, status: int, message: str) -> None:
    respx.get(f"{DOC}metadata/").mock(return_value=httpx.Response(status, json={}))
    async with mcp_client(make_settings(None)) as mcp:
        assert error_text(await mcp.call("get_document_metadata", {"id": 12})) == message


# ---------------------------------------------------------------------------
# update_document cannot end a running retention early
# ---------------------------------------------------------------------------


def _updatable(document: dict[str, Any], fields: list[dict[str, Any]] | None = None) -> respx.Route:
    respx.get(DOC).mock(return_value=httpx.Response(200, json=document))
    respx.get(FIELDS).mock(
        return_value=httpx.Response(200, json={"count": len(fields or []), "results": fields or []})
    )
    return respx.patch(DOC).mock(return_value=httpx.Response(200, json={"id": 12}))


async def _update(mcp_client, settings: Any, **arguments: Any) -> dict[str, Any]:
    async with mcp_client(settings) as mcp:
        result: dict[str, Any] = await mcp.call("update_document", {"id": 12, **arguments})
    return result


@pytest.mark.parametrize(
    "custom_fields",
    [
        [],  # every custom field cleared
        [{"field": 5, "value": None}],  # the retention field emptied
        [{"field": 5, "value": "2026-12-09"}],  # brought forward into the past
        [{"field": 5, "value": "2030-01-01"}],  # brought forward, still running
        [{"field": 8, "value": "x"}],  # replaced by another field
    ],
)
@respx.mock
async def test_a_running_field_date_cannot_be_removed_or_brought_forward(
    mcp_client, custom_fields: list[dict[str, Any]]
) -> None:
    patch = _updatable(_document(field="2036-12-31"), [RETAIN_UNTIL])
    text = error_text(await _update(mcp_client, make_settings(None), custom_fields=custom_fields))
    assert text == (
        "retention_active: document 12 is kept until 2036-12-31 (retention field); "
        "the change would end its retention earlier; nothing was changed"
    )
    assert patch.call_count == 0


@pytest.mark.parametrize("value", ["2036-12-31", "2040-06-30"])
@respx.mock
async def test_a_running_field_date_can_be_kept_or_extended(mcp_client, value: str) -> None:
    patch = _updatable(_document(field="2036-12-31"), [RETAIN_UNTIL])
    result = await _update(
        mcp_client, make_settings(None), custom_fields=[{"field": 5, "value": value}]
    )
    assert result["structuredContent"] == {"id": 12}
    assert patch.call_count == 1


@respx.mock
async def test_a_running_table_period_cannot_be_left_by_changing_the_type(
    mcp_client, tmp_path: Path
) -> None:
    table = _table(tmp_path, "document_types:\n  3: 10\n  4: 2\n")
    settings = make_settings(None, paperless_retention_table=str(table))
    for new_type in (9, 4):  # no period, a shorter period
        patch = _updatable(_document())
        text = error_text(await _update(mcp_client, settings, document_type=new_type))
        assert text.startswith("retention_active: document 12 is kept until 2036-12-31 (retention table)")
        assert patch.call_count == 0


@respx.mock
async def test_a_type_with_a_longer_period_is_accepted(mcp_client, tmp_path: Path) -> None:
    table = _table(tmp_path, "document_types:\n  3: 10\n  4: 30\n")
    patch = _updatable(_document())
    settings = make_settings(None, paperless_retention_table=str(table))
    assert (await _update(mcp_client, settings, document_type=4))["structuredContent"] == {"id": 12}
    assert patch.call_count == 1


@respx.mock
async def test_clearing_a_field_that_falls_back_to_a_later_table_date_is_accepted(
    mcp_client, tmp_path: Path
) -> None:
    table = _table(tmp_path, "document_types:\n  3: 30\n")
    patch = _updatable(_document(field="2030-01-01"), [RETAIN_UNTIL])
    settings = make_settings(None, paperless_retention_table=str(table))
    assert (await _update(mcp_client, settings, custom_fields=[]))["structuredContent"] == {"id": 12}
    assert patch.call_count == 1


@respx.mock
async def test_without_a_running_retention_every_change_goes_through(mcp_client) -> None:
    patch = _updatable(_document(field="2026-12-09"), [RETAIN_UNTIL])
    result = await _update(mcp_client, make_settings(None), custom_fields=[], document_type=9)
    assert result["structuredContent"] == {"id": 12}
    assert patch.call_count == 1


@respx.mock
async def test_an_unreadable_retention_refuses_the_change(mcp_client) -> None:
    patch = _updatable(_document(field="31.12.2036"), [RETAIN_UNTIL])
    text = error_text(
        await _update(mcp_client, make_settings(None), custom_fields=[{"field": 5, "value": "2020-01-01"}])
    )
    assert text.startswith("retention_invalid: the value of the custom field")
    assert patch.call_count == 0


@respx.mock
async def test_a_non_date_value_for_a_running_field_is_refused(mcp_client) -> None:
    patch = _updatable(_document(field="2036-12-31"), [RETAIN_UNTIL])
    text = error_text(
        await _update(mcp_client, make_settings(None), custom_fields=[{"field": 5, "value": "soon"}])
    )
    assert text.startswith("retention_invalid:")
    assert patch.call_count == 0


@respx.mock
async def test_other_fields_need_no_retention_check(mcp_client) -> None:
    document = respx.get(DOC)
    patch = respx.patch(DOC).mock(return_value=httpx.Response(200, json={"id": 12}))
    result = await _update(mcp_client, make_settings(None), title="Renamed", tags=[1], owner=2)
    assert result["structuredContent"] == {"id": 12}
    assert document.call_count == 0 and patch.call_count == 1


@pytest.mark.parametrize(
    "custom_fields",
    [
        [{"field": 5, "value": "2099-12-31"}, {"field": 5, "value": "2000-01-01"}],
        [{"field": 5, "value": "2000-01-01"}, {"field": 5, "value": "2099-12-31"}],
        [{"field": 8, "value": "a"}, {"field": 8, "value": "b"}],
        [{"field": 8, "value": "a"}, {"field": 5, "value": "2099-12-31"}, {"field": 8, "value": None}],
    ],
)
@respx.mock
async def test_a_field_given_twice_is_refused_before_paperless_is_asked(
    mcp_client, custom_fields: list[dict[str, Any]]
) -> None:
    document = respx.get(DOC)
    patch = respx.patch(DOC)
    text = error_text(await _update(mcp_client, make_settings(None), custom_fields=custom_fields))
    assert text == "invalid_input: custom_fields: a field is given more than once"
    assert document.call_count == 0 and patch.call_count == 0


@respx.mock
async def test_a_document_carrying_the_retention_field_twice_refuses_deletion(mcp_client) -> None:
    document = _document(custom_fields=[{"field": 5, "value": "2000-01-01"}, {"field": 5, "value": "2099-12-31"}])
    _, _, delete = _paperless(document, fields=[RETAIN_UNTIL])
    text = error_text(await _delete(mcp_client, make_settings(None)))
    assert text == "retention_invalid: the custom field 'Retain until' is given more than once for document 12"
    assert delete.call_count == 0
