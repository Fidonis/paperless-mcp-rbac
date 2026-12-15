"""Retention periods: ``delete_document`` refuses while one runs.

The retention date of a document comes from two places, in this order:

1. A Paperless custom field of data type ``date`` whose name is
   ``PAPERLESS_RETENTION_FIELD`` (default "Retain until"). Its value is the last
   day the document is kept.
2. When that field is empty or the document does not carry it, the retention
   table ``PAPERLESS_RETENTION_TABLE`` (optional): a YAML file mapping document
   type ids to a period in whole years, counted from the end of the calendar
   year of the document's ``created`` date. A period of 10 years for a document
   created on 2026-03-01 keeps it until 2036-12-31.

A document is kept while today (UTC) is on or before that date. Neither field
nor table giving a date means no retention. Anything that does not let the
server tell the date for certain refuses the deletion instead (fail closed): a
field value that is not a date, a retention field of another data type, a
missing, unreadable or malformed table, a document without a usable
``created`` date where the table applies, and custom fields the caller may not
look up while the document carries custom fields.

While a retention period runs, ``update_document`` also refuses a change of
the custom fields or the document type that would remove the date or bring it
forward, so a document cannot be released for deletion early through this
server. A later date is accepted.

The table is read again for every check, so an edited table applies at once.
This is a technical safeguard; the periods themselves are the operator's
responsibility and no legal advice.
"""
from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx
import yaml

from . import api

logger = logging.getLogger(__name__)

# A table is a short list; anything larger is not one.
MAX_TABLE_BYTES = 1_048_576
MAX_YEARS = 200
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_TABLE_KEYS = frozenset({"document_types"})

RETENTION_ACTIVE = "retention_active"
RETENTION_INVALID = "retention_invalid"
RETENTION_UNVERIFIABLE = "retention_unverifiable"

# The document fields a check reads: no title and no content.
DOCUMENT_FIELDS = ("id", "document_type", "created", "custom_fields")


class RetentionError(Exception):
    """The retention date cannot be told for certain; the deletion is refused.

    ``code`` is ``retention_invalid`` (malformed data or table) or
    ``retention_unverifiable`` (the caller may not read what the check needs).
    The message names fields, files and ids, never a document's content.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code

    def tool_message(self) -> str:
        return f"{self.code}: {self}"


@dataclass(frozen=True)
class Retention:
    """The effective retention date of a document and where it comes from."""

    until: date | None = None
    source: str | None = None  # "field" or "table"

    def active(self, today: date) -> bool:
        return self.until is not None and today <= self.until

    def describe(self, today: date) -> dict[str, Any]:
        return {
            "until": self.until.isoformat() if self.until else None,
            "source": self.source,
            "active": self.active(today),
            "error": None,
        }


def today() -> date:
    """The date the checks compare with: UTC, so the server's zone never shortens a period."""
    return datetime.now(UTC).date()


class _DuplicateKeyError(Exception):
    """A YAML mapping gives one key twice."""


class _UniqueKeyLoader(yaml.SafeLoader):  # type: ignore[misc]  # yaml has no type information
    """A safe loader that refuses a key given twice instead of keeping the last one."""


def _construct_unique_mapping(loader: Any, node: Any, deep: bool = False) -> dict[Any, Any]:
    keys: list[Any] = []
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        # A list, not a set: an unhashable key is refused by construct_mapping below.
        if key in keys:
            raise _DuplicateKeyError
        keys.append(key)
    mapping: dict[Any, Any] = loader.construct_mapping(node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


class RetentionTable:
    """The table file at ``path``: document type id to retention period in years.

    Format::

        document_types:
          12: 10   # booking records
          7: 6     # business letters

    An empty file, or ``document_types`` without entries, is an empty table.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _invalid(self, reason: str) -> RetentionError:
        return RetentionError(RETENTION_INVALID, f"the retention table {self.path} is {reason}")

    def load(self) -> dict[int, int]:
        """Read and check the table; raise :class:`RetentionError` when it is unusable."""
        try:
            with self.path.open("rb") as handle:
                raw = handle.read(MAX_TABLE_BYTES + 1)
        except FileNotFoundError:
            raise self._invalid("missing") from None
        except OSError:
            raise self._invalid("unreadable") from None
        if len(raw) > MAX_TABLE_BYTES:
            raise self._invalid("malformed (too large)")
        try:
            data = yaml.load(raw.decode("utf-8"), Loader=_UniqueKeyLoader)
        except _DuplicateKeyError:
            raise self._invalid("malformed (a key is given twice)") from None
        except (ValueError, RecursionError, yaml.YAMLError):
            # ValueError: not UTF-8, or a number or date PyYAML cannot build.
            raise self._invalid("malformed (not YAML)") from None
        if data is None:
            return {}
        if not isinstance(data, dict) or not set(data) <= _TABLE_KEYS:
            raise self._invalid("malformed (only the key document_types is allowed)")
        entries = data.get("document_types")
        if entries is None:
            return {}
        if not isinstance(entries, dict):
            raise self._invalid("malformed (document_types is not a mapping)")
        table: dict[int, int] = {}
        for key, years in entries.items():
            type_id = _type_id(key)
            if type_id is None:
                raise self._invalid("malformed (a key is not a document type id)")
            if type_id in table:
                raise self._invalid(f"malformed (document type {type_id} is given twice)")
            if not _is_int(years) or not 1 <= years <= MAX_YEARS:
                raise self._invalid(
                    f"malformed (the period of document type {type_id} is not a whole "
                    f"number of years from 1 to {MAX_YEARS})"
                )
            table[type_id] = years
        return table

    def check(self) -> bool:
        """Log whether the table is usable right now; never raises."""
        try:
            table = self.load()
        except RetentionError as exc:
            logger.warning("%s; delete_document refuses every deletion until it is fixed", exc)
            return False
        logger.info("Retention table %s holds %d document types", self.path, len(table))
        return True


class RetentionPolicy:
    """Tells the effective retention date of a document, as the calling user sees it."""

    def __init__(
        self,
        field_name: str,
        table: RetentionTable | None = None,
        clock: Callable[[], date] | None = None,
    ) -> None:
        self.field_name = field_name
        self.table = table
        self.clock: Callable[[], date] = clock if clock is not None else today

    async def evaluate(self, client: httpx.AsyncClient, document: Any) -> Retention:
        """The retention of ``document`` (a Paperless document answer)."""
        if not isinstance(document, dict):
            raise RetentionError(RETENTION_INVALID, "Paperless answered no document")
        until = await self._from_field(client, document)
        if until is not None:
            return Retention(until, "field")
        if self.table is None:
            return Retention()
        table = self.table.load()
        type_id = document.get("document_type")
        if not _is_int(type_id) or type_id not in table:
            return Retention()
        created = _created(document.get("created"))
        if created is None:
            raise RetentionError(
                RETENTION_INVALID,
                f"document {document.get('id')} has no usable created date for the retention table",
            )
        year = created.year + table[type_id]
        if year > date.max.year:
            raise RetentionError(RETENTION_INVALID, "the retention period ends after the year 9999")
        return Retention(date(year, 12, 31), "table")

    async def shortened_by(
        self, client: httpx.AsyncClient, document: Any, changes: dict[str, Any]
    ) -> Retention | None:
        """The running retention of ``document`` that ``changes`` (new ``custom_fields``
        or ``document_type``) would remove or bring forward; None when the change may go
        through. Raises :class:`RetentionError` when the current or the resulting date
        cannot be told while a retention may run (fail closed)."""
        current = await self.evaluate(client, document)
        if current.until is None or not current.active(self.clock()):
            return None
        proposed = await self.evaluate(client, {**document, **changes})
        if proposed.until is not None and proposed.until >= current.until:
            return None
        return current

    async def describe(self, client: httpx.AsyncClient, document: Any) -> dict[str, Any]:
        """``{until, source, active, error}`` for a read-only view; a check that would
        refuse the deletion reads as active with its error code."""
        try:
            retention = await self.evaluate(client, document)
        except RetentionError as exc:
            return {"until": None, "source": None, "active": True, "error": exc.code}
        return retention.describe(self.clock())

    async def _from_field(self, client: httpx.AsyncClient, document: dict[str, Any]) -> date | None:
        instances = document.get("custom_fields")
        if instances is None or instances == []:
            return None
        if not isinstance(instances, list):
            raise RetentionError(RETENTION_INVALID, "Paperless answered malformed custom fields")
        field = await self._field(client)
        if field is None:
            return None
        field_id, data_type = field
        values = [
            item.get("value")
            for item in instances
            if isinstance(item, dict) and item.get("field") == field_id
        ]
        values = [value for value in values if value is not None]
        if not values:
            return None
        if data_type != "date":
            raise RetentionError(
                RETENTION_INVALID, f"the custom field {self.field_name!r} is not of data type date"
            )
        if len(values) > 1:
            # Which value Paperless keeps is not defined; no value is chosen here.
            raise RetentionError(
                RETENTION_INVALID,
                f"the custom field {self.field_name!r} is given more than once for "
                f"document {document.get('id')}",
            )
        until = _date(values[0])
        if until is None:
            raise RetentionError(
                RETENTION_INVALID,
                f"the value of the custom field {self.field_name!r} of document "
                f"{document.get('id')} is not a date",
            )
        return until

    async def _field(self, client: httpx.AsyncClient) -> tuple[int, str | None] | None:
        """Id and data type of the retention field; None when Paperless has no such field."""
        response = await api.find_custom_fields(client, name=self.field_name)
        if response is None:
            raise RetentionError(
                RETENTION_UNVERIFIABLE,
                "the document carries custom fields and this account may not look up "
                f"the custom field {self.field_name!r}",
            )
        rows = response.get("results") if isinstance(response, dict) else None
        if not isinstance(rows, list):
            raise RetentionError(RETENTION_INVALID, "Paperless answered malformed custom fields")
        # Paperless matched the name ignoring case. A field whose name differs only
        # in case is no proof that the document has no retention date, so it
        # refuses instead of being passed over.
        wanted = self.field_name.casefold()
        matches = [
            row
            for row in rows
            if isinstance(row, dict)
            and isinstance(row.get("name"), str)
            and row["name"].casefold() == wanted
        ]
        if not matches:
            return None
        if len(matches) > 1 or not _is_int(matches[0].get("id")):
            raise RetentionError(
                RETENTION_INVALID, f"the custom field {self.field_name!r} is not unique"
            )
        if matches[0]["name"] != self.field_name:
            raise RetentionError(
                RETENTION_INVALID,
                f"the custom field {self.field_name!r} exists only in a different case "
                f"({matches[0]['name']!r}); rename it or set PAPERLESS_RETENTION_FIELD",
            )
        data_type = matches[0].get("data_type")
        return matches[0]["id"], data_type if isinstance(data_type, str) else None


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _type_id(key: Any) -> int | None:
    if _is_int(key):
        return key if key >= 1 else None
    if isinstance(key, str) and key.isascii() and key.isdigit():
        number = int(key)
        return number if number >= 1 else None
    return None


def _date(value: Any) -> date | None:
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _created(value: Any) -> date | None:
    """``created`` is a date since Paperless 2.16 and a date-time before."""
    if not isinstance(value, str):
        return None
    found = _date(value)
    if found is not None:
        return found
    try:
        return datetime.fromisoformat(value).date()
    except ValueError:
        return None
