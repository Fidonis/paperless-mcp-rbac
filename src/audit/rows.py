"""Audit rows in the format ``papaia.audit/1``.

``audit.v1.schema.json`` next to this module is a copy of the schema (version
1.4.0) of the papaia platform kit (MIT); a row is checked against its form
``#/$defs/submission`` before it is written, together with the checks the
format adds beyond the schema (size limits, plain JSON, integers only, a real
calendar date). A row that fails is never written: one invalid row would hold
back every later row of the outbox at the audit service.

Problems name the field and the rule only, never a value.
"""
from __future__ import annotations

import json
import os
import re
import time
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from functools import cache
from itertools import islice
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

AUDIT_FORMAT = "papaia.audit/1"
SCHEMA_ID = "https://schemas.papaia.dev/audit.v1.schema.json"
SCHEMA_FILE = Path(__file__).with_name("audit.v1.schema.json")

# Limits of the format, checked before any pattern of the schema runs.
MAX_STRING_LENGTH = 256
MAX_ROW_BYTES = 16 * 1024
MAX_DEPTH = 3
MAX_VALUES = 512
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

_CORRELATION_ID = re.compile(r"[A-Za-z0-9-]{1,64}")
# Shapes of credentials the format refuses in every identifier (#/$defs/token_free).
TOKEN_SHAPED = re.compile(
    r"eyJ[A-Za-z0-9_-]{0,256}\.|[Bb][Ee][Aa][Rr][Ee][Rr][ \t]|-----BEGIN|(^|[^A-Za-z0-9])"
    r"(sk-[A-Za-z0-9_-]{20}|gh[opusr]_[A-Za-z0-9]{20}|github_pat_[A-Za-z0-9_]{20}"
    r"|glpat-[A-Za-z0-9_-]{20}|xox[abeprs]-[A-Za-z0-9-]{10}|AKIA[0-9A-Z]{16})"
)


class InvalidRowError(ValueError):
    """A row does not conform to ``papaia.audit/1``; ``problems`` hold paths and rules."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = tuple(problems)
        super().__init__("audit row rejected: " + "; ".join(self.problems))


def accept_correlation_id(value: str | None) -> str | None:
    """``value`` when it is a correlation id the format accepts, otherwise None.

    A value that is not accepted is never shortened or repaired.
    """
    if value is None or not _CORRELATION_ID.fullmatch(value) or TOKEN_SHAPED.search(value):
        return None
    return value


def new_correlation_id() -> str:
    """A new correlation id: a UUIDv7 (RFC 9562), time-ordered."""
    millis = time.time_ns() // 1_000_000 & ((1 << 48) - 1)
    rand = int.from_bytes(os.urandom(10), "big")
    value = (
        millis << 80
        | 0x7 << 76
        | (rand >> 68 & 0xFFF) << 64
        | 0b10 << 62
        | rand & ((1 << 62) - 1)
    )
    return str(uuid.UUID(int=value))


def event_time(moment: datetime | None = None) -> str:
    """The ``time`` of a row: UTC with milliseconds."""
    moment = (moment or datetime.now(UTC)).astimezone(UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


@cache
def _schema() -> dict[str, Any]:
    schema: dict[str, Any] = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
    if schema.get("$id") != SCHEMA_ID:
        raise RuntimeError(f"{SCHEMA_FILE.name} carries an unexpected $id")
    return schema


def schema_version() -> str:
    return str(_schema()["x-papaia-schema-version"])


def _is_event_time(instance: object) -> bool:
    if not isinstance(instance, str):
        return True
    try:
        datetime.strptime(instance, _TIME_FORMAT)
    except ValueError:
        return False
    return True


@cache
def _validator() -> Draft202012Validator:
    registry: Registry[Any] = Registry().with_resource(
        SCHEMA_ID, Resource.from_contents(_schema())
    )
    formats = FormatChecker(("ipv4", "ipv6"))
    formats.checks("date-time")(_is_event_time)
    return Draft202012Validator(
        {"$ref": f"{SCHEMA_ID}#/$defs/submission"}, registry=registry, format_checker=formats
    )


def validate_submission(row: object) -> None:
    """Raise :class:`InvalidRowError` unless ``row`` is a valid submission."""
    if not isinstance(row, Mapping):
        raise InvalidRowError(["$: not a JSON object"])
    _check_limits(row)
    try:
        text = json.dumps(row, allow_nan=False, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        raise InvalidRowError(["$: not plain JSON"]) from None
    if len(text.encode("utf-8")) > MAX_ROW_BYTES:
        raise InvalidRowError(["$: event too large"])
    errors = sorted(
        _validator().iter_errors(json.loads(text)),
        key=lambda e: (_path(e.absolute_path), str(e.validator)),
    )
    if errors:
        problems: list[str] = []
        for error in errors:
            problem = f"{_path(error.absolute_path)}: {error.validator}"
            if problem not in problems:
                problems.append(problem)
        raise InvalidRowError(problems)


def _check_limits(row: Mapping[str, object]) -> None:
    """Long strings, deep nesting, too many values, fractions and non-string keys."""
    stack: list[tuple[object, tuple[str | int, ...], int]] = [(row, (), 1)]
    values = 0
    while stack:
        node, path, depth = stack.pop()
        values += 1
        if values > MAX_VALUES:
            raise InvalidRowError(["$: event too large"])
        if isinstance(node, str):
            if len(node) > MAX_STRING_LENGTH:
                raise InvalidRowError([f"{_path(path)}: too long"])
            continue
        if isinstance(node, float):
            raise InvalidRowError([f"{_path(path)}: type"])
        children: list[tuple[str | int, object]]
        if isinstance(node, Mapping):
            children = list(islice(node.items(), MAX_VALUES + 1))
            if not all(isinstance(key, str) for key, _ in children):
                raise InvalidRowError(["$: not plain JSON"])
        elif isinstance(node, list | tuple):
            children = list(enumerate(islice(node, MAX_VALUES + 1)))
        else:
            continue
        if depth > MAX_DEPTH:
            raise InvalidRowError([f"{_path(path)}: nested too deeply"])
        for key, child in reversed(children):
            if isinstance(key, str) and len(key) > MAX_STRING_LENGTH:
                raise InvalidRowError([f"{_path(path)}.<key>: too long"])
            stack.append((child, (*path, key), depth + 1))


def _path(parts: Any) -> str:
    text = "$"
    for part in parts:
        text += f"[{part}]" if isinstance(part, int) else f".{part}"
    return text
