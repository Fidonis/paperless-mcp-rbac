"""The declared operations of the catalog entry ``paperless.documents``.

``operations.json`` holds every tool of this server as the papaia add-ons
``paperless`` and ``paperless-connect`` declare it in ``exposes:`` (catalog
schema exposes.v1): name, effect, retry class, input and output schema.
``tools/list`` reports exactly these schemas, and a call is checked against the
input schema before it runs, so what the catalog promises and what the server
accepts are the same. A change of an input schema is a change of the
declaration and needs a new operation ``version`` there. Each name is declared
once, as the catalog requires: its version is the one this server serves.
"""
from __future__ import annotations

import asyncio
import copy
import json
import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, cast

import httpx
from fastmcp.exceptions import ToolError
from fastmcp.tools import FunctionTool, ToolResult
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import best_match
from mcp.types import ToolAnnotations
from pydantic import PrivateAttr

from config import DECLARED_UPLOAD_BYTES
from paperless.api import UNKNOWN_USER
from paperless.client import GateRefusedError
from paperless.gate import GateSecretError

from .request_limit import too_large, tool_call

logger = logging.getLogger(__name__)

_DECLARATION = Path(__file__).with_name("operations.json")

GATE_SECRET_UNAVAILABLE = (
    "paperless_gate_secret_unavailable: this server cannot reach Paperless because "
    "its gate secret (PAPERLESS_GATE_SECRET_FILE) is missing, empty or malformed"
)
GATE_REFUSED = (
    "paperless_gate_refused: the gate in front of Paperless did not accept this "
    "server's secret; a call during a secret rotation succeeds when repeated"
)


@dataclass(frozen=True)
class Resource:
    """The kind of object an operation acts on and the input field holding its id
    (None for a create, which names no existing object yet)."""

    type: str
    id_field: str | None = None


@dataclass(frozen=True)
class Operation:
    name: str
    version: int
    effect: str
    retry: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    data_class_max: str
    resource: Resource | None = None

    @property
    def annotations(self) -> ToolAnnotations:
        """MCP hints derived from the declared effect and retry class."""
        return ToolAnnotations(
            readOnlyHint=self.effect in ("read", "check"),
            destructiveHint=self.effect == "delete",
            idempotentHint=self.retry in ("safe", "idempotent"),
            openWorldHint=False,
        )


class CallHooks(Protocol):
    """What happens around every call of a declared operation.

    ``refuse`` is asked first: an answer it gives ends the call before its
    arguments are looked at. Otherwise ``before`` runs and must not raise.
    ``after`` runs exactly once per call with its outcome (also for a refused
    call, a refused input and a cancelled call) and must not raise either.
    """

    def refuse(self, operation: Operation) -> tuple[str, ToolResult] | None: ...

    def before(self, operation: Operation) -> None: ...

    async def after(
        self,
        operation: Operation,
        arguments: Mapping[str, Any],
        result: str,
        error_code: str | None,
        duration_ms: int,
    ) -> None: ...


# Refusals of the request as given: the first word of the ToolError message.
_DENIED_CODES = frozenset(
    {
        "invalid_input",
        "file_too_large",
        "forbidden",
        "not_found",
        "paperless_unknown_user",
        "unknown_tags",
        "retention_active",
        "retention_invalid",
        "retention_unverifiable",
    }
)
_ERROR_CODES = frozenset(
    {"paperless_gate_secret_unavailable", "paperless_gate_refused", "note_unconfirmed"}
)


def outcome_of(exc: BaseException | None) -> tuple[str, str | None]:
    """``(result, error_code)`` of a call for its audit row.

    ``denied`` means the request was refused as given (invalid input, no
    right, unknown account, unknown tags, a running or unverifiable retention
    period, a 4xx answer of Paperless other than 408 and 429);
    ``error`` means the call failed. The code is a fixed word, never a message.
    """
    if exc is None:
        return "allowed", None
    if isinstance(exc, ToolError):
        head = str(exc).split(":", 1)[0].strip()
        if head in _DENIED_CODES:
            return "denied", head
        if head in _ERROR_CODES:
            return "error", head
        if head.startswith("file_base64"):
            return "denied", "invalid_input"
        if head.startswith("download exceeds limit"):
            return "denied", "too_large"
        if head == "authentication required":
            return "denied", "unauthenticated"
        return "denied", "refused"
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        code = f"paperless_http_{status}"
        if 400 <= status < 500 and status not in (408, 429):
            return "denied", code
        return "error", code
    if isinstance(exc, httpx.TimeoutException):
        return "error", "paperless_timeout"
    if isinstance(exc, httpx.TransportError):
        return "error", "paperless_unreachable"
    if isinstance(exc, asyncio.CancelledError):
        return "error", "cancelled"
    return "error", "internal"


def load_operations(path: Path = _DECLARATION) -> dict[str, Operation]:
    """Every declared operation by name; a name declared twice is refused."""
    data = json.loads(path.read_text(encoding="utf-8"))
    operations: dict[str, Operation] = {}
    for item in data["operations"]:
        name = item["name"]
        if name in operations:
            raise ValueError(f"operation {name} is declared twice")
        resource = item.get("resource")
        operations[name] = Operation(
            name=name,
            version=item["version"],
            effect=item["effect"],
            retry=item["retry"],
            input_schema=item["input_schema"],
            output_schema=item["output_schema"],
            data_class_max=item["data_class_max"],
            resource=Resource(resource["type"], resource.get("id_field")) if resource else None,
        )
    return operations


OPERATIONS = load_operations()
_VALIDATORS: dict[str, Draft202012Validator] = {}


def _where(path: Any) -> str:
    parts = [str(p) for p in path]
    return ".".join(parts) if parts else "arguments"


class DeclaredTool(FunctionTool):
    """A tool whose input schema is the declared one, enforced before the call.

    Validation messages name the field and the rule only, never the value, so
    no argument (a search text, a note) ends up in an error or a log line.

    With hooks (:class:`CallHooks`) every call, refused or not, is reported
    once after it ends; the audit row comes from there.
    """

    _operation: Operation | None = PrivateAttr(default=None)
    _hooks: CallHooks | None = PrivateAttr(default=None)

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        with tool_call():
            return await self._reported_run(arguments)

    async def _reported_run(self, arguments: dict[str, Any]) -> ToolResult:
        operation, hooks = self._operation, self._hooks
        if operation is None or hooks is None:
            return await self._checked_run(arguments)
        started = time.monotonic()
        refused = hooks.refuse(operation)
        if refused is not None:
            reason, answer = refused
            await asyncio.shield(hooks.after(operation, arguments, "denied", reason, 0))
            return answer
        hooks.before(operation)
        failure: BaseException | None = None
        try:
            return await self._checked_run(arguments)
        except BaseException as exc:
            failure = exc
            raise
        finally:
            result, code = outcome_of(failure)
            duration_ms = int((time.monotonic() - started) * 1000)
            # A cancelled call still gets its row: the hook runs shielded.
            await asyncio.shield(hooks.after(operation, arguments, result, code, duration_ms))

    async def _checked_run(self, arguments: dict[str, Any]) -> ToolResult:
        schema = self.parameters
        # A model may send null for an optional field it means to leave out;
        # that is read as left out, never passed on as a value.
        properties = schema.get("properties", {})
        required = set(schema.get("required", []))
        arguments = {
            key: value
            for key, value in arguments.items()
            if not (value is None and key in properties and key not in required)
        }
        cache_key = json.dumps(schema, sort_keys=True)
        validator = _VALIDATORS.get(cache_key)
        if validator is None:
            validator = Draft202012Validator(schema, format_checker=FormatChecker())
            _VALIDATORS[cache_key] = validator
        error = best_match(validator.iter_errors(arguments))
        if error is not None:
            if error.validator == "maxLength" and "contentEncoding" in error.schema:
                raise ToolError(too_large(DECLARED_UPLOAD_BYTES))
            raise ToolError(f"invalid_input: {_where(error.path)}: {error.validator}")
        try:
            return await super().run(arguments)
        except GateSecretError:
            raise ToolError(GATE_SECRET_UNAVAILABLE) from None
        except GateRefusedError as exc:
            raise ToolError(GATE_REFUSED if exc.kind == "secret" else UNKNOWN_USER) from None


def declared_tool(
    fn: Callable[..., Any],
    operation: Operation | None = None,
    hooks: CallHooks | None = None,
) -> DeclaredTool:
    """Wrap ``fn`` as the declared operation of the same name."""
    op = operation or OPERATIONS[fn.__name__]
    tool = cast(
        DeclaredTool,
        DeclaredTool.from_function(
            fn,
            name=op.name,
            annotations=op.annotations,
            output_schema=copy.deepcopy(op.output_schema),
        ),
    )
    tool.parameters = copy.deepcopy(op.input_schema)
    tool._operation = op
    tool._hooks = hooks
    return tool
