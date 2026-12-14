"""The declared operations of the catalog entry ``paperless.documents``.

``operations.json`` holds every tool of this server as the papaia add-ons
``paperless`` and ``paperless-connect`` declare it in ``exposes:`` (catalog
schema exposes.v1): name, effect, retry class, input and output schema.
``tools/list`` reports exactly these schemas, and a call is checked against the
input schema before it runs, so what the catalog promises and what the server
accepts are the same. A change of an input schema is a change of the
declaration and needs a new operation ``version`` there.

An operation may be declared in more than one version, so that a consumer
that pinned an earlier description keeps its meaning. The server serves the
highest version of each name; an earlier version must accept nothing the
highest one reads differently (every earlier input is a valid input of the
highest version with the same meaning).
"""
from __future__ import annotations

import copy
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from fastmcp.exceptions import ToolError
from fastmcp.tools import FunctionTool, ToolResult
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import best_match
from mcp.types import ToolAnnotations

from paperless.api import UNKNOWN_USER
from paperless.client import GateRefusedError
from paperless.gate import GateSecretError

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


def load_declarations(path: Path = _DECLARATION) -> list[Operation]:
    """Every declared operation, each version of a name on its own."""
    data = json.loads(path.read_text(encoding="utf-8"))
    declared: list[Operation] = []
    seen: set[tuple[str, int]] = set()
    for item in data["operations"]:
        key = (item["name"], item["version"])
        if key in seen:
            raise ValueError(f"operation {key[0]} version {key[1]} is declared twice")
        seen.add(key)
        resource = item.get("resource")
        declared.append(
            Operation(
                name=item["name"],
                version=item["version"],
                effect=item["effect"],
                retry=item["retry"],
                input_schema=item["input_schema"],
                output_schema=item["output_schema"],
                data_class_max=item["data_class_max"],
                resource=Resource(resource["type"], resource.get("id_field")) if resource else None,
            )
        )
    return declared


def load_operations(path: Path = _DECLARATION) -> dict[str, Operation]:
    """The served operations: the highest declared version of each name."""
    operations: dict[str, Operation] = {}
    for operation in load_declarations(path):
        current = operations.get(operation.name)
        if current is None or operation.version > current.version:
            operations[operation.name] = operation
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
    """

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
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
            raise ToolError(f"invalid_input: {_where(error.path)}: {error.validator}")
        try:
            return await super().run(arguments)
        except GateSecretError:
            raise ToolError(GATE_SECRET_UNAVAILABLE) from None
        except GateRefusedError as exc:
            raise ToolError(GATE_REFUSED if exc.kind == "secret" else UNKNOWN_USER) from None


def declared_tool(fn: Callable[..., Any], operation: Operation | None = None) -> DeclaredTool:
    """Wrap ``fn`` as the served (highest) version of the declared operation of the same
    name."""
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
    return tool
