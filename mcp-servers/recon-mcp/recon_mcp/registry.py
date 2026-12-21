"""Tool registry — declaration sits next to implementation.

The alternative, a big table of schemas in the server module, drifts within a
week: someone adds a parameter to the handler and forgets the schema, and the
agent starts sending arguments the tool silently ignores. Keeping both in one
decorator makes that impossible to get wrong.

Descriptions are written *for the model*, not for a human reading docs. That
means: say what the tool answers, name the argument format, and state what it
does NOT do. A model that misreads scope wastes a turn discovering the tool
was the wrong choice.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable

Handler = Callable[..., Awaitable[dict[str, Any]]]


@dataclass(slots=True)
class ToolSpec:
    name: str
    description: str
    schema: dict[str, Any]
    handler: Handler


REGISTRY: dict[str, ToolSpec] = {}


def tool(name: str, description: str, schema: dict[str, Any]) -> Callable[[Handler], Handler]:
    """Register a handler under `name`."""
    def decorate(fn: Handler) -> Handler:
        if name in REGISTRY:
            raise ValueError(f"duplicate tool name: {name}")
        REGISTRY[name] = ToolSpec(name=name, description=description,
                                  schema=schema, handler=fn)
        return fn
    return decorate


def string_schema(**props: str) -> dict[str, Any]:
    """Shorthand for the common case: a few string params, all required.

    `full` is appended to every tool rather than declared per tool — it means
    the same thing everywhere (skip compaction), and a caller who learns it
    once should be able to use it anywhere.
    """
    properties: dict[str, Any] = {
        key: {"type": "string", "description": desc} for key, desc in props.items()
    }
    properties["full"] = {
        "type": "boolean",
        "description": "Return the untrimmed payload. Default false — full "
                       "results can run to hundreds of KB.",
    }
    return {
        "type": "object",
        "properties": properties,
        "required": list(props.keys()),
    }
