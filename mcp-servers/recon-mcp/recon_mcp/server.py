"""MCP server entry point.

Deliberately thin. Everything interesting lives in the layers underneath —
this file only translates between the MCP protocol and the registry, and its
one real job is making sure a failing tool never takes down the session.

That last part matters more than it sounds. An unhandled exception in a tool
handler propagates as a protocol-level error, and depending on the client
that either kills the connection or leaves the agent with no idea what
happened. Catching here and returning a normal failure envelope means a
broken tool costs one turn instead of the session.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
import sys
from typing import Any

import mcp.server.stdio
import mcp.types as types
from mcp.server import Server

from . import __version__
from .envelope import err
from .http import CLIENT
from .registry import REGISTRY
from . import tools as _tools  # noqa: F401  — import populates REGISTRY

LOG_LEVEL = os.environ.get("RECON_MCP_LOG", "WARNING").upper()

# stderr, never stdout: stdout carries the MCP protocol itself, and a stray
# log line there corrupts the stream in a way that is genuinely painful to
# debug from the client side.
logging.basicConfig(level=LOG_LEVEL, stream=sys.stderr,
                    format="%(levelname)s %(name)s: %(message)s")
log = logging.getLogger("recon-mcp")

server: Server = Server("recon-mcp")


@server.list_tools()
async def list_tools() -> list[types.Tool]:
    return [
        types.Tool(name=spec.name, description=spec.description,
                   inputSchema=spec.schema)
        for spec in REGISTRY.values()
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict[str, Any] | None
                    ) -> list[types.TextContent]:
    spec = REGISTRY.get(name)
    if spec is None:
        return _reply(err(404, f"unknown tool: {name}"))

    args = dict(arguments or {})
    # Drop anything the handler does not accept rather than raising TypeError.
    # Clients occasionally send extra fields, and refusing the whole call over
    # one stray key is a bad trade.
    accepted = inspect.signature(spec.handler).parameters
    unknown = [key for key in args if key not in accepted]
    for key in unknown:
        args.pop(key)
    if unknown:
        log.debug("dropped unsupported arguments for %s: %s", name, unknown)

    try:
        result = await spec.handler(**args)
    except TypeError as exc:
        # Missing a required argument — the agent can fix this itself if told
        # precisely what is wrong.
        return _reply(err(400, f"bad arguments for {name}: {exc}"))
    except Exception as exc:  # noqa: BLE001 — see module docstring
        log.exception("tool %s failed", name)
        return _reply(err(500, f"{type(exc).__name__}: {exc}"))

    return _reply(result)


def _reply(payload: dict[str, Any]) -> list[types.TextContent]:
    return [types.TextContent(
        type="text",
        text=json.dumps(payload, ensure_ascii=False, indent=2, default=str),
    )]


async def _run() -> None:
    log.info("recon-mcp %s starting with %d tools", __version__, len(REGISTRY))
    try:
        async with mcp.server.stdio.stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())
    finally:
        # Without this the pooled connections leak on shutdown, which shows up
        # as a warning storm from httpx when the client disconnects.
        await CLIENT.aclose()


def main() -> None:
    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
