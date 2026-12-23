"""fipsign-mcp: the MCP server for FIPSign, over stdio.

FIPSIGN_API_KEY   needed by every tool except health and key generation
FIPSIGN_BASE_URL  default https://api.fipsign.dev
FIPSIGN_KEY_DIR   where private keys are written, default ~/.fipsign/keys
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Any

from jsonschema import Draft202012Validator, ValidationError
from jsonschema.exceptions import best_match
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from . import __version__
from .api import ToolError
from .config import Config, load_config
from .tools import HANDLERS, TOOLS

INSTRUCTIONS = (
    "FIPSign signs short-lived tokens and runs the private certificate authority of a project, with post-quantum "
    "ML-DSA signatures. Revocations cannot be undone: confirm with the user before revoking. Private keys are written "
    "to files: do not read them into the conversation."
)

_VALIDATORS = {tool["name"]: Draft202012Validator(tool["inputSchema"]) for tool in TOOLS}


def _result(value: Any, is_error: bool = False) -> types.CallToolResult:
    text = json.dumps(value, indent=2, ensure_ascii=False)
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=is_error)


async def run_tool(config: Config, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
    handler = HANDLERS.get(name)
    if handler is None:
        return _result({"error": f"Unknown tool: {name}"}, is_error=True)
    invalid: ValidationError | None = best_match(_VALIDATORS[name].iter_errors(arguments))
    if invalid is not None:
        where = ".".join(str(part) for part in invalid.path)
        return _result({"error": f"Invalid arguments{f' ({where})' if where else ''}: {invalid.message}"}, is_error=True)
    try:
        return _result(await handler(arguments, config))
    except ToolError as error:
        return _result({**error.detail, "error": error.message}, is_error=True)
    except Exception as error:  # the model gets the reason, and the server stays up
        return _result({"error": f"Unexpected error: {error}"}, is_error=True)


def create_server(config: Config) -> Server:
    async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name=tool["name"],
                    title=tool["title"],
                    description=tool["description"],
                    input_schema=tool["inputSchema"],
                    annotations=types.ToolAnnotations.model_validate(tool["annotations"]),
                )
                for tool in TOOLS
            ]
        )

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        return await run_tool(config, params.name, params.arguments or {})

    return Server(
        "fipsign",
        title="FIPSign",
        version=__version__,
        instructions=INSTRUCTIONS,
        on_list_tools=list_tools,
        on_call_tool=call_tool,
    )


async def _serve(config: Config) -> None:
    server = create_server(config)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def main() -> None:
    try:
        config = load_config(os.environ)
    except ValueError as error:
        print(f"fipsign-mcp: {error}", file=sys.stderr)
        raise SystemExit(1) from None
    asyncio.run(_serve(config))


if __name__ == "__main__":
    main()
