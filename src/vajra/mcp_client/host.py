"""MCP host loader.

Connects to an Vajra tool server (by default the bundled web-tools server, but any
MCP stdio server works) and drives it. This is the "thick client is an MCP host" piece
of the architecture: the safety-critical orchestration stays here; tools are swappable
servers behind the wire.

The default in-process executor path remains the engine's default — this host is the
seam for running tools out-of-process or consuming third-party MCP tool servers.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


@dataclass
class MCPToolHost:
    """Describes how to launch/connect an MCP tool server."""

    command: str | None = None
    args: list[str] = field(default_factory=lambda: ["-m", "vajra.mcp_servers.web_tools.server"])
    env: dict[str, str] | None = None

    def _params(self) -> StdioServerParameters:
        # The MCP SDK spawns the child with a minimal env; merge the current
        # environment so PYTHONPATH/PATH (and thus the vajra package) survive,
        # then layer any engagement env (VAJRA_INSCOPE, …) on top.
        env = dict(os.environ)
        if self.env:
            env.update(self.env)
        return StdioServerParameters(
            command=self.command or sys.executable,
            args=self.args,
            env=env,
        )

    @asynccontextmanager
    async def connect(self):
        """Open a live session: `async with host.connect() as session: ...`."""
        async with stdio_client(self._params()) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield MCPToolSession(session)

    async def list_tools(self) -> list[str]:
        async with self.connect() as session:
            return await session.tool_names()

    async def run(self, tool_name: str, target: str, options: dict[str, Any] | None = None) -> dict:
        async with self.connect() as session:
            return await session.run(tool_name, target, options)


@dataclass
class MCPToolSession:
    """A live MCP session wrapper with Vajra-shaped conveniences."""

    session: ClientSession

    async def tool_names(self) -> list[str]:
        result = await self.session.list_tools()
        return [t.name for t in result.tools]

    async def run(self, tool_name: str, target: str, options: dict[str, Any] | None = None) -> dict:
        result = await self.session.call_tool(
            "run_tool",
            {"tool_name": tool_name, "target": target, "options": options or {}},
        )
        return _unwrap(result)


def browser_host(inscope: list[str], *, lab: bool = False,
                 auth_header: str | None = None) -> MCPToolHost:
    """An MCPToolHost pointed at the bundled browser MCP server, with scope env set."""
    env = {"VAJRA_INSCOPE": ",".join(inscope), "VAJRA_LAB": "1" if lab else "0"}
    if auth_header:
        env["VAJRA_AUTH_HEADER"] = auth_header
    return MCPToolHost(args=["-m", "vajra.mcp_servers.browser.server"], env=env)


def mcp_capture(host: MCPToolHost):
    """Return a sync CaptureFn (ShotResult) that drives the browser MCP server.

    Lets the validation pipeline run the browser *over MCP* instead of in-process:
    ``ValidationContext(capture=mcp_capture(browser_host([...], lab=True)))``.
    """
    from vajra.core.browser import ShotResult

    def capture(url: str, *, eval_js: str | None = None, detect_dialog: bool = False) -> "ShotResult":
        async def _go() -> dict:
            async with host.connect() as session:
                result = await session.session.call_tool(
                    "capture",
                    {"url": url, "eval_js": eval_js, "detect_dialog": detect_dialog},
                )
                return _unwrap(result)

        data = asyncio.run(_go())
        if not data.get("ok"):
            return ShotResult(ok=False, error=data.get("error"))
        png = base64.b64decode(data["png_base64"]) if data.get("png_base64") else b""
        exchange = base64.b64decode(data["exchange_png_base64"]) if data.get("exchange_png_base64") else b""
        return ShotResult(png=png, exchange_png=exchange, eval_result=data.get("eval_result"),
                          dialog_text=data.get("dialog_text"), alerts=data.get("alerts") or [],
                          final_url=data.get("final_url", ""))

    return capture


def _unwrap(result: Any) -> dict:
    """Pull the structured/text payload out of an MCP CallToolResult."""
    structured = getattr(result, "structuredContent", None)
    if isinstance(structured, dict):
        # FastMCP wraps non-dict returns under {"result": ...}; unwrap when present.
        return structured.get("result", structured) if "result" in structured else structured
    for block in getattr(result, "content", []) or []:
        text = getattr(block, "text", None)
        if text:
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return {"text": text}
    return {}
