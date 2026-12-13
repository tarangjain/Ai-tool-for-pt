"""Vajra web-tools MCP server.

Exposes the sandboxed pentest tools (httpx, nuclei, ZAP) over MCP/stdio so any MCP
host — the Vajra client, Claude Desktop, etc. — can run them.

Boundary of responsibility:
  * This server **enforces scope + SSRF** (defense in depth) from the engagement
    configured via environment variables, and runs every tool in the Docker sandbox.
  * It does **not** perform human-approval gating — that stays in the interactive host.
    A host that drives active tools must apply its own approval policy. Parsing of raw
    output is also left to the host, so evidence stays deterministic and trusted.

Scope is read from the environment:
  VAJRA_INSCOPE   comma-separated in-scope host patterns (required to run anything)
  VAJRA_OUTSCOPE  comma-separated out-of-scope patterns
  VAJRA_LAB       "1"/"true" to allow private/loopback targets (lab mode)
"""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from vajra.mcp_servers.common import load_scope
from vajra.models.schemas import Scope
from vajra.safety.scope import is_in_scope
from vajra.safety.ssrf import evaluate_ssrf
from vajra.sandbox.docker_exec import Runner, SandboxLimits, run_sandboxed
from vajra.tools.registry import get_tool, list_tools

server = MCPServer(
    "vajra-web-tools",
    instructions="Sandboxed, scope-enforced web pentest tools. The host must apply "
    "human approval for active tools; this server enforces scope and SSRF only.",
)


def execute_tool(
    tool_name: str,
    target: str,
    options: dict[str, Any] | None = None,
    *,
    scope: Scope | None = None,
    runner: Runner | None = None,
) -> dict[str, Any]:
    """Scope + SSRF enforced, sandboxed execution. Returns raw output for the host to parse."""
    options = options or {}
    scope = scope or load_scope()

    sd = is_in_scope(target, scope)
    if not sd.allowed:
        return {"ok": False, "error": f"scope: {sd.reason}"}
    ss = evaluate_ssrf(target, allow_private=scope.allow_private_ranges)
    if not ss.allowed:
        return {"ok": False, "error": f"ssrf: {ss.reason}"}

    try:
        spec = get_tool(tool_name)
    except KeyError:
        return {"ok": False, "error": f"unknown tool '{tool_name}'"}

    limits = SandboxLimits()
    if spec.run is not None and runner is None:
        result = spec.run(target, options, limits)
    else:
        args = spec.build_args(target, options) if spec.build_args else []
        result = run_sandboxed(spec.image, args, limits, runner=runner)

    return {
        "ok": result.exit_code == 0 and not result.timed_out,
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "timed_out": result.timed_out,
    }


@server.tool(description="Run a registered Vajra web tool against a target (scope + SSRF enforced).")
def run_tool(tool_name: str, target: str, options: dict[str, Any] | None = None) -> dict[str, Any]:
    return execute_tool(tool_name, target, options)


@server.tool(description="List available Vajra tools with their risk metadata.")
def list_available_tools() -> list[dict[str, Any]]:
    return [
        {"name": s.name, "risk": s.risk.value, "passive": s.passive, "description": s.description}
        for s in list_tools()
    ]


def main() -> None:
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
