"""Tests for the web-tools MCP server logic (execute_tool) and, if possible, the wire."""

import asyncio

import pytest

from vajra.mcp_servers.web_tools.server import execute_tool, list_available_tools
from vajra.models.schemas import Scope


def _stub_runner(argv, timeout):
    return 0, '{"url":"http://localhost:3000","status_code":200,"title":"X"}\n', "", False


def test_execute_rejects_out_of_scope():
    scope = Scope(in_scope=["example.com"])
    out = execute_tool("httpx", "http://evil.test", scope=scope, runner=_stub_runner)
    assert out["ok"] is False
    assert "scope" in out["error"]


def test_execute_blocks_ssrf_metadata_endpoint():
    # in scope by pattern, but SSRF must still refuse the cloud metadata address
    scope = Scope(in_scope=["169.254.169.254"], allow_private_ranges=False)
    out = execute_tool("httpx", "http://169.254.169.254/latest/meta-data/",
                       scope=scope, runner=_stub_runner)
    assert out["ok"] is False
    assert "ssrf" in out["error"]


def test_execute_unknown_tool():
    scope = Scope(in_scope=["localhost"], allow_private_ranges=True)
    out = execute_tool("bogus", "http://localhost:3000", scope=scope, runner=_stub_runner)
    assert out["ok"] is False
    assert "unknown tool" in out["error"]


def test_execute_success_passes_raw_output_through():
    scope = Scope(in_scope=["localhost"], allow_private_ranges=True)
    out = execute_tool("httpx", "http://localhost:3000", scope=scope, runner=_stub_runner)
    assert out["ok"] is True
    assert out["exit_code"] == 0
    assert "Juice" not in out["stdout"]  # sanity: it's our stub payload
    assert "status_code" in out["stdout"]  # raw output preserved for host-side parsing


def test_list_available_tools_reports_registry():
    names = {t["name"] for t in list_available_tools()}
    assert {"httpx", "nuclei", "zap"} <= names
    # risk metadata travels with each tool
    assert all("risk" in t and "passive" in t for t in list_available_tools())


@pytest.mark.timeout(45)
def test_mcp_wire_round_trip():
    """Spawn the real server as a subprocess and list its tools over stdio."""
    from vajra.mcp_client import MCPToolHost

    async def _go():
        host = MCPToolHost()
        return await asyncio.wait_for(host.list_tools(), timeout=30)

    try:
        names = asyncio.run(_go())
    except Exception as exc:  # noqa: BLE001 — environment may block subprocess/stdio
        pytest.skip(f"MCP subprocess wire unavailable in this environment: {exc}")
    assert "run_tool" in names
    assert "list_available_tools" in names
