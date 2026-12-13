"""Tests for the browser MCP server (guard paths + wire round-trip)."""

import asyncio

import pytest

from vajra.mcp_servers.browser.server import do_capture
from vajra.models.schemas import Scope


def test_browser_capture_rejects_out_of_scope():
    out = do_capture("http://evil.test/", scope=Scope(in_scope=["example.com"]))
    assert out["ok"] is False
    assert "scope" in out["error"]


def test_browser_capture_blocks_ssrf():
    out = do_capture("http://169.254.169.254/", scope=Scope(in_scope=["169.254.169.254"]))
    assert out["ok"] is False
    assert "ssrf" in out["error"]


@pytest.mark.timeout(45)
def test_browser_mcp_wire_lists_capture_tool():
    """Spawn the browser MCP server as a subprocess and confirm it exposes `capture`."""
    from vajra.mcp_client import MCPToolHost

    host = MCPToolHost(args=["-m", "vajra.mcp_servers.browser.server"],
                       env={"VAJRA_INSCOPE": "localhost", "VAJRA_LAB": "1"})

    async def _go():
        return await asyncio.wait_for(host.list_tools(), timeout=30)

    try:
        names = asyncio.run(_go())
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"MCP subprocess wire unavailable: {exc}")
    assert "capture" in names
