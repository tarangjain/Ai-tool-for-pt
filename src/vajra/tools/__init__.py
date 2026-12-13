"""Tool registry + deterministic output parsers."""

from vajra.tools.registry import TOOLS, ToolSpec, get_tool, list_tools
from vajra.tools.parsers import parse_httpx, parse_nuclei

__all__ = ["TOOLS", "ToolSpec", "get_tool", "list_tools", "parse_httpx", "parse_nuclei"]
