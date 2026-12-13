"""Vajra browser MCP server.

Runs a headless browser (Playwright/Chromium) behind MCP, so screenshotting and
browser-verified XSS become MCP tools like every other Vajra tool. Scope + SSRF are
enforced from the engagement environment; the host applies approval as needed.

PNG bytes are returned base64-encoded (MCP payloads are JSON).

Scope env: VAJRA_INSCOPE / VAJRA_OUTSCOPE / VAJRA_LAB. Optional VAJRA_AUTH_HEADER.
"""

from __future__ import annotations

import base64
from typing import Any

from mcp.server import MCPServer

from vajra.core.browser import capture_with_playwright
from vajra.mcp_servers.common import auth_headers_from_env, load_scope
from vajra.models.schemas import Scope
from vajra.safety.scope import is_in_scope
from vajra.safety.ssrf import evaluate_ssrf

server = MCPServer(
    "vajra-browser",
    instructions="Headless-browser capture and browser-verified XSS, scope + SSRF enforced.",
)


def do_capture(
    url: str,
    *,
    eval_js: str | None = None,
    detect_dialog: bool = False,
    scope: Scope | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    scope = scope or load_scope()
    sd = is_in_scope(url, scope)
    if not sd.allowed:
        return {"ok": False, "error": f"scope: {sd.reason}"}
    ss = evaluate_ssrf(url, allow_private=scope.allow_private_ranges)
    if not ss.allowed:
        return {"ok": False, "error": f"ssrf: {ss.reason}"}
    try:
        shot = capture_with_playwright(
            url, headers=headers if headers is not None else auth_headers_from_env(),
            eval_js=eval_js, detect_dialog=detect_dialog,
        )
    except Exception as exc:  # noqa: BLE001 — missing browser / nav failure is non-fatal
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {
        "ok": True,
        "png_base64": base64.b64encode(shot.png).decode("ascii"),
        "exchange_png_base64": base64.b64encode(shot.exchange_png).decode("ascii") if shot.exchange_png else "",
        "eval_result": shot.eval_result,
        "dialog_text": shot.dialog_text,
        "alerts": shot.alerts,
        "final_url": shot.final_url,
    }


@server.tool(description="Screenshot a URL in a headless browser (scope + SSRF enforced); "
                         "optionally evaluate JS to prove XSS execution.")
def capture(url: str, eval_js: str | None = None, detect_dialog: bool = False) -> dict[str, Any]:
    return do_capture(url, eval_js=eval_js, detect_dialog=detect_dialog)


def main() -> None:
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
