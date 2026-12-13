"""Headless-browser capture for visual PoCs and browser-verified XSS.

A real browser lets us (a) screenshot the target web UI as evidence and (b) prove
that injected JavaScript actually *executes* (not merely reflects). Chromium runs
headless on the operator host; the target is re-checked against scope + SSRF before
navigation, and auth headers/cookies are attached so it captures the app as the
authenticated user.

The capture function is injectable, so validators and the engine are unit-tested with
a fake capturer and no browser.
"""

from __future__ import annotations

import html
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from vajra.models.schemas import Scope
from vajra.safety.scope import is_in_scope
from vajra.safety.ssrf import Resolver, evaluate_ssrf


@dataclass
class ShotResult:
    png: bytes = b""              # screenshot of the page (shows injected content + alert overlay)
    eval_result: Any = None       # value of an evaluated JS expression (XSS proof)
    dialog_text: str | None = None  # text of any alert/confirm/prompt that fired
    alerts: list[str] = field(default_factory=list)  # every alert()/confirm()/prompt() message
    exchange_png: bytes = b""     # Burp-style request/response screenshot
    final_url: str = ""
    ok: bool = True
    error: str | None = None


# capture(url, *, eval_js=None, detect_dialog=False) -> ShotResult
CaptureFn = Callable[..., ShotResult]


# Injected before page scripts: makes alert()/confirm()/prompt() draw a visible, non-blocking
# on-page box (headless browsers don't render native dialogs) and records every message.
_ALERT_OVERLAY_JS = r"""
window.__vajra_alerts = [];
(function () {
  function box(kind, msg) {
    try {
      window.__vajra_alerts.push(String(msg));
      var d = document.createElement('div');
      d.textContent = kind + '(): ' + msg;
      d.setAttribute('data-vajra-alert', '1');
      var count = document.querySelectorAll('[data-vajra-alert]').length;
      d.style.cssText =
        'position:fixed;left:16px;top:' + (16 + count * 54) + 'px;z-index:2147483647;' +
        'background:#b71c1c;color:#fff;padding:12px 16px;font:bold 15px system-ui,sans-serif;' +
        'border-radius:8px;border:2px solid #fff;box-shadow:0 6px 20px rgba(0,0,0,.45)';
      (document.body || document.documentElement).appendChild(d);
    } catch (e) {}
  }
  window.alert = function (m) { box('alert', m); };
  window.confirm = function (m) { box('confirm', m); return true; };
  window.prompt = function (m, d) { box('prompt', m); return d || ''; };
})();
"""


def _burp_html(req: dict[str, Any], resp: dict[str, Any]) -> str:
    """Render a Burp Repeater-style two-pane request/response view as HTML."""
    def esc(s: Any) -> str:
        return html.escape(str(s))

    parts = urlsplit(req.get("url", ""))
    path = parts.path + (("?" + parts.query) if parts.query else "") or "/"
    req_lines = [f"{req.get('method', 'GET')} {path} HTTP/1.1"]
    if parts.hostname:
        req_lines.append(f"Host: {parts.hostname}")
    for k, v in (req.get("headers") or {}).items():
        if k.lower() != "host":
            req_lines.append(f"{k}: {v}")
    req_text = "\n".join(req_lines)

    resp_lines = [f"HTTP/1.1 {resp.get('status', '')} {resp.get('status_text', '')}".rstrip()]
    for k, v in (resp.get("headers") or {}).items():
        resp_lines.append(f"{k}: {v}")
    resp_text = "\n".join(resp_lines) + "\n\n" + (resp.get("body") or "")

    return f"""<!doctype html><html><head><meta charset="utf-8"><style>
      body {{ margin:0; font-family: Consolas,'Courier New',monospace; background:#1e1e1e; }}
      .bar {{ background:#d97b28; color:#1a1a1a; font-weight:700; padding:6px 12px;
              font-family: system-ui, sans-serif; font-size:13px; }}
      .panes {{ display:flex; gap:0; }}
      .pane {{ flex:1; min-width:0; }}
      pre {{ margin:0; padding:12px; color:#e6e6e6; font-size:12px; line-height:1.45;
             white-space:pre-wrap; word-break:break-word; }}
      .req .bar {{ background:#3b7dd8; color:#fff; }}
      .res .bar {{ background:#2e7d32; color:#fff; }}
    </style></head><body>
      <div class="panes">
        <div class="pane req"><div class="bar">Request</div><pre>{esc(req_text)}</pre></div>
        <div class="pane res"><div class="bar">Response</div><pre>{esc(resp_text)}</pre></div>
      </div>
    </body></html>"""


def capture_with_playwright(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    eval_js: str | None = None,
    detect_dialog: bool = False,
    capture_exchange: bool = True,
    timeout_ms: int = 15000,
    settle_ms: int = 1200,
    viewport: tuple[int, int] = (1280, 800),
) -> ShotResult:
    """Load ``url`` in headless Chromium: screenshot it (with a visible alert overlay),
    evaluate JS for XSS proof, and capture a Burp-style request/response image."""
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            context = browser.new_context(
                extra_http_headers=headers or {},
                viewport={"width": viewport[0], "height": viewport[1]},
                ignore_https_errors=True,
            )
            context.add_init_script(_ALERT_OVERLAY_JS)  # make alert()/confirm()/prompt() visible
            if cookies:
                host = urlsplit(url).hostname or ""
                context.add_cookies(
                    [{"name": k, "value": v, "domain": host, "path": "/"} for k, v in cookies.items()]
                )
            page = context.new_page()
            response = page.goto(url, wait_until="load", timeout=timeout_ms)
            page.wait_for_timeout(settle_ms)
            eval_result = page.evaluate(eval_js) if eval_js else None
            alerts = page.evaluate("window.__vajra_alerts || []") or []
            png = page.screenshot(full_page=False)
            final_url = page.url

            exchange_png = b""
            if capture_exchange and response is not None:
                exchange_png = _capture_exchange(context, response, timeout_ms)
        finally:
            browser.close()

    return ShotResult(
        png=png, eval_result=eval_result,
        dialog_text="; ".join(alerts) if alerts else None,
        alerts=list(alerts), exchange_png=exchange_png, final_url=final_url,
    )


def _capture_exchange(context, response, timeout_ms: int) -> bytes:
    """Render the navigation's request/response as a Burp-style screenshot."""
    try:
        request = response.request
        try:
            body = response.text()
        except Exception:  # noqa: BLE001 — binary/opaque bodies
            body = "(non-text response body)"
        req = {"method": request.method, "url": request.url, "headers": dict(request.headers)}
        resp = {
            "status": response.status,
            "status_text": response.status_text,
            "headers": dict(response.headers),
            "body": body[:2000] + ("\n… (truncated)" if len(body) > 2000 else ""),
        }
        page = context.new_page()
        try:
            page.set_content(_burp_html(req, resp), wait_until="load", timeout=timeout_ms)
            return page.screenshot(full_page=True)
        finally:
            page.close()
    except Exception:  # noqa: BLE001 — exchange capture is best-effort
        return b""


def make_capture(
    scope: Scope,
    *,
    allow_private: bool = False,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    resolver: Resolver | None = None,
) -> CaptureFn:
    """Return a scope/SSRF-gated capture function bound to an engagement's auth."""

    def capture(url: str, *, eval_js: str | None = None, detect_dialog: bool = False) -> ShotResult:
        sd = is_in_scope(url, scope)
        if not sd.allowed:
            return ShotResult(ok=False, error=f"scope: {sd.reason}")
        ss = evaluate_ssrf(url, allow_private=allow_private, resolver=resolver)
        if not ss.allowed:
            return ShotResult(ok=False, error=f"ssrf: {ss.reason}")
        try:
            return capture_with_playwright(
                url, headers=headers, cookies=cookies,
                eval_js=eval_js, detect_dialog=detect_dialog,
            )
        except Exception as exc:  # noqa: BLE001 — missing browser / nav failure is non-fatal
            return ShotResult(ok=False, error=f"{type(exc).__name__}: {exc}")

    return capture
