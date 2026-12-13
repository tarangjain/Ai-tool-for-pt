"""OWASP ZAP integration — the default (free) DAST engine.

ZAP runs as a daemon exposing an HTTP API; we drive a spider then an active scan
against the target and pull the resulting alerts. Start a ZAP daemon with, e.g.:

    docker run -u zap -p 8080:8080 zaproxy/zap-stable \\
        zap.sh -daemon -host 0.0.0.0 -port 8080 \\
        -config api.key=vajra -config api.addrs.addr.name=.* \\
        -config api.addrs.addr.regex=true

Then configure ``VAJRA_ZAP_URL`` (default http://localhost:8080) and ``VAJRA_ZAP_KEY``.

The API client is injectable, so scan orchestration and alert parsing are unit-tested
with a fake client and no running ZAP.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from typing import Any

from vajra.models.schemas import Severity
from vajra.sandbox.docker_exec import SandboxLimits, SandboxResult

_ZAP_RISK = {
    "High": Severity.HIGH,
    "Medium": Severity.MEDIUM,
    "Low": Severity.LOW,
    "Informational": Severity.INFO,
    "Information": Severity.INFO,
}


def parse_zap_alerts(payload: dict[str, Any]) -> dict[str, Any]:
    """Map ZAP alerts into Vajra candidate-finding dicts."""
    findings: list[dict[str, Any]] = []
    for alert in payload.get("alerts", []):
        cweid = str(alert.get("cweid", "")).strip()
        cwe = f"CWE-{cweid}" if cweid and cweid not in {"-1", "0", ""} else None
        sev = _ZAP_RISK.get(str(alert.get("risk", "Informational")), Severity.INFO)
        findings.append(
            {
                "title": alert.get("alert") or alert.get("name") or "ZAP alert",
                "severity": sev.value,
                "target": alert.get("url"),
                "description": alert.get("description", ""),
                "cwe": cwe,
                "remediation": alert.get("solution", ""),
                "reference": alert.get("reference", ""),
                "confidence": alert.get("confidence"),
            }
        )
    return {"tool": "zap", "count": len(findings), "findings": findings}


class ZapScanner:
    """Orchestrates a spider + active scan against a target via a ZAP API client."""

    def __init__(
        self,
        client: Any,
        *,
        poll_interval: float = 2.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.client = client
        self.poll_interval = poll_interval
        self._sleep = sleep

    def _poll(self, status_fn: Callable[[str], Any], scan_id: str, max_polls: int) -> None:
        for _ in range(max(1, max_polls)):
            try:
                pct = int(status_fn(scan_id))
            except (TypeError, ValueError):
                pct = 0
            if pct >= 100:
                return
            self._sleep(self.poll_interval)

    def scan(self, target: str, *, timeout_s: int = 300) -> dict[str, Any]:
        max_polls = max(1, int(timeout_s / max(self.poll_interval, 0.1)))

        spider_id = self.client.spider.scan(target)
        self._poll(self.client.spider.status, spider_id, max_polls)

        ascan_id = self.client.ascan.scan(target)
        self._poll(self.client.ascan.status, ascan_id, max_polls)

        alerts = self.client.core.alerts(baseurl=target)
        return {"alerts": alerts}


def make_client(api_url: str, api_key: str | None):
    """Construct a real ZAP API client. Requires the optional ``zaproxy`` package."""
    from zapv2 import ZAPv2  # lazy import

    proxies = {"http": api_url, "https": api_url}
    return ZAPv2(apikey=api_key or "", proxies=proxies)


def run_zap(target: str, options: dict[str, Any], limits: SandboxLimits) -> SandboxResult:
    """Service-mode runner used by the tool registry.

    Reads connection config from the environment; returns a :class:`SandboxResult`
    whose stdout is JSON alerts (parsed downstream by :func:`parse_zap_alerts`).
    """
    api_url = os.environ.get("VAJRA_ZAP_URL", "http://localhost:8080")
    api_key = os.environ.get("VAJRA_ZAP_KEY")
    started = time.monotonic()
    try:
        client = make_client(api_url, api_key)
        scanner = ZapScanner(client)
        result = scanner.scan(target, timeout_s=limits.timeout_s)
        return SandboxResult(
            exit_code=0,
            stdout=json.dumps(result),
            stderr="",
            duration_s=round(time.monotonic() - started, 3),
            timed_out=False,
            command=["zap-api", "scan", target],
        )
    except Exception as exc:  # noqa: BLE001 — connection/scan failure surfaces to the LLM
        return SandboxResult(
            exit_code=1,
            stdout="",
            stderr=f"ZAP scan failed ({api_url}): {exc}",
            duration_s=round(time.monotonic() - started, 3),
            timed_out=False,
            command=["zap-api", "scan", target],
        )


def parse_zap_stdout(stdout: str) -> dict[str, Any]:
    if not stdout.strip():
        return {"tool": "zap", "count": 0, "findings": []}
    try:
        return parse_zap_alerts(json.loads(stdout))
    except json.JSONDecodeError:
        return {"tool": "zap", "count": 0, "findings": []}


def zap_reachable(api_url: str, api_key: str | None = None, *, client: Any = None) -> bool:
    """True if a ZAP API answers at ``api_url``.

    Uses the ZAP API client (not a plain HTTP GET) — ZAP serves its API through the
    proxy port and a raw GET to it returns a 502 proxy error, not the API response.
    """
    try:
        c = client if client is not None else make_client(api_url, api_key)
        return bool(c.core.version)
    except Exception:  # noqa: BLE001
        return False


def ensure_daemon(
    api_url: str | None = None,
    api_key: str | None = None,
    *,
    container: str = "vajrazap",
    network: str = "vajra-net",
    image: str = "zaproxy/zap-stable",
    wait_s: int = 200,
    on_progress: Callable[[str], None] | None = None,
) -> bool:
    """Ensure a ZAP daemon is reachable, auto-starting a local container if needed.

    Only auto-manages a daemon on localhost (never a remote ZAP). Returns True once the
    API answers, False if it couldn't be brought up. Best-effort — safe to call always.
    """
    import subprocess
    from urllib.parse import urlsplit

    api_url = api_url if api_url is not None else os.environ.get("VAJRA_ZAP_URL")
    api_key = api_key if api_key is not None else os.environ.get("VAJRA_ZAP_KEY")
    if not api_url:
        return False
    if zap_reachable(api_url, api_key):
        return True

    parts = urlsplit(api_url)
    if parts.hostname not in ("localhost", "127.0.0.1"):
        return False  # don't try to start someone else's remote ZAP
    port = parts.port or 8080

    def _emit(msg: str) -> None:
        if on_progress:
            on_progress(msg)

    _emit("starting local ZAP daemon (first boot ~1–2 min)…")
    subprocess.run(["docker", "network", "create", network], capture_output=True)
    if subprocess.run(["docker", "start", container], capture_output=True).returncode != 0:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
        subprocess.run(
            ["docker", "run", "-d", "--name", container, "--network", network,
             "-p", f"{port}:8080", image, "zap.sh", "-daemon", "-host", "0.0.0.0", "-port", "8080",
             "-config", f"api.key={api_key or ''}", "-config", "api.addrs.addr.name=.*",
             "-config", "api.addrs.addr.regex=true"],
            capture_output=True,
        )
    for i in range(max(1, wait_s // 4)):
        if zap_reachable(api_url, api_key):
            _emit("ZAP daemon ready.")
            return True
        if i and i % 5 == 0:
            _emit(f"waiting for ZAP daemon… ({i * 4}s)")
        time.sleep(4)
    return False


def discover_urls(
    target: str,
    *,
    api_url: str | None = None,
    api_key: str | None = None,
    max_ajax_minutes: int = 2,
    poll_interval: float = 2.0,
    client: Any = None,
    sleep: Callable[[float], None] = time.sleep,
) -> list[str]:
    """Discover URLs on ``target`` with ZAP's traditional + AJAX spiders.

    The AJAX spider drives a real headless browser, so it renders single-page apps
    and captures the XHR/REST calls (with their query parameters) that plain crawlers
    miss. Returns every URL ZAP observed. Requires a running ZAP daemon (configured via
    ``VAJRA_ZAP_URL`` / ``VAJRA_ZAP_KEY``); returns ``[]`` if none is configured.

    The client is injectable so this is unit-testable without a running ZAP.
    """
    if client is None:
        api_url = api_url if api_url is not None else os.environ.get("VAJRA_ZAP_URL")
        api_key = api_key if api_key is not None else os.environ.get("VAJRA_ZAP_KEY")
        if not api_url:
            return []
        client = make_client(api_url, api_key)

    # Traditional spider (fast; static links + forms).
    try:
        sid = client.spider.scan(target)
        for _ in range(120):
            if int(client.spider.status(sid)) >= 100:
                break
            sleep(poll_interval)
    except Exception:  # noqa: BLE001 — discovery is best-effort
        pass

    # AJAX spider (browser-rendered; finds SPA API endpoints).
    try:
        try:
            client.ajaxSpider.set_option_max_duration(int(max_ajax_minutes))
        except Exception:  # noqa: BLE001 — option name varies by ZAP version
            pass
        client.ajaxSpider.scan(target)
        max_polls = int(max_ajax_minutes * 60 / max(poll_interval, 1)) + 30
        for _ in range(max_polls):
            if client.ajaxSpider.status != "running":
                break
            sleep(poll_interval)
    except Exception:  # noqa: BLE001
        pass

    try:
        return list(client.core.urls())
    except Exception:  # noqa: BLE001
        return []
