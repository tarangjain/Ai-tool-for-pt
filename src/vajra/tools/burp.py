"""Burp Suite Professional integration — the licensed DAST engine.

Burp is driven over its REST API (the ``burp-rest-api`` interface / Burp's own REST
service): we kick off a scan of the target, poll until it finishes, then pull the
issues it found. Configure it with:

    VAJRA_BURP_URL   e.g. http://localhost:1337   (Burp REST API base URL)
    VAJRA_BURP_KEY   the API key, if the endpoint requires one

Either env var, or the ``burp_api_url`` / ``burp_api_key`` secrets stored in the
vault (via the Settings screen), will be used — env takes precedence.

If no Burp endpoint is configured or reachable, the tool fails cleanly and the agent
falls back to OWASP ZAP (see :mod:`vajra.vault.capability`). The HTTP client is
injectable, so scan orchestration and issue parsing are unit-tested with a fake client
and no running Burp.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from typing import Any

from vajra.models.schemas import Severity
from vajra.sandbox.docker_exec import SandboxLimits, SandboxResult

_BURP_SEVERITY = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "information": Severity.INFO,
    "informational": Severity.INFO,
}


def parse_burp_issues(payload: dict[str, Any]) -> dict[str, Any]:
    """Map Burp issue events into Vajra candidate-finding dicts."""
    findings: list[dict[str, Any]] = []
    for event in payload.get("issue_events", []) or []:
        issue = event.get("issue", event) if isinstance(event, dict) else {}
        if not isinstance(issue, dict):
            continue
        sev = _BURP_SEVERITY.get(str(issue.get("severity", "info")).lower(), Severity.INFO)
        # Burp exposes vuln classifications; keep the first CWE if present.
        cwe = None
        for vc in issue.get("vulnerability_classifications", []) or []:
            ref = vc.get("reference", "") if isinstance(vc, dict) else str(vc)
            if "CWE-" in ref:
                cwe = "CWE-" + ref.split("CWE-", 1)[1].split()[0].rstrip(":)")
                break
        findings.append(
            {
                "title": issue.get("name") or issue.get("type_index") or "Burp issue",
                "severity": sev.value,
                "target": (issue.get("origin", "") + issue.get("path", "")) or issue.get("url"),
                "description": issue.get("description", "") or issue.get("issue_background", ""),
                "cwe": cwe,
                "remediation": issue.get("remediation", "") or issue.get("remediation_background", ""),
                "confidence": issue.get("confidence"),
            }
        )
    return {"tool": "burp", "count": len(findings), "findings": findings}


class BurpScanner:
    """Orchestrates a Burp scan via a small client interface (injectable for tests).

    The ``client`` must provide:
      * ``start_scan(target) -> task_id``
      * ``status(task_id) -> int``   (percent complete, 0..100)
      * ``issues(task_id) -> dict``  ({"issue_events": [...]})
    """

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

    def scan(self, target: str, *, timeout_s: int = 300) -> dict[str, Any]:
        max_polls = max(1, int(timeout_s / max(self.poll_interval, 0.1)))
        task_id = self.client.start_scan(target)
        for _ in range(max_polls):
            try:
                pct = int(self.client.status(task_id))
            except (TypeError, ValueError):
                pct = 0
            if pct >= 100:
                break
            self._sleep(self.poll_interval)
        return self.client.issues(task_id)


class _HttpBurpClient:
    """Real Burp REST client over httpx (burp-rest-api compatible endpoints)."""

    def __init__(self, api_url: str, api_key: str | None) -> None:
        self.base = api_url.rstrip("/")
        self.key = api_key or ""

    def _url(self, path: str) -> str:
        # burp-rest-api embeds the key in the path when set: {base}/{key}/v0.1/...
        prefix = f"/{self.key}" if self.key else ""
        return f"{self.base}{prefix}{path}"

    def start_scan(self, target: str) -> str:
        import httpx

        resp = httpx.post(self._url("/v0.1/scan"), json={"urls": [target]}, timeout=30)
        resp.raise_for_status()
        loc = resp.headers.get("Location", "")
        return loc.rstrip("/").rsplit("/", 1)[-1] or "0"

    def status(self, task_id: str) -> int:
        import httpx

        resp = httpx.get(self._url(f"/v0.1/scan/{task_id}"), timeout=30)
        resp.raise_for_status()
        data = resp.json()
        status = str(data.get("scan_status", "")).lower()
        return 100 if status in {"succeeded", "finished", "completed"} else 0

    def issues(self, task_id: str) -> dict[str, Any]:
        import httpx

        resp = httpx.get(self._url(f"/v0.1/scan/{task_id}"), timeout=30)
        resp.raise_for_status()
        return {"issue_events": resp.json().get("issue_events", [])}


def burp_config() -> tuple[str | None, str | None]:
    """Resolve the Burp API URL + key from env, then the vault."""
    url = os.environ.get("VAJRA_BURP_URL")
    key = os.environ.get("VAJRA_BURP_KEY")
    if url and key is not None:
        return url, key
    try:  # vault is optional; never fail the tool because keyring is unavailable
        from vajra.vault.store import SecretStore

        store = SecretStore()
        url = url or store.get("burp_api_url")
        key = key or store.get("burp_api_key")
    except Exception:  # noqa: BLE001
        pass
    return url, key


def make_client(api_url: str, api_key: str | None):
    return _HttpBurpClient(api_url, api_key)


def run_burp(target: str, options: dict[str, Any], limits: SandboxLimits) -> SandboxResult:
    """Service-mode runner used by the tool registry."""
    api_url, api_key = burp_config()
    started = time.monotonic()
    if not api_url:
        return SandboxResult(
            exit_code=1, stdout="", timed_out=False,
            stderr="Burp is not configured (set VAJRA_BURP_URL/KEY or store burp_api_url/key). "
                   "Falling back to the community DAST engine.",
            duration_s=round(time.monotonic() - started, 3),
            command=["burp-api", "scan", target],
        )
    try:
        scanner = BurpScanner(make_client(api_url, api_key))
        result = scanner.scan(target, timeout_s=limits.timeout_s)
        return SandboxResult(
            exit_code=0, stdout=json.dumps(result), stderr="", timed_out=False,
            duration_s=round(time.monotonic() - started, 3),
            command=["burp-api", "scan", target],
        )
    except Exception as exc:  # noqa: BLE001 — connection/scan failure surfaces to the LLM
        return SandboxResult(
            exit_code=1, stdout="", timed_out=False,
            stderr=f"Burp scan failed ({api_url}): {exc}",
            duration_s=round(time.monotonic() - started, 3),
            command=["burp-api", "scan", target],
        )


def parse_burp_stdout(stdout: str) -> dict[str, Any]:
    if not stdout.strip():
        return {"tool": "burp", "count": 0, "findings": []}
    try:
        return parse_burp_issues(json.loads(stdout))
    except json.JSONDecodeError:
        return {"tool": "burp", "count": 0, "findings": []}
