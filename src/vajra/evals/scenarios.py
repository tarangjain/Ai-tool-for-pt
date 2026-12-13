"""Ground-truth eval scenarios (fixture-based, deterministic).

Each scenario feeds candidate findings + fixture responses through the validation
engine. ``expected_confirm`` names the candidates that SHOULD reach CONFIRMED; every
other candidate SHOULD remain unconfirmed. Scenarios deliberately include
false-positive *traps* (a candidate that must NOT confirm) to keep precision honest.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import unquote

from vajra.core.browser import CaptureFn, ShotResult
from vajra.core.validation import CollaboratorFn, FetchFn, HttpResponse
from vajra.models.schemas import Finding, FindingStatus, Severity


@dataclass
class Scenario:
    name: str
    candidates: list[Finding]
    fetch: FetchFn
    expected_confirm: set[str] = field(default_factory=set)
    fetch_raw: FetchFn | None = None
    collaborator: CollaboratorFn | None = None
    capture: CaptureFn | None = None


def _candidate(title: str, cwe: str, target: str = "http://lab.test/app") -> Finding:
    return Finding(title=title, severity=Severity.HIGH, status=FindingStatus.CANDIDATE,
                   target=target, cwe=cwe)


# --- fixture fetch behaviours --------------------------------------------------

def _traversal_fetch(url: str) -> HttpResponse:
    if "etc/passwd" in url:
        return HttpResponse(200, {}, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")
    return HttpResponse(200, {}, "<html>home</html>")


def _xss_reflecting_fetch(url: str) -> HttpResponse:
    if "vajra_probe=" in url:
        payload = unquote(url.split("vajra_probe=", 1)[1])
        return HttpResponse(200, {}, f"<div>results for {payload}</div>")
    return HttpResponse(200, {}, "<html>home</html>")


def _xss_escaping_fetch(url: str) -> HttpResponse:
    # A safe app: reflects but HTML-escapes, so the raw payload never appears.
    if "vajra_probe=" in url:
        return HttpResponse(200, {}, "<div>results for &lt;svg&gt; (escaped)</div>")
    return HttpResponse(200, {}, "<html>home</html>")


def _sqli_fetch(url: str) -> HttpResponse:
    if "vajra_sqli=" in url:
        return HttpResponse(500, {}, "You have an error in your SQL syntax near ''")
    return HttpResponse(200, {}, "normal listing")


def _sqli_fp_fetch(url: str) -> HttpResponse:
    # The word 'error' is always present → no differential → must NOT confirm.
    return HttpResponse(200, {}, "You have an error in your SQL syntax (static help text)")


def _no_signal_fetch(url: str) -> HttpResponse:
    return HttpResponse(200, {}, "<html>nothing interesting</html>")


def _executing_capture(url: str, *, eval_js: str | None = None, detect_dialog: bool = False):
    # Fake browser that "executes" the injected script: it echoes back the exact
    # marker the validator embedded (window.__vajra='<marker>'), so eval matches.
    m = re.search(r"window\.__vajra='([^']+)'", unquote(url))
    return ShotResult(png=b"\x89PNGfake", eval_result=m.group(1) if m else None)


def default_scenarios() -> list[Scenario]:
    scenarios: list[Scenario] = [
        Scenario(
            name="path-traversal (true positive)",
            candidates=[_candidate("Path Traversal", "CWE-22")],
            fetch=_traversal_fetch,
            expected_confirm={"Path Traversal"},
        ),
        Scenario(
            name="reflected-xss (true positive)",
            candidates=[_candidate("Reflected XSS", "CWE-79")],
            fetch=_xss_reflecting_fetch,
            expected_confirm={"Reflected XSS"},
        ),
        Scenario(
            name="reflected-xss escaped (false-positive trap)",
            candidates=[_candidate("Reflected XSS", "CWE-79")],
            fetch=_xss_escaping_fetch,
            expected_confirm=set(),  # must stay a candidate
        ),
        Scenario(
            name="sql-injection (true positive)",
            candidates=[_candidate("SQL Injection", "CWE-89")],
            fetch=_sqli_fetch,
            expected_confirm={"SQL Injection"},
        ),
        Scenario(
            name="sql-injection no-differential (false-positive trap)",
            candidates=[_candidate("SQL Injection", "CWE-89")],
            fetch=_sqli_fp_fetch,
            expected_confirm=set(),
        ),
        Scenario(
            name="missing-headers (no validator; must not confirm)",
            candidates=[_candidate("Missing security headers", "CWE-693")],
            fetch=_no_signal_fetch,
            expected_confirm=set(),
        ),
    ]

    # Browser-verified XSS: the fake browser executes the injected marker.
    scenarios.append(Scenario(
        name="browser-verified xss (true positive)",
        candidates=[_candidate("DOM XSS", "CWE-79")],
        fetch=_no_signal_fetch,
        expected_confirm={"DOM XSS"},
        capture=_executing_capture,
    ))
    return scenarios
