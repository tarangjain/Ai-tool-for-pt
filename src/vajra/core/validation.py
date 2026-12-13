"""Validation / proof-of-exploit phase.

Scanners produce *candidates*. Before anything is reportable it must be reproduced
with evidence ("No Exploit, No Report"). This module attempts deterministic
reproduction of common web-app classes and, on a positive signal, promotes the
finding to CONFIRMED with fresh evidence.

Safety-by-design decision: validation only ever *promotes* on positive proof. A
failed or inconclusive reproduction leaves the finding a CANDIDATE (kept out of the
report) — it is never auto-marked a false positive, because that is a human call.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from vajra.core.browser import CaptureFn
from vajra.core.blackboard import Blackboard
from vajra.models.schemas import Evidence, Finding, FindingStatus, Scope
from vajra.safety.scope import is_in_scope
from vajra.safety.ssrf import Resolver, evaluate_ssrf
from vajra.sandbox.docker_exec import Runner, SandboxLimits, run_sandboxed

EventEmitter = Callable[[str, dict], None]


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: str


# fetch(url) -> HttpResponse  (GET). Injectable so validators are testable offline.
FetchFn = Callable[[str], HttpResponse]


def parse_curl(raw: str) -> HttpResponse:
    """Parse ``curl -i -L`` output (possibly several header blocks) into the final response."""
    if not raw.strip():
        return HttpResponse(0, {}, "")
    text = raw.replace("\r\n", "\n")
    blocks = text.split("\n\n")
    last_hdr = -1
    for i, block in enumerate(blocks):
        if block.startswith("HTTP/"):
            last_hdr = i
    if last_hdr == -1:
        return HttpResponse(0, {}, text)
    header_lines = blocks[last_hdr].split("\n")
    body = "\n\n".join(blocks[last_hdr + 1:])
    status = 0
    m = re.match(r"HTTP/\S+\s+(\d+)", header_lines[0])
    if m:
        status = int(m.group(1))
    headers: dict[str, str] = {}
    for line in header_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return HttpResponse(status, headers, body)


def make_sandboxed_fetch(
    scope: Scope,
    *,
    allow_private: bool = False,
    follow_redirects: bool = True,
    headers: dict[str, str] | None = None,
    runner: Runner | None = None,
    resolver: Resolver | None = None,
    image: str = "curlimages/curl:latest",
    limits: SandboxLimits | None = None,
) -> FetchFn:
    """A GET fetch that runs curl in a sandbox and re-checks scope + SSRF each call.

    Set ``follow_redirects=False`` for a raw fetch that preserves the 3xx Location
    header (used by the open-redirect validator). ``headers`` carries auth material so
    validation probes run as the authenticated user.
    """
    limits = limits or SandboxLimits()
    headers = headers or {}

    def fetch(url: str) -> HttpResponse:
        sd = is_in_scope(url, scope)
        if not sd.allowed:
            return HttpResponse(0, {}, f"[blocked: scope] {sd.reason}")
        ss = evaluate_ssrf(url, allow_private=allow_private, resolver=resolver)
        if not ss.allowed:
            return HttpResponse(0, {}, f"[blocked: ssrf] {ss.reason}")
        args = ["-s", "-S", "-i", "--max-time", "20"]
        if follow_redirects:
            args.append("-L")
        for key, value in headers.items():
            args += ["-H", f"{key}: {value}"]
        args.append(url)
        result = run_sandboxed(image, args, limits, runner=runner)
        return parse_curl(result.stdout)

    return fetch


def add_query_param(url: str, key: str, value: str) -> str:
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    query.append((key, value))
    return urlunsplit(parts._replace(query=urlencode(query)))


def set_path(url: str, path: str) -> str:
    parts = urlsplit(url)
    return urlunsplit(parts._replace(path=path, query="", fragment=""))


# collaborator(token) -> True if the target made an out-of-band request carrying `token`
CollaboratorFn = Callable[[str], bool]


@dataclass
class ValidationContext:
    fetch: FetchFn
    # A fetch that does NOT follow redirects, for inspecting Location headers
    # (open-redirect checks). Optional; if absent, those validators stay inconclusive.
    fetch_raw: FetchFn | None = None
    # Out-of-band collaborator for SSRF/blind checks. Optional; without it, SSRF
    # validation is inconclusive rather than guessed.
    collaborator: CollaboratorFn | None = None
    # Headless-browser capture for visual PoCs + browser-verified XSS. Optional.
    capture: CaptureFn | None = None
    # unique per-run marker so a reflection can't be confused with pre-existing content
    marker: str = field(default_factory=lambda: "vajra" + secrets.token_hex(4))


@dataclass
class ValidationOutcome:
    confirmed: bool
    reason: str
    reproduction: str = ""
    evidence: Evidence | None = None
    # additional evidence (e.g. a Burp-style request/response screenshot)
    extra_evidence: list[Evidence] = field(default_factory=list)
    # URL to screenshot as a visual PoC of this finding (if a capturer is available)
    poc_url: str | None = None


class Validator:
    """Base class. ``applies`` gates whether we attempt this validator on a finding."""

    name = "validator"

    def applies(self, finding: Finding) -> bool:  # pragma: no cover - overridden
        raise NotImplementedError

    def validate(self, finding: Finding, ctx: ValidationContext) -> ValidationOutcome:  # pragma: no cover
        raise NotImplementedError

    @staticmethod
    def _evidence(finding: Finding, url: str, resp: HttpResponse) -> Evidence:
        return Evidence(
            tool_name="validator",
            target=url,
            raw_output=f"HTTP {resp.status}\n\n{resp.body}",
            parsed={"status": resp.status, "url": url},
        ).seal()


class ReflectedXSSValidator(Validator):
    name = "reflected-xss"

    def applies(self, finding: Finding) -> bool:
        return (finding.cwe == "CWE-79") or ("xss" in finding.title.lower())

    def validate(self, finding: Finding, ctx: ValidationContext) -> ValidationOutcome:
        payload = f'"><svg/onload=alert({ctx.marker})>'
        url = add_query_param(finding.target, "vajra_probe", payload)
        resp = ctx.fetch(url)
        # Confirmed only if the raw (unescaped) payload is reflected in the body.
        if payload in resp.body:
            return ValidationOutcome(
                confirmed=True,
                reason="reflected payload appeared unescaped in the response",
                reproduction=f"GET {url}\n→ response reflects: {payload}",
                evidence=self._evidence(finding, url, resp),
                poc_url=url,
            )
        return ValidationOutcome(False, "payload not reflected unescaped")


class BrowserXSSValidator(Validator):
    """Confirm XSS by proving the injected script *executes* in a real browser.

    Stronger than reflection: it loads the payload headless and checks that our JS
    actually ran (a global marker is set, or a dialog fires), attaching the browser
    screenshot as visual proof. Inconclusive (not failed) when no capturer is wired.
    """

    name = "xss-browser"

    def applies(self, finding: Finding) -> bool:
        return (finding.cwe == "CWE-79") or ("xss" in finding.title.lower())

    def validate(self, finding: Finding, ctx: ValidationContext) -> ValidationOutcome:
        if ctx.capture is None:
            return ValidationOutcome(False, "no headless browser available")
        marker = ctx.marker
        # img/onerror fires even via an innerHTML sink; it sets a marker AND pops alert()
        # so the screenshot visibly shows the XSS dialog.
        payload = (f'"><img src=x onerror="window.__vajra=\'{marker}\';'
                   f"alert('VAJRA-XSS {marker}')\">"
                   f'<b id="vajraxss">VAJRA-XSS-{marker}</b>')
        url = add_query_param(finding.target, "vajra_probe", payload)
        shot = ctx.capture(url, eval_js="window.__vajra", detect_dialog=True)
        if not shot.ok:
            return ValidationOutcome(False, f"browser capture failed: {shot.error}")
        executed = (shot.eval_result == marker) or bool(shot.alerts)
        if executed:
            ev = Evidence(
                tool_name="browser",
                target=url,
                raw_output=f"injected script executed in headless Chromium; "
                           f"alert(s)={shot.alerts!r}, marker={shot.eval_result!r}",
                screenshot_png=shot.png or None,
            ).seal()
            extra: list[Evidence] = []
            if shot.exchange_png:
                extra.append(Evidence(
                    tool_name="http-exchange", target=url,
                    raw_output="HTTP request/response for the PoC (Burp-style capture)",
                    screenshot_png=shot.exchange_png,
                ).seal())
            return ValidationOutcome(
                confirmed=True,
                reason="injected JavaScript executed (alert fired) in a real browser",
                reproduction=f"GET {url}\n→ alert() fired and window.__vajra set (screenshots attached)",
                evidence=ev,
                extra_evidence=extra,
                poc_url=url,
            )
        return ValidationOutcome(False, "payload did not execute in the browser")


class PathTraversalValidator(Validator):
    name = "path-traversal"
    # /etc/passwd signature: a root line like "root:x:0:0:"
    _PASSWD = re.compile(r"root:.*:0:0:")

    def applies(self, finding: Finding) -> bool:
        t = finding.title.lower()
        return (finding.cwe in {"CWE-22", "CWE-23", "CWE-36"}) or "traversal" in t or "lfi" in t

    def validate(self, finding: Finding, ctx: ValidationContext) -> ValidationOutcome:
        url = set_path(finding.target, "/../../../../../../etc/passwd")
        resp = ctx.fetch(url)
        if self._PASSWD.search(resp.body):
            return ValidationOutcome(
                confirmed=True,
                reason="traversal returned /etc/passwd contents",
                reproduction=f"GET {url}\n→ response contains /etc/passwd (root:...:0:0:)",
                evidence=self._evidence(finding, url, resp),
                poc_url=url,
            )
        return ValidationOutcome(False, "no /etc/passwd signature in response")


class SQLiValidator(Validator):
    name = "sql-injection"
    _ERRORS = re.compile(
        r"(SQL syntax|SQLITE_ERROR|sqlite3|unrecognized token|ORA-\d{5}|"
        r"PostgreSQL.*ERROR|mysql_fetch|Unclosed quotation mark|"
        r"quoted string not properly terminated|you have an error in your sql syntax|SQLSTATE)",
        re.IGNORECASE,
    )

    def applies(self, finding: Finding) -> bool:
        t = finding.title.lower()
        return (finding.cwe in {"CWE-89", "CWE-564"}) or "sql" in t

    def validate(self, finding: Finding, ctx: ValidationContext) -> ValidationOutcome:
        # Error-based differential: an injected quote must surface a SQL error that the
        # benign baseline does not. Inject into each EXISTING query parameter first (that
        # is where the real injection lives), then fall back to a fresh param.
        baseline = ctx.fetch(finding.target)
        parts = urlsplit(finding.target)
        params = parse_qsl(parts.query, keep_blank_values=True)
        probes: list[str] = []
        for i, (key, value) in enumerate(params):
            mutated = list(params)
            mutated[i] = (key, (value or "1") + "'")
            probes.append(urlunsplit(parts._replace(query=urlencode(mutated))))
        probes.append(add_query_param(finding.target, "vajra_sqli", "'"))

        for injected_url in probes:
            injected = ctx.fetch(injected_url)
            if self._ERRORS.search(injected.body) and not self._ERRORS.search(baseline.body):
                return ValidationOutcome(
                    confirmed=True,
                    reason="injected quote produced a SQL error absent from the baseline",
                    reproduction=f"GET {injected_url}\n→ response contains a SQL error signature",
                    evidence=self._evidence(finding, injected_url, injected),
                    poc_url=injected_url,
                )
        return ValidationOutcome(False, "no SQL error differential observed")


class OpenRedirectValidator(Validator):
    name = "open-redirect"
    _PARAMS = ("url", "redirect", "redirect_uri", "next", "return", "returnUrl",
               "dest", "destination", "continue", "to")

    def applies(self, finding: Finding) -> bool:
        t = finding.title.lower()
        return (finding.cwe in {"CWE-601"}) or "redirect" in t

    def validate(self, finding: Finding, ctx: ValidationContext) -> ValidationOutcome:
        if ctx.fetch_raw is None:
            return ValidationOutcome(False, "no non-redirect fetch available")
        canary_host = f"vajra-{ctx.marker}.example"
        canary = f"https://{canary_host}/"
        for param in self._PARAMS:
            url = add_query_param(finding.target, param, canary)
            resp = ctx.fetch_raw(url)
            location = resp.headers.get("location", "")
            if 300 <= resp.status < 400 and canary_host in location:
                return ValidationOutcome(
                    confirmed=True,
                    reason=f"'{param}' redirects off-site to an attacker-controlled URL",
                    reproduction=f"GET {url}\n→ {resp.status} Location: {location}",
                    evidence=self._evidence(finding, url, resp),
                )
        return ValidationOutcome(False, "no parameter produced an off-site redirect")


class SSRFValidator(Validator):
    """SSRF is only confirmable out-of-band: we need proof the *target* called our canary.

    Without a collaborator wired into the context this stays inconclusive — we never
    guess SSRF from response content alone.
    """

    name = "ssrf"
    _PARAMS = ("url", "uri", "path", "dest", "target", "callback", "webhook", "image", "feed")

    def applies(self, finding: Finding) -> bool:
        t = finding.title.lower()
        return (finding.cwe in {"CWE-918"}) or "ssrf" in t or "server-side request" in t

    def validate(self, finding: Finding, ctx: ValidationContext) -> ValidationOutcome:
        if ctx.collaborator is None:
            return ValidationOutcome(False, "SSRF needs an out-of-band collaborator (not configured)")
        token = ctx.marker
        canary = f"http://{token}.oob.example/"
        for param in self._PARAMS:
            ctx.fetch(add_query_param(finding.target, param, canary))
        if ctx.collaborator(token):
            return ValidationOutcome(
                confirmed=True,
                reason="target issued an out-of-band request to the canary",
                reproduction=f"injected canary {canary}; collaborator observed a hit for {token}",
            )
        return ValidationOutcome(False, "no out-of-band interaction observed")


# Order matters only in that the first applicable validator that confirms wins.
# Browser-verified XSS is tried before reflection-only, so we prefer executing proof.
DEFAULT_VALIDATORS: list[Validator] = [
    BrowserXSSValidator(),
    ReflectedXSSValidator(),
    PathTraversalValidator(),
    SQLiValidator(),
    OpenRedirectValidator(),
    SSRFValidator(),
]


class ValidationEngine:
    def __init__(self, validators: list[Validator] | None = None) -> None:
        self.validators = validators if validators is not None else DEFAULT_VALIDATORS

    def validate_all(
        self,
        blackboard: Blackboard,
        ctx: ValidationContext,
        *,
        on_event: EventEmitter | None = None,
    ) -> int:
        """Attempt to confirm every candidate. Returns the number newly confirmed."""
        emit = on_event or (lambda *_: None)
        confirmed_count = 0

        for finding in blackboard.candidate_findings():
            applicable = [v for v in self.validators if v.applies(finding)]
            if not applicable:
                emit("validation", {"title": finding.title, "result": "no validator",
                                    "status": finding.status.value})
                continue

            emit("validation_attempt", {"title": finding.title})
            outcome = None
            for validator in applicable:
                try:
                    outcome = validator.validate(finding, ctx)
                except Exception as exc:  # noqa: BLE001 — a validator failure is inconclusive
                    outcome = ValidationOutcome(False, f"validator error: {exc}")
                if outcome.confirmed:
                    break

            if outcome and outcome.confirmed:
                finding.status = FindingStatus.CONFIRMED
                finding.reproduction = outcome.reproduction
                if outcome.evidence is not None:
                    blackboard.add_evidence(outcome.evidence)
                    finding.evidence_ids.append(outcome.evidence.id)
                for extra in outcome.extra_evidence:
                    blackboard.add_evidence(extra)
                    finding.evidence_ids.append(extra.id)
                self._attach_screenshot(blackboard, finding, outcome, ctx, emit)
                confirmed_count += 1
                emit("validation", {"title": finding.title, "result": "confirmed",
                                    "status": "confirmed", "reason": outcome.reason})
            else:
                # Left as a candidate — reported nowhere until a human validates it.
                emit("validation", {"title": finding.title, "result": "inconclusive",
                                    "status": finding.status.value,
                                    "reason": outcome.reason if outcome else "no result"})

        return confirmed_count

    def _attach_screenshot(self, blackboard, finding, outcome, ctx, emit) -> None:
        """Capture a visual PoC of the confirmed finding, unless one is already attached."""
        if ctx.capture is None:
            return
        already = any(
            (ev.id in finding.evidence_ids and ev.has_screenshot) for ev in blackboard.evidence
        )
        if already:
            return
        url = outcome.poc_url or finding.target
        if not url:
            return
        shot = ctx.capture(url)
        if not shot.ok or not shot.png:
            emit("screenshot", {"title": finding.title, "ok": False, "error": shot.error})
            return
        ev = Evidence(
            tool_name="screenshot", target=url,
            raw_output=f"screenshot of {url}", screenshot_png=shot.png,
        ).seal()
        blackboard.add_evidence(ev)
        finding.evidence_ids.append(ev.id)
        emit("screenshot", {"title": finding.title, "ok": True})
