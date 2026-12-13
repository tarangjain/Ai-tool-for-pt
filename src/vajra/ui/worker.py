"""Engine worker + approval bridge.

The engine runs on a background ``QThread`` so the UI stays responsive. Engine
events are forwarded to the UI as Qt signals (thread-safe queued connections).

Human approval crosses the thread boundary safely: the worker builds an
:class:`ApprovalRequest`, emits it, and blocks on its ``threading.Event`` until the
UI thread calls ``respond``. This is exactly the human-in-the-loop gate — the engine
cannot proceed past an active tool until a person decides.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from types import SimpleNamespace

from PySide6.QtCore import QObject, Signal, Slot

from vajra.core.auth import auth_from_headers
from vajra.core.blackboard import Blackboard
from vajra.core.engine import Engine
from vajra.core.executor import ToolExecutor
from vajra.core.llm import LLMClient
from vajra.core.validation import (
    HttpResponse,
    ValidationContext,
    ValidationEngine,
    make_sandboxed_fetch,
)
from vajra.models.schemas import Finding, FindingStatus, Scope, Severity, ToolInvocation
from vajra.safety.audit import AuditLog
from vajra.safety.policy import ApprovalPolicy
from vajra.sandbox.docker_exec import SandboxLimits, docker_available


@dataclass
class ApprovalRequest:
    invocation: ToolInvocation
    event: threading.Event = field(default_factory=threading.Event)
    approved: bool = False
    remember_session: bool = False

    def respond(self, approved: bool, *, remember_session: bool = False) -> None:
        self.approved = approved
        self.remember_session = remember_session
        self.event.set()


@dataclass
class RunConfig:
    target: str
    target_host: str
    model: str | None = None
    api_key: str | None = None
    lab: bool = False
    yolo: bool = False
    stub_tools: bool = False
    demo: bool = False  # offline: scripted LLM + stub tools, no key/Docker needed
    direct: bool = False  # no-LLM: run a fixed real-tool pipeline against the target
    deep: bool = False  # direct + crawl for parameterized endpoints then sqlmap/dalfox each
    auth_headers: list[str] = field(default_factory=list)  # e.g. ["Authorization: Bearer x"]


def _demo_completion_fn():
    """A scripted, litellm-shaped fake LLM that drives a realistic offline loop."""

    def _resp(content, fn_name=None, args=None):
        calls = None
        if fn_name:
            calls = [SimpleNamespace(
                id="demo", function=SimpleNamespace(name=fn_name, arguments=json.dumps(args or {})))]
        msg = SimpleNamespace(content=content, tool_calls=calls)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])

    script = [
        _resp("I'll start with a passive fingerprint of the target.",
              "run_httpx", {"target": "http://localhost:3000"}),
        _resp("The app is up. Now I'll scan for known high/critical issues.",
              "run_nuclei", {"target": "http://localhost:3000", "severity": ["high", "critical"]}),
        _resp("A path-traversal candidate was flagged; it still needs validation before "
              "it can be reported.", "finish",
              {"summary": "1 candidate (path traversal) found; validation pending."}),
    ]
    state = {"i": 0}

    def _fn(**kwargs):
        i = min(state["i"], len(script) - 1)
        state["i"] += 1
        return script[i]

    return _fn


def _demo_fetch(url: str) -> HttpResponse:
    """Offline validation fetch: the traversal probe 'returns' /etc/passwd."""
    if "etc/passwd" in url:
        return HttpResponse(200, {}, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")
    return HttpResponse(200, {}, "<html>no reflection here</html>")


def _stub_runner(argv, timeout):  # mirrors the CLI demo stub
    joined = " ".join(argv)
    if "httpx" in joined:
        return 0, ('{"url":"http://localhost:3000","status_code":200,'
                   '"title":"OWASP Juice Shop","tech":["Angular","Express"]}\n'), "", False
    if "nuclei" in joined:
        return 0, ('{"template-id":"CVE-2018-3760","info":{"name":"Path Traversal",'
                   '"severity":"high","classification":{"cwe-id":["cwe-22"]}},'
                   '"matched-at":"http://localhost:3000/assets"}\n'), "", False
    return 0, "", "", False


class EngineWorker(QObject):
    event = Signal(str, dict)          # (kind, payload) engine events
    approvalRequested = Signal(object)  # ApprovalRequest
    finished = Signal(object, object)   # (Blackboard, audit_intact: bool)
    failed = Signal(str)

    def __init__(self, config: RunConfig) -> None:
        super().__init__()
        self.config = config
        self._session_approved: set[str] = set()

    def _approval(self, inv: ToolInvocation) -> bool:
        if inv.tool_name in self._session_approved:
            self.event.emit("info", {"text": f"auto-approved (session): {inv.tool_name}"})
            return True
        req = ApprovalRequest(invocation=inv)
        self.approvalRequested.emit(req)
        req.event.wait()  # block the engine thread until the UI responds
        if req.approved and req.remember_session:
            self._session_approved.add(inv.tool_name)
        return req.approved

    # A fixed, low-load pipeline for the no-LLM "Direct scan" mode. Passive tools first;
    # nuclei is tag-scoped + rate-limited so fragile targets survive.
    _DIRECT_PLAN = [
        ("httpx", {}, "passive fingerprint"),
        ("whatweb", {}, "technology identification"),
        ("nuclei", {"tags": ["misconfiguration", "exposure", "tech", "cve", "default-login",
                             "vulnerabilities", "injection", "xss"],
                    "rate_limit": 12}, "vulnerability scan"),
        ("nikto", {}, "web-server misconfiguration scan"),
    ]

    @Slot()
    def run(self) -> None:
        if self.config.direct:
            self._run_direct()
            return
        cfg = self.config
        try:
            use_stub = cfg.stub_tools or cfg.demo
            if not use_stub and not docker_available():
                self.failed.emit("Docker daemon is not reachable. Start Docker Desktop "
                                 "or enable 'stub tools'.")
                return

            scope = Scope(in_scope=[cfg.target_host], allow_private_ranges=cfg.lab or cfg.demo)
            audit = AuditLog()
            auth = auth_from_headers(cfg.auth_headers)
            executor = ToolExecutor(
                scope,
                policy=ApprovalPolicy(yolo=cfg.yolo),
                audit=audit,
                approval_fn=self._approval,
                runner=_stub_runner if use_stub else None,
                resolver=(lambda host: ["93.184.216.34"]) if use_stub else None,
                auth=auth if not auth.is_empty() else None,
            )
            if cfg.demo:
                llm = LLMClient(completion_fn=_demo_completion_fn())
            else:
                llm = LLMClient(model=cfg.model or LLMClient().model, api_key=cfg.api_key or None)
            blackboard = Blackboard()
            emit = lambda kind, payload: self.event.emit(kind, payload)  # noqa: E731
            engine = Engine(executor, llm, blackboard, on_event=emit)
            engine.run(cfg.target)

            # Validation phase: try to promote candidates to CONFIRMED with evidence.
            resolver = (lambda host: ["93.184.216.34"]) if use_stub else None
            auth_headers = auth.effective_headers() if not auth.is_empty() else None
            if cfg.demo:
                ctx = ValidationContext(fetch=_demo_fetch)
            else:
                capture = None
                if not use_stub:
                    from vajra.core.browser import make_capture
                    capture = make_capture(scope, allow_private=cfg.lab, headers=auth_headers)
                ctx = ValidationContext(
                    fetch=make_sandboxed_fetch(
                        scope, allow_private=cfg.lab, headers=auth_headers,
                        runner=_stub_runner if use_stub else None, resolver=resolver),
                    fetch_raw=make_sandboxed_fetch(
                        scope, allow_private=cfg.lab, follow_redirects=False, headers=auth_headers,
                        runner=_stub_runner if use_stub else None, resolver=resolver),
                    capture=capture,
                )
            emit("phase", {"text": "validation phase — reproducing candidates"})
            ValidationEngine().validate_all(blackboard, ctx, on_event=emit)

            self.finished.emit(blackboard, audit.verify())
        except Exception as exc:  # noqa: BLE001 — surface any failure to the UI
            self.failed.emit(f"{type(exc).__name__}: {exc}")

    @staticmethod
    def _summarize(outcome) -> str:
        if not outcome.completed:
            return f"{outcome.status.value}: {outcome.reason}"
        p = outcome.parsed or {}
        if p.get("hosts"):
            return f"{p.get('count', 0)} host(s): " + ", ".join(
                str(h.get("title") or h.get("url") or h.get("host")) for h in p["hosts"][:3])
        if p.get("apps"):
            return "tech: " + ", ".join((p["apps"][0].get("plugins") or [])[:8])
        n = len(outcome.candidate_findings)
        return f"{n} candidate finding(s)" if n else "completed (no findings)"

    def _run_direct(self) -> None:
        """No-LLM path: run a fixed real-tool pipeline against the target via Docker."""
        cfg = self.config
        try:
            if not docker_available():
                self.failed.emit("Docker daemon is not reachable. Start Docker Desktop and retry.")
                return
            scope = Scope(in_scope=[cfg.target_host], allow_private_ranges=cfg.lab)
            audit = AuditLog()
            auth = auth_from_headers(cfg.auth_headers)
            limits = SandboxLimits(network="vajra-net", timeout_s=600)
            executor = ToolExecutor(
                scope, policy=ApprovalPolicy(yolo=cfg.yolo), audit=audit,
                approval_fn=self._approval, limits=limits,
                auth=auth if not auth.is_empty() else None,
            )
            blackboard = Blackboard(target=cfg.target)
            emit = lambda kind, payload: self.event.emit(kind, payload)  # noqa: E731
            emit("assistant", {"text": f"Direct scan (no LLM) of {cfg.target} — running a fixed "
                                       "real-tool pipeline. Active tools still need your approval "
                                       "unless YOLO is on."})

            for tool, opts, why in self._DIRECT_PLAN:
                emit("tool_proposed", {"tool": tool, "target": cfg.target, "options": opts})
                outcome = executor.run(tool, cfg.target, opts, rationale=why)
                emit("tool_result", {"tool": tool, "status": outcome.status.value,
                                     "summary": self._summarize(outcome)})
                # Early reachability signal: if the first probe sees no host, the target
                # is likely down/unreachable (e.g. a crashed lab) — say so, don't run silently.
                if tool == "httpx" and outcome.completed and not (outcome.parsed or {}).get("hosts"):
                    emit("info", {"text": "⚠ target did not respond to httpx — it may be down or "
                                          "unreachable from the tool network. Later tools will likely "
                                          "find nothing. (For a lab: check the container is running.)"})
                if not outcome.completed:
                    continue
                if outcome.evidence is not None:
                    blackboard.add_evidence(outcome.evidence)
                for cf in outcome.candidate_findings:
                    finding = Finding(
                        title=cf.get("title", "finding"),
                        severity=Severity(cf.get("severity", "info")),
                        status=FindingStatus.CANDIDATE,
                        target=cf.get("target") or cf.get("url") or cfg.target,
                        description=cf.get("description", ""), cwe=cf.get("cwe"),
                        evidence_ids=[outcome.evidence.id] if outcome.evidence else [],
                    )
                    blackboard.upsert_finding(finding)
                    emit("finding", {"title": finding.title, "severity": finding.severity.value,
                                     "target": finding.target, "status": "candidate"})

            # Deep scan — crawl for parameterized endpoints, then inject-test each.
            if cfg.direct and self.config.deep:
                self._deep_scan(executor, blackboard, cfg, emit)

            # Validation phase — reproduce candidates with sandboxed curl.
            emit("phase", {"text": "validation phase — reproducing candidates"})
            auth_headers = auth.effective_headers() if not auth.is_empty() else None
            ctx = ValidationContext(
                fetch=make_sandboxed_fetch(scope, allow_private=cfg.lab, headers=auth_headers,
                                           limits=limits),
                fetch_raw=make_sandboxed_fetch(scope, allow_private=cfg.lab, follow_redirects=False,
                                               headers=auth_headers, limits=limits),
            )
            ValidationEngine().validate_all(blackboard, ctx, on_event=emit)
            self.finished.emit(blackboard, audit.verify())
        except Exception as exc:  # noqa: BLE001 — surface any failure to the UI
            self.failed.emit(f"{type(exc).__name__}: {exc}")

    def _lift(self, blackboard, outcome, default_target, emit):
        if outcome.evidence is not None:
            blackboard.add_evidence(outcome.evidence)
        for cf in outcome.candidate_findings:
            finding = Finding(
                title=cf.get("title", "finding"),
                severity=Severity(cf.get("severity", "info")),
                status=FindingStatus.CANDIDATE,
                target=cf.get("target") or cf.get("url") or default_target,
                description=cf.get("description", ""), cwe=cf.get("cwe"),
                evidence_ids=[outcome.evidence.id] if outcome.evidence else [],
            )
            blackboard.upsert_finding(finding)
            emit("finding", {"title": finding.title, "severity": finding.severity.value,
                             "target": finding.target, "status": "candidate"})

    def _deep_scan(self, executor, blackboard, cfg, emit, *, max_endpoints: int = 10) -> None:
        """Discover parameterized endpoints (crawl + ZAP AJAX spider), then sqlmap/dalfox each."""
        import os
        from urllib.parse import parse_qsl, urlsplit

        target_host = urlsplit(cfg.target).hostname

        # Candidate endpoints = the URL the user supplied (if parameterized) + everything
        # discovery turns up. De-dupe by (path, param-names); keep only the target host.
        seen: set = set()
        endpoints: list[str] = []

        def _consider(u: str) -> None:
            if not u or "socket.io" in u:  # websocket transport polling — not injectable
                return
            q = u.split("?", 1)[1] if "?" in u else ""
            if "=" not in q:
                return
            parts = urlsplit(u)
            if parts.hostname and target_host and parts.hostname != target_host:
                return  # stay on the in-scope host (drops ZAP's own API URL, etc.)
            key = (parts.path, tuple(sorted(k for k, _ in parse_qsl(parts.query))))
            if key not in seen:
                seen.add(key)
                endpoints.append(u)

        _consider(cfg.target)  # always test exactly what the user pointed us at

        emit("phase", {"text": "deep scan — discovering parameterized endpoints"})
        # 1) katana crawl (fast, static + JS parsing).
        emit("tool_proposed", {"tool": "katana", "target": cfg.target, "options": {"js_crawl": True}})
        crawl = executor.run("katana", cfg.target, {"js_crawl": True, "depth": 3},
                             rationale="discover endpoints for injection testing")
        emit("tool_result", {"tool": "katana", "status": crawl.status.value,
                             "summary": self._summarize(crawl)})
        for u in ((crawl.parsed or {}).get("urls", []) if crawl.completed else []):
            _consider(u)

        # 2) ZAP AJAX spider (browser-rendered; finds SPA API endpoints katana can't). Optional.
        if os.environ.get("VAJRA_ZAP_URL"):
            emit("tool_proposed", {"tool": "zap-ajax-spider", "target": cfg.target,
                                   "options": {"browser": True}})
            try:
                from vajra.tools import zap as _zap
                # Auto-start a local ZAP daemon if it isn't already up.
                if not _zap.ensure_daemon(on_progress=lambda m: emit("info", {"text": m})):
                    emit("tool_result", {"tool": "zap-ajax-spider", "status": "error",
                                         "summary": "ZAP daemon not reachable/startable; skipping "
                                                    "AJAX discovery (falling back to crawl only)"})
                else:
                    zap_urls = _zap.discover_urls(cfg.target)
                    emit("tool_result", {"tool": "zap-ajax-spider", "status": "completed",
                                         "summary": f"{len(zap_urls)} URL(s) discovered"})
                    for u in zap_urls:
                        _consider(u)
            except Exception as exc:  # noqa: BLE001 — ZAP is optional; degrade gracefully
                emit("tool_result", {"tool": "zap-ajax-spider", "status": "error",
                                     "summary": f"ZAP discovery unavailable: {exc}"})

        endpoints = endpoints[:max_endpoints]

        if not endpoints:
            emit("info", {"text": "deep scan: no parameterized endpoints found. Crawling can't see "
                                  "a single-page app's API params (e.g. Juice Shop) — point the "
                                  "Target at a specific endpoint like "
                                  ".../rest/products/search?q=test to inject-test it directly."})
            return
        emit("assistant", {"text": f"Deep scan: {len(endpoints)} parameterized endpoint(s) to test; "
                                   "running sqlmap (SQLi) and dalfox (XSS) against each. This is slow."})

        for url in endpoints:
            for tool, opts, why in (("sqlmap", {"level": 2, "risk": 2}, "SQL injection test"),
                                    ("dalfox", {}, "XSS test")):
                emit("tool_proposed", {"tool": tool, "target": url, "options": opts})
                out = executor.run(tool, url, opts, rationale=why)
                emit("tool_result", {"tool": tool, "status": out.status.value,
                                     "summary": self._summarize(out)})
                if out.completed:
                    self._lift(blackboard, out, url, emit)
