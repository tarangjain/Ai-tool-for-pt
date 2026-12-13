"""Vajra command-line entry point.

Subcommands:
  doctor  — check the environment (Docker daemon, keyring, resolved tool choices)
  demo    — run the guarded execution pipeline against a target with a console
            approval prompt. Uses a built-in stub tool runner unless --live is
            passed, so it works end-to-end with no Docker daemon.
"""

from __future__ import annotations

import argparse
import os
import sys

from vajra import __version__
from vajra.core.executor import ToolExecutor
from vajra.models.schemas import Scope
from vajra.safety.audit import AuditLog
from vajra.safety.policy import ApprovalPolicy
from vajra.sandbox.docker_exec import docker_available
from vajra.vault import SecretStore, resolve_all


# --- stub runner: canned tool output so the demo runs without Docker -----------

def _stub_runner(argv, timeout):
    joined = " ".join(argv)
    if "httpx" in joined:
        return 0, (
            '{"url":"http://localhost:3000","status_code":200,"title":"OWASP Juice Shop",'
            '"webserver":"","tech":["Angular","Node.js","Express"]}\n'
        ), "", False
    if "nuclei" in joined:
        return 0, (
            '{"template-id":"CVE-2018-3760","info":{"name":"Rails Path Traversal",'
            '"severity":"high","classification":{"cwe-id":["cwe-22"]}},'
            '"matched-at":"http://localhost:3000/assets"}\n'
        ), "", False
    return 0, "", "", False


def _console_approval(inv) -> bool:
    print(f"\n  ⚠  APPROVAL NEEDED: run '{inv.tool_name}' ({inv.risk.value}) against {inv.target}")
    if inv.rationale:
        print(f"     rationale: {inv.rationale}")
    answer = input("     approve? [y/N] ").strip().lower()
    return answer in {"y", "yes"}


def cmd_doctor(args: argparse.Namespace) -> int:
    print(f"Vajra {__version__}")
    print(f"  python           : {sys.version.split()[0]}")
    ok = docker_available()
    print(f"  docker daemon    : {'reachable' if ok else 'NOT reachable (start Docker Desktop)'}")

    store = SecretStore()
    print(f"  secret backend   : {store.backend_name}")
    print("  resolved tools   :")
    for cap, res in resolve_all(store).items():
        tool = res.chosen.name if res.chosen else "none"
        note = " (community fallback)" if res.fell_back else ""
        enh = f" [+{', '.join(res.active_enhancements)}]" if res.active_enhancements else ""
        print(f"      {cap.value:<14} -> {tool}{note}{enh}")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    scope = Scope(in_scope=[args.target_host], allow_private_ranges=args.lab)
    audit = AuditLog()
    ex = ToolExecutor(
        scope,
        policy=ApprovalPolicy(yolo=args.yolo),
        audit=audit,
        approval_fn=_console_approval,
        runner=None if args.live else _stub_runner,
        # In the stub/demo path resolve the demo host to a public IP so the SSRF
        # guard permits it; live runs use the real system resolver.
        resolver=None if args.live else (lambda host: ["93.184.216.34"]),
    )

    target = args.target
    print(f"\n== Vajra demo assessment of {target} ==")
    print(f"   scope in: {scope.in_scope}  lab={args.lab}  yolo={args.yolo}\n")

    plan = [
        ("httpx", {}, "passive fingerprint of the target"),
        ("nuclei", {"severity": ["high", "critical"]}, "scan for known high/critical issues"),
    ]

    confirmed = []
    for tool, opts, why in plan:
        print(f"-> planning: {tool} — {why}")
        out = ex.run(tool, target, opts, rationale=why)
        if out.completed:
            print(f"   done ({out.status.value}); parsed keys: {list(out.parsed)}")
            for f in out.candidate_findings:
                print(f"   • candidate finding: [{f['severity']}] {f['title']} ({f.get('cwe')})")
                confirmed.append(f)
        else:
            print(f"   {out.status.value}: {out.reason}")

    print("\n== summary ==")
    print(f"   candidate findings : {len(confirmed)}")
    print(f"   audit entries      : {len(audit.entries())}")
    print(f"   audit chain intact : {audit.verify()}")
    print("\n   (candidate findings still require a validation/PoC step before they are")
    print("    reportable — 'No Exploit, No Report'.)")
    return 0


def _print_event(kind: str, payload: dict) -> None:
    if kind == "assistant" and payload.get("text"):
        print(f"\n  🧠 {payload['text'].strip()}")
    elif kind == "tool_proposed":
        print(f"  → {payload['tool']} {payload.get('target', '')} {payload.get('options') or ''}")
    elif kind == "tool_result":
        print(f"    {payload['status']}: {payload['summary']}")
    elif kind == "finding":
        print(f"    • candidate: [{payload['severity']}] {payload['title']}")
    elif kind == "finish":
        print(f"\n  ✔ finished: {payload.get('summary', '')}")


def cmd_assess(args: argparse.Namespace) -> int:
    from vajra.core.auth import auth_from_headers
    from vajra.core.blackboard import Blackboard
    from vajra.core.engine import Engine, sqlite_checkpointer
    from vajra.core.llm import DEFAULT_MODEL, LLMClient
    from vajra.core.validation import ValidationContext, ValidationEngine, make_sandboxed_fetch
    from vajra.reporting import write_report

    store = SecretStore()
    api_key = os.environ.get("ANTHROPIC_API_KEY") or store.get("anthropic_api_key")
    model = args.model or os.environ.get("VAJRA_MODEL") or DEFAULT_MODEL

    # Local providers (Ollama / LM Studio) don't need an API key.
    needs_key = not (model.startswith("ollama/") or model.startswith("lm_studio/"))
    if needs_key and not api_key:
        print("No LLM API key found. Set ANTHROPIC_API_KEY in your environment (preferred)")
        print("or store it via the setup wizard. Vajra never reads keys from source.")
        print("(Local models like --model ollama/<name> need no key.)")
        return 2

    if not args.stub_tools and not docker_available():
        print("Docker daemon is not reachable. Start Docker Desktop, or pass --stub-tools")
        print("to exercise the loop with canned tool output.")
        return 3

    scope = Scope(in_scope=[args.target_host], allow_private_ranges=args.lab)
    audit = AuditLog(path=args.audit_log) if args.audit_log else AuditLog()
    auth = auth_from_headers(args.auth_header or [])
    if not auth.is_empty():
        print(f"   authenticated: injecting {len(auth.effective_headers())} header(s)")
    executor = ToolExecutor(
        scope,
        policy=ApprovalPolicy(yolo=args.yolo),
        audit=audit,
        approval_fn=_console_approval,
        runner=_stub_runner if args.stub_tools else None,
        resolver=(lambda host: ["93.184.216.34"]) if args.stub_tools else None,
        auth=auth if not auth.is_empty() else None,
    )
    llm = LLMClient(model=model, api_key=api_key)
    blackboard = Blackboard()
    checkpointer = sqlite_checkpointer(args.session_db) if args.session_db else None
    engine = Engine(executor, llm, blackboard, on_event=_print_event, checkpointer=checkpointer)

    print(f"\n== Vajra assessment of {args.target} ==")
    print(f"   model={model}  scope={scope.in_scope}  lab={args.lab}  yolo={args.yolo}\n")
    final = engine.run(args.target, thread_id=args.session_id)

    # Validation phase — reproduce candidates before anything is reported.
    print("\n-- validation phase --")
    _resolver = (lambda host: ["93.184.216.34"]) if args.stub_tools else None
    _runner = _stub_runner if args.stub_tools else None
    _auth_headers = auth.effective_headers() if not auth.is_empty() else None
    capture = None
    if not args.stub_tools and not args.no_screenshots:
        from vajra.core.browser import make_capture
        capture = make_capture(scope, allow_private=args.lab, headers=_auth_headers, resolver=_resolver)
    ctx = ValidationContext(
        fetch=make_sandboxed_fetch(scope, allow_private=args.lab, headers=_auth_headers,
                                   runner=_runner, resolver=_resolver),
        fetch_raw=make_sandboxed_fetch(scope, allow_private=args.lab, follow_redirects=False,
                                       headers=_auth_headers, runner=_runner, resolver=_resolver),
        capture=capture,
    )

    def _val_event(kind, payload):
        if kind == "validation":
            print(f"   {payload.get('title', '')}: {payload.get('result', '')}")
        elif kind == "screenshot" and payload.get("ok"):
            print(f"   📷 screenshot captured for {payload.get('title', '')}")

    n_confirmed = ValidationEngine().validate_all(blackboard, ctx, on_event=_val_event)
    print(f"   confirmed {n_confirmed} finding(s)")

    if args.report:
        write_report(blackboard, args.report, audit_intact=audit.verify())
        print(f"   report written to {args.report}")

    print("\n== summary ==")
    print(f"   candidate findings : {len(blackboard.candidate_findings())}")
    print(f"   reportable findings: {len(blackboard.reportable_findings())}")
    print(f"   evidence captured  : {len(blackboard.evidence)}")
    print(f"   audit entries      : {len(audit.entries())} (chain intact: {audit.verify()})")
    print(f"   conclusion         : {final.get('finish_summary', '')}")
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    from vajra.ui.app import run
    return run()


def cmd_eval(args: argparse.Namespace) -> int:
    """Score the validation layer against ground-truth scenarios (offline regression gate)."""
    from vajra.evals import run_suite

    card = run_suite()
    print("== Vajra validation evals ==")
    for line in card.summary_lines():
        print(line)

    ok = card.detection_rate >= args.min_detection and card.fp <= args.max_fp
    verdict = "PASS" if ok else "FAIL"
    print(f"\n  gate: detection>={args.min_detection:.0%}, false-positives<={args.max_fp} → {verdict}")
    return 0 if ok else 1


def cmd_mcp_serve(args: argparse.Namespace) -> int:
    """Run an Vajra MCP server over stdio (for Claude Desktop or the Vajra host)."""
    if args.server == "browser":
        from vajra.mcp_servers.browser.server import main
    else:
        from vajra.mcp_servers.web_tools.server import main
    main()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vajra", description="AI web-app pentest orchestrator")
    p.add_argument("--version", action="version", version=f"vajra {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("doctor", help="check environment and resolved tool choices")
    d.set_defaults(func=cmd_doctor)

    dm = sub.add_parser("demo", help="run the guarded pipeline against a target")
    dm.add_argument("--target", default="http://localhost:3000", help="target URL")
    dm.add_argument("--target-host", default="localhost", help="host pattern to put in scope")
    dm.add_argument("--lab", action="store_true", help="lab mode: allow private/loopback targets")
    dm.add_argument("--yolo", action="store_true", help="auto-approve (lab only)")
    dm.add_argument("--live", action="store_true", help="use real Docker instead of the stub runner")
    dm.set_defaults(func=cmd_demo)

    a = sub.add_parser("assess", help="run a real LLM-driven assessment against a target")
    a.add_argument("--target", required=True, help="target URL")
    a.add_argument("--target-host", required=True, help="host pattern to put in scope")
    a.add_argument("--model", default=None, help="LiteLLM model string (default: Claude)")
    a.add_argument("--lab", action="store_true", help="lab mode: allow private/loopback targets")
    a.add_argument("--yolo", action="store_true", help="auto-approve active tools (lab only)")
    a.add_argument("--stub-tools", action="store_true", help="use canned tool output (no Docker)")
    a.add_argument("--audit-log", default=None, help="path to write the hash-chained audit log")
    a.add_argument("--report", default=None, help="path to write the Markdown report")
    a.add_argument("--session-db", default=None, help="SQLite path for resumable session state")
    a.add_argument("--session-id", default="default", help="session/thread id (with --session-db)")
    a.add_argument("--auth-header", action="append", metavar="NAME:VALUE",
                   help="inject an auth header into every request (repeatable), "
                        "e.g. --auth-header 'Authorization: Bearer <token>'")
    a.add_argument("--no-screenshots", action="store_true",
                   help="disable headless-browser PoC screenshots")
    a.set_defaults(func=cmd_assess)

    u = sub.add_parser("ui", help="launch the desktop app (PySide6)")
    u.set_defaults(func=cmd_ui)

    m = sub.add_parser("mcp-serve", help="run an Vajra MCP tool server over stdio")
    m.add_argument("--server", choices=["web", "browser"], default="web",
                   help="which tool server to run (default: web)")
    m.set_defaults(func=cmd_mcp_serve)

    e = sub.add_parser("eval", help="score the validation layer against ground-truth scenarios")
    e.add_argument("--min-detection", type=float, default=1.0, help="minimum detection rate (0-1)")
    e.add_argument("--max-fp", type=int, default=0, help="maximum tolerated false positives")
    e.set_defaults(func=cmd_eval)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
