# Vajra — Architecture & Developer Guide

How Vajra is put together, and how to extend it. For usage see [USER-GUIDE.md](USER-GUIDE.md).

---

## 1. Shape of the codebase

`src/` layout; `pyproject.toml` sets `pythonpath=src`, so run everything as `python -m vajra …`.

```
src/vajra/
  __main__.py          CLI: doctor | demo | assess | ui | mcp-serve | eval
  models/schemas.py    Pydantic: Scope, Engagement, ToolInvocation, Evidence, Finding, enums
  safety/
    scope.py           is_in_scope() — exact/wildcard/CIDR; out-of-scope wins
    ssrf.py            evaluate_ssrf() — blocks private/loopback/link-local/metadata
    policy.py          ApprovalPolicy — risk → approval gating; yolo (lab only)
    audit.py           AuditLog — append-only, hash-chained, tamper-evident
  vault/               SecretStore (OS keychain) + capability resolver (pro/community tool choice)
  sandbox/docker_exec.py  run_sandboxed() — ephemeral --rm containers, drop caps, read-only
                          rootfs, mem/cpu/pids limits, timeout+kill; injectable runner
  tools/
    registry.py        ToolSpec + TOOLS — the 15 tools; build_args + parse per tool
    parsers.py         deterministic stdout -> normalized dicts (one per tool)
    zap.py             ZAP client: run_zap, discover_urls (spider+AJAX), ensure_daemon
    burp.py            Burp REST client: run_burp, parse_burp_issues
  core/
    executor.py        THE guarded spine (scope → SSRF → approval → sandbox → parse → evidence)
    engine.py          LangGraph PLAN→ACT→OBSERVE loop; sqlite_checkpointer
    llm.py             LLMClient (LiteLLM; injectable completion_fn), build_tool_schemas
    blackboard.py      shared assessment state (evidence + findings)
    validation.py      Validators, ValidationEngine, ValidationContext, make_sandboxed_fetch
    browser.py         Playwright capture (screenshots + browser-verified XSS)
    auth.py            AuthContext, login(), auth_from_headers
  reporting/           model + markdown / docx / pdf writers; write_report() dispatches by ext
  mcp_servers/         web_tools + browser MCP servers (expose tools over stdio)
  mcp_client/          MCP host loader
  ui/                  PySide6 app: app.py, main_window.py, worker.py, theme.py, assets/
  evals/               ground-truth scenarios + scorecard (offline regression gate)
tests/unit/            pytest; injectable seams keep most tests offline (no LLM/Docker/net)
packaging/             Vajra.spec + vajra_gui.py (PyInstaller onedir build)
```

---

## 2. The request lifecycle

Everything a tool does flows through `core/executor.py::ToolExecutor.run()`:

```
run(tool_name, target, options)
  → get_tool(tool_name)                 # KeyError → reject "unknown tool"
  → is_in_scope(target, scope)          # reject if not allowed
  → evaluate_ssrf(target, allow_private) # reject internal/metadata
  → policy.requires_approval(risk)?     # → approval_fn(inv) → reject if denied
  → spec.run(...) OR run_sandboxed(spec.image, spec.build_args(...))
  → spec.parse(stdout)                  # → parsed dict
  → Evidence(...).seal()                # hash-sealed
  → ExecutionOutcome(parsed, candidate_findings = parsed.get("findings", []))
```

Every branch appends to the `AuditLog`. `candidate_findings` are lifted into the `Blackboard`
as `Finding(status=CANDIDATE)`; the `ValidationEngine` later promotes them to `CONFIRMED`.

**Injectable seams** (why it's testable offline): `runner` (subprocess), `resolver` (DNS),
`approval_fn` (human), `completion_fn` (LLM), and each tool's `run`/client are all injectable, so
unit tests drive the whole flow with fakes and no Docker/LLM/network.

---

## 3. Adding a new tool

A tool is one `ToolSpec` in `tools/registry.py` plus one parser in `tools/parsers.py`.

```python
# tools/parsers.py — deterministic stdout -> dict. Return {"findings": [...]} to create
# candidate findings; return your own keys (e.g. {"hosts": [...]}) for recon output.
def parse_mytool(stdout: str) -> dict[str, Any]:
    findings = [...]  # each: {title, severity, target?, description, cwe?}
    return {"tool": "mytool", "count": len(findings), "findings": findings}

# tools/registry.py
def _mytool_args(target: str, options: dict[str, Any]) -> list[str]:
    return ["-u", target, "--json"]          # the container's CLI args

TOOLS["mytool"] = ToolSpec(
    name="mytool",
    image="org/mytool:latest",               # a pullable Docker image
    risk=RiskLevel.MEDIUM,                    # SAFE/LOW auto-run; MEDIUM/HIGH need approval
    passive=False,
    description="What it does (shown to the LLM via build_tool_schemas).",
    build_args=_mytool_args,
    parse=parsers.parse_mytool,
    options_schema={"depth": "int — crawl depth"},   # advertised options
)
```

Then `docker pull org/mytool:latest`, and add a parser test in `tests/unit/test_new_tools.py`.
The tool is now available to the AI-driven agent automatically (schemas are built from the
registry) and can be wired into the Direct/Deep pipelines in `ui/worker.py`.

**Service-based tools** (like ZAP/Burp): set `run=` instead of `image`/`build_args` — a callable
`run(target, options, limits) -> SandboxResult`. See `tools/zap.py`.

Finding shape:

| key | meaning |
|---|---|
| `title` | short label |
| `severity` | `critical` / `high` / `medium` / `low` / `info` |
| `target` | URL (optional; falls back to the call target) |
| `description` | detail |
| `cwe` | e.g. `CWE-89` (optional) — drives validator selection |

---

## 4. Adding a validator

Validators reproduce candidates before they're reportable. Subclass `Validator` in
`core/validation.py`:

```python
class MyValidator(Validator):
    name = "my-check"
    def applies(self, finding):        # gate on cwe / title
        return finding.cwe == "CWE-000"
    def validate(self, finding, ctx):  # use ctx.fetch (sandboxed curl), ctx.capture (browser)
        resp = ctx.fetch(some_probe_url)
        if proof(resp):
            return ValidationOutcome(confirmed=True, reason="...",
                                     reproduction="GET ...", evidence=self._evidence(...))
        return ValidationOutcome(False, "no proof")
```

Add it to `DEFAULT_VALIDATORS`. **Golden rule:** only ever *promote* on positive proof — never
auto-mark a false positive. A failed/inconclusive check leaves the finding a CANDIDATE.

---

## 5. Reporting & the UI

- **Reports** — `reporting/write_report(blackboard, path)` dispatches by extension
  (`.md` / `.pdf` / `.docx`). Add a format by adding a writer + extension case.
- **UI** — `ui/worker.py` runs the engine on a `QThread` and emits events
  (`tool_proposed`, `tool_result`, `finding`, `validation`, `phase`, `info`, `finish`) that
  `ui/main_window.py` renders into the Activity feed, live status banner, and Findings table.
  The no-LLM `_run_direct` / `_deep_scan` paths live here.

---

## 6. Testing & conventions

- `python -m pytest` — **set `QT_QPA_PLATFORM=offscreen`** for the PySide6 UI tests.
- Add features with tests; keep the suite green. Prefer injecting fakes over touching Docker/LLM/net.
- Guards are non-negotiable: model output never reaches a shell; every tool runs sandboxed;
  secrets never enter source, the audit log, or prompts; "No Exploit, No Report".

---

## 7. Packaging

```bash
python -m PyInstaller packaging/Vajra.spec --noconfirm   # → dist/Vajra/Vajra.exe (onedir)
```

A running `Vajra.exe` locks `dist/Vajra` — close it before rebuilding. `litellm` is bundled for
the AI-driven mode; the assets (icon/logo) ship under `_internal/vajra/ui/assets`.
