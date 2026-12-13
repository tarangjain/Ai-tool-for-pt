# Vajra — Project Handoff

> Paste-in context for a fresh Claude Code session. Vajra is an **authorized-use,
> human-in-the-loop AI web-application penetration-testing orchestrator**. An LLM plans
> (PLAN→ACT→OBSERVE); deterministic, sandboxed code decides *how* and *whether* every
> action runs. **129 tests passing.** Phase 1 (a complete web-app assessor) is functionally done.

---

## 1. What it does (one paragraph)

An LLM proposes tool calls; a **guarded executor** enforces scope → SSRF → risk/approval →
Docker sandbox → deterministic parse → sealed, hash-chained evidence. Scanner hits are only
*candidates*; a **validation phase** reproduces them (reflected/DOM XSS, path traversal, SQLi,
open-redirect, OOB-SSRF) and only promotes to **CONFIRMED** on positive proof ("No Exploit, No
Report") — it never auto-marks false positives. Confirmed findings get **PoC screenshots** (the
XSS `alert()` rendered visibly + a Burp-style request/response image) and go into a Markdown / PDF
/ DOCX report. Tools are swappable **MCP servers**; sessions are resumable (SQLite); an **evals
harness** gates detection vs. false-positive rate.

Key principles: **safety-by-design** (guards are code invariants, not LLM guardrails), **evidence-driven**,
**reproducible**, **human-in-the-loop at every risky step**, **modular/extensible**.

---

## 2. Current status

| Area | State |
|---|---|
| Safety spine (models, scope, SSRF, policy, hash-chained audit, keychain vault, Docker sandbox) | ✅ |
| Tool registry + parsers (httpx, nuclei, ZAP) | ✅ |
| Guarded executor (`ToolExecutor`) | ✅ |
| Engine — LangGraph PLAN→ACT→OBSERVE loop + LiteLLM (pluggable provider) | ✅ |
| Validation phase (5 classes + browser-verified XSS) | ✅ |
| PoC screenshots: visible `alert()` overlay + Burp-style request/response | ✅ |
| Reporting — Markdown / PDF / DOCX (`write_report` picks by extension) | ✅ |
| PySide6 desktop app (form, streaming feed, approval cards, findings table, export) + offline demo | ✅ |
| MCP servers (web-tools + **browser**) + host loader; `mcp-serve` | ✅ |
| Authenticated scanning (`--auth-header` / login flow, injected into tools + probes) | ✅ |
| SQLite resumable sessions | ✅ |
| Evals harness (`vajra eval`, offline regression gate) | ✅ |
| **Remaining:** setup wizard + OS keychain (`vajra init`); hardening review | ⏳ |

---

## 3. Package map (`src/vajra/`)

```
__main__.py         CLI: doctor | demo | assess | ui | mcp-serve | eval
models/schemas.py   Pydantic: Scope, Engagement, ToolInvocation, Evidence, Finding, enums
safety/
  scope.py          is_in_scope() — exact/wildcard/CIDR; out-of-scope wins
  ssrf.py           evaluate_ssrf() — blocks private/loopback/link-local/metadata (lab mode relaxes)
  policy.py         ApprovalPolicy — risk→approval gating; yolo (lab only)
  audit.py          AuditLog — append-only, hash-chained, tamper-evident
vault/              SecretStore (keyring) + capability resolver (community/pro tool choice)
sandbox/docker_exec.py  run_sandboxed() — ephemeral --rm containers, drop caps, read-only rootfs,
                        tmpfs, mem/cpu/pids limits, timeout+kill; build_docker_command; injectable runner
tools/
  registry.py       ToolSpec + TOOLS (httpx, nuclei, zap). Docker one-shot OR service `run`.
                    Has .volumes (persistent -v mounts) and _header_args (auth -H injection).
  parsers.py        parse_httpx / parse_nuclei (deterministic stdout -> dicts)
  zap.py            ZapScanner (spider+active scan via ZAP API), run_zap, parse_zap_stdout
core/
  llm.py            LLMClient (LiteLLM; injectable completion_fn), build_tool_schemas, ToolCall
  blackboard.py     Blackboard — shared evidence + findings; reportable_findings()
  engine.py         Engine — LangGraph StateGraph loop; sqlite_checkpointer(path)
  executor.py       ToolExecutor — THE guarded spine (see §1). auth= injects headers into exec only.
  validation.py     Validators, ValidationEngine, ValidationContext, make_sandboxed_fetch (curl in a box)
  browser.py        capture_with_playwright (alert overlay + Burp exchange), make_capture, ShotResult
  auth.py           AuthContext, login() (sandboxed curl), auth_from_headers
reporting/
  model.py          ReportData/collect (shared by all writers)
  generator.py      render_markdown (embeds screenshots as data-URIs)
  docx_writer.py    render_docx (python-docx)   pdf_writer.py  render_pdf (reportlab)
  __init__.py       write_report(bb, path) — dispatch by .md/.docx/.pdf
mcp_servers/
  common.py         load_scope()/auth_headers_from_env() from VAJRA_* env
  web_tools/server.py  MCP tools: run_tool, list_available_tools (scope+SSRF enforced, sandboxed)
  browser/server.py    MCP tool: capture (Playwright behind MCP)
mcp_client/host.py  MCPToolHost, MCPToolSession, browser_host(), mcp_capture() -> CaptureFn
ui/                 app.py (launch), main_window.py, worker.py (engine on a QThread; approval bridge)
evals/              scenarios.py (ground-truth fixtures + FP traps), harness.py (Scorecard)
```

---

## 4. How to run

Install (Windows, Python 3.14; `pythonpath=src` is set in `pyproject.toml`):
```bash
python -m pip install -e ".[engine,ui,report,secrets]"
python -m pip install reportlab            # (report extra should also list this)
python -m playwright install chromium      # for PoC screenshots
```

```bash
python -m vajra doctor                     # environment / tool resolution check
python -m vajra demo --yolo --lab          # offline pipeline demo (stub tools)
python -m vajra eval                       # validation regression gate (offline; exits non-zero on fail)
python -m vajra ui                          # desktop app (tick "Demo (offline)" for a zero-setup run)
python -m vajra mcp-serve --server web      # tools over MCP  (also: --server browser)
```

Real assessment:
```bash
# Anthropic (needs credits):
python -m vajra assess --model anthropic/claude-sonnet-4-5 \
  --target http://juiceshop:3000 --target-host juiceshop --lab --yolo --report run.pdf
# Free local model (no key):
python -m vajra assess --model ollama/qwen2.5vl:7b \
  --target http://juiceshop:3000 --target-host juiceshop --lab --yolo --report run.pdf
```
Flags: `--auth-header "Authorization: Bearer …"` (authenticated scan), `--session-db f.db`
(resumable), `--no-screenshots`, `--report out.{md,pdf,docx}`.

Tests: `python -m pytest` (set `QT_QPA_PLATFORM=offscreen` for the UI tests).

---

## 5. Environment on this machine (as last verified)

- **OS/Python:** Windows 11, CPython 3.14 (packages under `AppData\Local\Python\pythoncore-3.14-64`).
- **Docker Desktop** running. Custom network **`vajra-net`** (matches `SandboxLimits.network`).
  - `juiceshop` container (bkimminich/juice-shop) on vajra-net, published `-p 3000:3000`.
    ⚠️ **Crashes intermittently (exit 139)** — recover with `docker start juiceshop`.
  - `vajrazap` — ZAP daemon on vajra-net, `:8080`, api key `vajra`.
  - Volume **`vajra-nuclei-home`** holds nuclei's ~4200 templates (see gotcha below).
  - Images pulled: `projectdiscovery/httpx`, `projectdiscovery/nuclei`, `curlimages/curl`, `zaproxy/zap-stable`.
- **Ollama** installed with model **`qwen2.5vl:7b`** → free local LLM (`ollama/qwen2.5vl:7b`). Tool-calling
  works but the 7B model is inconsistent (sometimes emits a tool call as plain text).
- **Anthropic API key:** the one pasted in chat is **valid but the account has NO CREDITS** (billing).
  It's exposed in the transcript — **rotate it**. `assess` skips the key requirement for `ollama/`/`lm_studio/`.

---

## 6. Gotchas / hard-won knowledge

1. **Container ↔ host networking (Docker Desktop / Windows).** Tool containers reach the lab app by
   **container name** on vajra-net (`http://juiceshop:3000`); the **host-side** browser (Playwright) and
   Ollama reach it via **`http://localhost:3000`**. `host.docker.internal` is **not** routable from the
   Windows host here. Consequence: a single target string can't serve both container-tools and the
   host-browser. (Open enhancement: a browser host-rewrite so PoC screenshots work on `juiceshop:3000`
   findings by mapping to `localhost:3000`.)
2. **nuclei templates + read-only rootfs.** nuclei installs ~4200 templates into `/root`; the sandbox's
   `--read-only` rootfs blocks that → **0 findings**. Fixed via `ToolSpec.volumes=("vajra-nuclei-home:/root",)`.
   Pre-populate once: `docker run --rm -v vajra-nuclei-home:/root projectdiscovery/nuclei:latest -update-templates`.
3. **SSRF + lab container names.** A hostname that doesn't resolve on the host (a container name) is
   permitted **only in lab mode** (`allow_private_ranges`) — scope still has to allow it.
4. **Auth secrecy.** Auth headers are merged into the *executed* request only, never into the audited
   `ToolInvocation.arguments`, so tokens don't hit the audit log.
5. **Headless dialogs.** Native `alert()` boxes aren't in page screenshots — Vajra injects an overlay so
   `alert()/confirm()/prompt()` render visibly and are recorded (`ShotResult.alerts`).
6. **Validators only promote.** Failed/inconclusive validation leaves a finding a CANDIDATE (kept out of
   the report); nothing is auto-marked false-positive.
7. **Warning noise:** langchain-core emits a pydantic-v1 warning on Python 3.14 — suppressed in
   `vajra/__init__.py`.

---

## 7. Remaining work

- **#16 Setup wizard + keychain** — `vajra init` stores provider/model/api-key in the OS keychain and ZAP
  config; UI/CLI read from it. Removes the API-key-in-env friction. No secrets in source.
- **#17 Hardening review** — correctness/edge-case pass over guards, executor, engine, validation.
- **Enhancements discussed:** browser host-rewrite (screenshots on container-named targets); robust handling
  of small-model malformed tool output; ZAP authenticated scanning (replacer rules); more validators
  (CSRF, IDOR, SSTI); an **Intelligence/playbook layer** (agent learns from past runs) + template
  auto-update — both gated by the evals harness. (Deliberately NOT doing agent self-modifying code.)

---

## 8. Persistent memory

A running project memory lives at
`~/.claude/projects/C--Users-KRISHNA-sINGH-OneDrive-Desktop-Ai-tool/memory/vajra-project.md`
(auto-loaded each session). This HANDOFF.md is the shareable snapshot; the memory file is the live index.

---

## 9. Build journey (decisions log)

1. Chose a **thick client + MCP** architecture: the client is the brain/host (agent loop, safety, UI,
   state); tools are sandboxed MCP servers. LLM decides *what*; code decides *how/whether*.
2. Built the safety spine first (guards as code invariants), then the executor, then the LangGraph+LiteLLM
   engine, then validation, reporting, and the PySide6 UI.
3. Added ZAP as a **service-based** tool (daemon+API) alongside the Docker one-shot tools.
4. Validation only promotes on proof; added browser-verified XSS (Playwright) with visible-alert + Burp
   request/response screenshots embedded as evidence.
5. Exposed tools **and the browser** as MCP servers; added a host bridge so validation can drive the
   browser over the wire.
6. Added authenticated scanning, SQLite sessions, an evals gate, and PDF/DOCX reports.
7. Real-run findings: local Ollama drives the loop for free (Anthropic blocked by billing); fixed the
   nuclei-templates-under-read-only-rootfs bug; real Juice Shop scan then produced real findings.
