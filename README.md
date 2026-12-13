# Vajra — AI Web-Application Pentest Orchestrator

Vajra is a **human-in-the-loop, authorized-use** AI penetration-testing orchestrator for web
applications and APIs. An LLM plans and reasons; **deterministic, Docker-sandboxed tools** do the
actual work; and a human approves every risky action.

> ⚠️ **Authorized engagements only.** Vajra will not run any tool against a target until a signed
> engagement/authorization file naming that target as in-scope has been loaded. Using it against
> systems you do not own or lack written permission to test is illegal.

## Design principle

The LLM decides **what** to do; hardcoded code decides **how** and **whether**. Model output never
reaches a shell directly. Every action flows through:

```
LLM proposes → policy classifies risk → scope + SSRF validation (in code)
   → human approval → sandboxed tool (Docker) → deterministic parser → evidence → back to the LLM
```

## Documentation

- **[docs/USER-GUIDE.md](docs/USER-GUIDE.md)** — operator guide: scan modes, the 15 tools, setup, desktop app, CLI, safety, troubleshooting.
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — developer guide: package map, request lifecycle, how to add a tool/validator.
- **[docs/README.md](docs/README.md)** — documentation index. **[docs/vajra-field-guide.html](docs/vajra-field-guide.html)** — the reference as a shareable web page.

## Status

The web-app assessment loop is functional: recon → discovery (katana + ZAP AJAX spider) →
scan → injection → validation → report, driven either by the LLM or by the no-LLM Direct/Deep
scan modes. **149 unit tests passing.**

Key modules:
- `vajra.models` — Scope / Engagement / Finding / Evidence schemas
- `vajra.safety.scope` — in/out-of-scope target validation (code invariant)
- `vajra.safety.ssrf` — SSRF guard (private / loopback / link-local / cloud-metadata, DNS-rebind aware)
- `vajra.safety.policy` — risk → approval policy (passive auto-runs; active needs a human; lab YOLO)
- `vajra.safety.audit` — tamper-evident, hash-chained audit log
- `vajra.vault` — OS-keychain secret store + capability resolver with automatic community
  fallback (Burp Pro → ZAP, Nessus → nuclei, Metasploit Pro → Framework)
- `vajra.sandbox` — ephemeral, locked-down Docker executor (cap-drop, read-only rootfs, limits, timeout+kill)
- `vajra.tools` — tool registry (httpx, nuclei, **ZAP**) with risk metadata + deterministic parsers
- `vajra.tools.zap` — OWASP ZAP DAST: spider + active scan via the ZAP API → candidate findings
- `vajra.core.executor` — the guarded spine: registry → scope → SSRF → approval → sandbox → parse → sealed evidence
- `vajra.core.llm` — LiteLLM client (pluggable provider, tool-calling)
- `vajra.core.blackboard` — shared assessment state (evidence + findings)
- `vajra.core.auth` — authenticated scanning: static headers or a login flow → auth injected into
  every tool request and validation probe (never into the audit log)
- `vajra.core.engine` — the LangGraph agent loop (PLAN → ACT → OBSERVE) driving the executor
- `vajra.core.validation` — validation/PoC phase: reproduces candidates (reflected XSS, path traversal,
  SQLi, open-redirect, OOB SSRF) via sandboxed curl and promotes to CONFIRMED with evidence. Only ever
  promotes on positive proof — never auto-marks false positives
- `vajra.reporting` — Markdown / DOCX / PDF report writers (`write_report` picks format by extension)
- `vajra.evals` — offline regression suite scoring the validators (detection rate + false positives)
- `vajra.reporting` — Markdown report generator (confirmed findings + evidence hashes; candidates in an appendix)
- `vajra.core.browser` — headless-browser (Playwright) capture: screenshots + browser-verified XSS
- `vajra.mcp_servers.web_tools` — MCP server exposing the sandboxed, scope-enforced tools over stdio
- `vajra.mcp_servers.browser` — MCP server running the headless browser (`capture` tool) over stdio
- `vajra.mcp_client` — MCP host loader: drive any MCP tool server (`MCPToolHost`, `browser_host`, `mcp_capture`)
- `vajra.ui` — PySide6 desktop app: engagement form, streaming activity feed, approval cards, findings table, report export
- `vajra.__main__` — `vajra doctor`, `vajra demo`, `vajra assess`, and `vajra ui` CLI

## Try it now

```bash
python -m vajra doctor
python -m vajra demo --yolo --lab
```

`demo` uses a built-in stub tool runner so it works before Docker is up; pass `--live` to use real
containers once the Docker daemon is running.

### Real LLM-driven assessment

Set your key in the environment (never in source), start Docker, then:

```bash
python -m vajra assess --target http://localhost:3000 --target-host localhost --lab
```

Add `--stub-tools` to drive the full LLM loop with canned tool output (no Docker), or `--yolo` to
auto-approve active tools in a lab you own. The model defaults to Claude and is overridable with
`--model` or `VAJRA_MODEL`. Persist resumable state with `--session-db sessions.db`, and write a
report in any format with `--report out.pdf` (or `.docx` / `.md`).

**Authenticated scanning** — test past the login wall by injecting a session token/cookie into every
request and probe:

```bash
python -m vajra assess --target http://juiceshop:3000 --target-host juiceshop --lab \
  --auth-header "Authorization: Bearer <token>"
```

### OWASP ZAP (DAST)

ZAP is the default free DAST engine. Start a ZAP daemon and point Vajra at it:

```bash
docker run -u zap -p 8080:8080 zaproxy/zap-stable zap.sh -daemon -host 0.0.0.0 -port 8080 -config api.key=vajra -config api.addrs.addr.name=.* -config api.addrs.addr.regex=true
```

```bash
setx VAJRA_ZAP_URL "http://localhost:8080"
setx VAJRA_ZAP_KEY "vajra"
```

The agent can then call the `zap` tool to spider and active-scan the target; alerts become candidate
findings. If no ZAP daemon is reachable, the call fails cleanly and the agent adapts.

### Tools over MCP

Expose Vajra's sandboxed, scope-enforced tools to any MCP host (Claude Desktop, or the Vajra host):

```bash
VAJRA_INSCOPE=juiceshop VAJRA_LAB=1 python -m vajra mcp-serve
```

The server enforces scope + SSRF and sandboxes every run; the host applies human approval and parses
output. Drive it programmatically with `vajra.mcp_client.MCPToolHost`.

Run the **headless browser as an MCP server** (screenshots + browser-verified XSS):

```bash
VAJRA_INSCOPE=juiceshop VAJRA_LAB=1 python -m vajra mcp-serve --server browser
```

The validation pipeline can drive it over the wire:
`ValidationContext(capture=mcp_capture(browser_host(["juiceshop"], lab=True)))`. Confirmed findings
get a PoC screenshot embedded in the PDF/DOCX/Markdown report.

### Evals (regression gate)

Score the validators against ground-truth scenarios (offline, no LLM/Docker):

```bash
python -m vajra eval
```

Reports detection rate + false positives and exits non-zero if the gate fails — run it in CI so a
prompt/validator change can't silently regress detection or introduce false confirmations.

### Desktop app

```bash
python -m pip install -e ".[engine,ui,report]"
python -m vajra ui
```

The window has an engagement form (target, scope, provider/model, key, lab/YOLO/stub toggles), a
streaming activity feed, inline **approval cards** (Approve once / Approve session / Deny), a live
findings table, and **Export report**. Tick **Stub tools** to try the whole flow with no Docker and
no API key.

## Install (development)

```bash
python -m pip install -e ".[dev]"
```

Add extras as you build out each layer: `.[engine]`, `.[ui]`, `.[secrets]`, `.[report]`, `.[tools]`.

## Run the tests

```bash
python -m pytest -q
```

## Architecture at a glance

- **Thick client** (PySide6/Qt) = the brain + an MCP *host*: agent loop, safety, state, UI.
- **Tools** = MCP *servers* that execute inside ephemeral Docker containers.
- **DAST** defaults to OWASP ZAP (free); Burp Suite Pro is used via its REST/GraphQL API when a
  license key is configured.
- **LLM** is pluggable via LiteLLM (OpenAI / Anthropic / Gemini / Ollama / DeepSeek / Groq).
#   A i - t o o l - f o r - p t  
 #   A i - t o o l - f o r - p t  
 