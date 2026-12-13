# Vajra — User & Reference Guide

**Vajra** is an authorized-use, human-in-the-loop **AI web-application penetration-testing
orchestrator**. An LLM (or a fixed pipeline) *proposes* what to do; deterministic, Docker-sandboxed
code decides *how* and *whether* every action runs. Model output never reaches a shell directly.

> ⚠️ **Authorized use only.** Vajra refuses to touch any target that isn't explicitly in scope. Only
> test systems you own or have written permission to assess.

---

## 1. Core principle

```
LLM/script proposes → policy classifies risk → scope + SSRF validation (in code)
   → human approval → sandboxed tool (Docker) → deterministic parser → sealed evidence → repeat
```

Two invariants make this safe:
- **The LLM only proposes.** `core/executor.py` (the guarded spine) enforces every gate.
- **"No Exploit, No Report."** A scanner hit is only a *candidate*. It becomes a *confirmed* finding
  only when Vajra independently **reproduces** it with evidence. It never auto-marks false positives.

---

## 2. The guarded execution spine

Every single tool call passes through these gates, and each step is written to a tamper-evident,
hash-chained audit log:

| Step | What it does | Code |
|---|---|---|
| 1. Registry lookup | Only registered tools exist — the LLM can't invent commands | `tools/registry.py` |
| 2. Scope check | Target host must be explicitly in scope (deny by default) | `safety/scope.py` |
| 3. SSRF guard | Blocks private/loopback/link-local/cloud-metadata IPs (lab mode relaxes private) | `safety/ssrf.py` |
| 4. Approval gate | Passive tools auto-run; active tools need a human OK (unless YOLO) | `safety/policy.py` |
| 5. Docker sandbox | Throwaway container: `--rm`, drop all caps, read-only rootfs, capped CPU/mem/PIDs, timeout+kill | `sandbox/docker_exec.py` |
| 6. Deterministic parse | Tool stdout → normalized findings (code parses, not the LLM) | `tools/parsers.py` |
| 7. Sealed evidence | Hash-chained, tamper-evident audit entry | `safety/audit.py` |

---

## 3. The assessment flow (phases)

```
RECON       httpx, whatweb, wafw00f, nmap, subfinder      → fingerprint + attack surface
   ↓
DISCOVERY   katana crawl + ZAP AJAX spider (browser)       → find endpoints, incl. SPA APIs
   ↓
SCAN        nuclei, nikto, zap / burp                      → candidate findings
   ↓
EXPLOIT     sqlmap, dalfox, wpscan (on discovered params)  → injection candidates
   ↓
VALIDATE    independent reproduction ("No Exploit,         → CANDIDATE → CONFIRMED
            No Report") — promotes only on real proof
   ↓
REPORT      Markdown / PDF / DOCX                          → confirmed findings + evidence;
                                                             candidates in an appendix
```

**Why discovery matters:** single-page apps (React/Angular) build their API calls in JavaScript at
runtime, so plain crawlers see nothing. ZAP's **AJAX spider** renders the app in a real browser and
captures the hidden API endpoints (e.g. `/rest/products/search?q=`), which are then inject-tested.

---

## 4. Scan modes

| Mode | Who chooses the tools | Requires | Where |
|---|---|---|---|
| **AI-driven** (`assess`) | The LLM plans PLAN→ACT→OBSERVE per target | API key or local Ollama + Docker | CLI / UI (unchecked boxes) |
| **Direct scan** | Fixed pipeline: httpx → whatweb → nuclei → nikto → validate | Docker only, **no key** | UI checkbox |
| **Deep scan** | Direct **+** discovery (katana + ZAP AJAX) → sqlmap/dalfox each endpoint → validate | Docker (+ ZAP daemon), **no key** | UI checkbox (implies Direct) |

---

## 5. The 15 integrated tools

Each runs Dockerized (or via API for the DAST engines), with a deterministic parser and a risk level.

| Phase | Tools |
|---|---|
| Recon | `nmap`, `subfinder`, `katana` |
| Fingerprint (passive) | `httpx`, `whatweb`, `wafw00f` |
| Vulnerability scan | `nuclei`, `nikto`, `zap`, `burp` |
| Targeted / active | `sqlmap` (SQLi), `dalfox` (XSS), `wpscan` (WordPress), `testssl` (TLS), `gobuster` (dir brute) |

`zap` (free) and `burp` (licensed) are **service-based** — they drive a running ZAP daemon or Burp
REST API rather than a one-shot container. All others are pulled container images.

---

## 6. Installation & setup (Windows)

```bash
# 1) Python deps (into your Python; enable Windows Long Path support first if PySide6/litellm fail)
python -m pip install pydantic pytest pytest-asyncio pytest-timeout langgraph \
  langgraph-checkpoint-sqlite langchain-core mcp sqlmodel keyring jinja2 python-docx \
  httpx zaproxy playwright reportlab PySide6 litellm

# 2) Docker Desktop (needs WSL2 backend) — required only for live tool runs
#    Create the assessment network:
docker network create vajra-net

# 3) Pull the tool images (once)
docker pull projectdiscovery/httpx projectdiscovery/nuclei projectdiscovery/subfinder \
  projectdiscovery/katana instrumentisto/nmap secsi/whatweb secsi/wafw00f alpine/nikto \
  secsi/sqlmap hahwul/dalfox wpscanteam/wpscan drwetter/testssl.sh ghcr.io/oj/gobuster \
  curlimages/curl
docker run --rm -v vajra-nuclei-home:/root projectdiscovery/nuclei -update-templates

# 4) (Deep scan) a ZAP daemon for AJAX-spider discovery
docker run -d --name vajrazap --network vajra-net -p 8090:8080 zaproxy/zap-stable \
  zap.sh -daemon -host 0.0.0.0 -port 8080 -config api.key=vajra \
  -config api.addrs.addr.name='.*' -config api.addrs.addr.regex=true
```

Run tests: `python -m pytest` (set `QT_QPA_PLATFORM=offscreen` for the UI tests).

---

## 7. Using the desktop app

Launch: the packaged `dist/Vajra/Vajra.exe`, or `python -m vajra ui`.

**New Assessment**
1. **Target URL** — the URL to test (for container tools, address a lab by its container name, e.g.
   `http://juiceshop:3000`, **not** `localhost`).
2. **Scope host** — the hostname that must be in scope; it must match the target's host.
3. Tick a mode:
   - **Direct scan (no LLM)** — real tools, no API key.
   - **Deep scan (crawl + inject)** — Direct + endpoint discovery + sqlmap/dalfox (implies Direct).
4. **Lab mode** — allow private/loopback targets (needed for local labs / container names).
5. **YOLO** — auto-approve active tools; otherwise each pops an **approval card** in Activity.
6. **Start** → the **Activity** tab streams live status (which tool is running), **Findings** fills up,
   and you **Export report** from the Reports tab.

**Settings** — Burp Suite (API URL + key) and OWASP ZAP (API URL + key) integrations; both are stored
in the OS keychain and loaded automatically. Dark-mode toggle.

---

## 8. Using the CLI

```bash
python -m vajra doctor                 # environment + resolved tool check
python -m vajra demo --yolo --lab      # offline scripted pipeline (stub tools, no Docker/key)
python -m vajra eval                   # validator regression gate (offline)
python -m vajra ui                     # launch the desktop app
python -m vajra mcp-serve --server web # expose sandboxed tools over MCP (also: --server browser)

# Real LLM-driven assessment (needs Docker + a key or local Ollama):
python -m vajra assess --target http://juiceshop:3000 --target-host juiceshop --lab --yolo \
  --report run.pdf
# Free local model (no key):  --model ollama/<name>
# Authenticated scan:         --auth-header "Authorization: Bearer <token>"
# Resumable session:          --session-db sessions.db
```

---

## 9. Safety model

- **Scope is deny-by-default.** A host not listed in scope is refused, always.
- **SSRF guard** blocks internal ranges and cloud-metadata endpoints even when a target is lexically
  in scope; lab mode relaxes private ranges (but never metadata endpoints).
- **Human-in-the-loop** at every active step, unless YOLO is set for a lab you own.
- **Sandbox:** every tool is an ephemeral container with no host access.
- **Secrets** (API keys, auth tokens) never enter source, the audit log, or model prompts.
- **No Exploit, No Report:** only reproduced, evidence-backed findings are reportable.

---

## 10. Troubleshooting

| Symptom | Cause & fix |
|---|---|
| `scope: host does not match any in-scope pattern` | Scope host ≠ target host. Set **Scope host** to the target's hostname; they must match. |
| Scan finds nothing against a lab | Tool containers can't reach `localhost` — address the lab by its **container name** on `vajra-net` (e.g. `http://juiceshop:3000`) and tick **Lab mode**. |
| `ZAP discovered 0 URLs` | ZAP wasn't ready. It boots slowly (~1–2 min) and is memory-hungry (can exit 255). Recreate: `docker rm -f vajrazap` then start it fresh and wait ~30s. |
| Lab returns empty mid-scan | Juice Shop crashes under load (exit 139): `docker start juiceshop`. |
| `module 'litellm' has no attribute 'completion'` | A half-installed litellm. Delete `site-packages/litellm` + `litellm-*.dist-info`, then `pip install litellm`. (Direct/Deep scan don't use litellm.) |
| `docker daemon: NOT reachable` | Start Docker Desktop. Not needed for `demo`/tests/UI — only for live tool runs. |

---

## 11. Limitations (what automated scanning can and can't find)

Vajra excels at **injection, misconfiguration, exposed files/services, known CVEs, and TLS issues** —
anything a tool can detect and reproduce. It will **not** automatically find **business-logic flaws**
(broken access control, IDOR, JWT forgery, privilege escalation) — no automated scanner does; those
require human/AI reasoning. The highest-value ways to go deeper:

- **Authenticated scanning** — test behind the login (`--auth-header` / injected auth).
- **AI-driven mode** — the LLM reasons about application logic (needs a key or local Ollama).
- **Manual review** — the human-in-the-loop is the point.
