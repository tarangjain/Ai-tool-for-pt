# Vajra — Continuation Handoff

> Paste this file into a fresh AI-assistant session on the new machine to continue development.
> It captures the project state, everything done in the last working session, how to stand the
> environment back up, the known gotchas, and the prioritized next work.

**Vajra** is an authorized-use, human-in-the-loop AI web-application penetration-testing
orchestrator. An LLM (or a fixed pipeline) *proposes* actions; deterministic, Docker-sandboxed code
decides *how* and *whether* every action runs. Model output never reaches a shell directly.

---

## 1. Current state (works today)

- **15 tools** in the registry: httpx, nuclei, zap, **burp**, nmap, subfinder, katana, whatweb,
  wafw00f, nikto, sqlmap, dalfox, wpscan, testssl, gobuster. Each is Dockerized (or API-based for
  zap/burp) with a deterministic parser + risk level.
- **Three scan modes**: AI-driven (`assess`, needs LLM+Docker); **Direct scan** (fixed pipeline, no
  key); **Deep scan** (Direct + katana/ZAP-AJAX discovery + sqlmap/dalfox, no key). Direct/Deep live
  in `src/vajra/ui/worker.py` (`_run_direct`, `_deep_scan`).
- **ZAP AJAX-spider auto-discovery**: browser-renders SPAs to find hidden API endpoints katana
  can't. `src/vajra/tools/zap.py` — `discover_urls`, `ensure_daemon`, `zap_reachable`. Proven: from
  base URL `http://juiceshop:3000`, it auto-found `/rest/products/search?q=` → sqlmap → a **CONFIRMED
  HIGH SQL injection (CWE-89)** with sealed evidence, fully automatic.
- **Desktop app** (PySide6): sidebar shell (Dashboard / New Assessment / Activity / Findings /
  Reports / Settings), live tool-status banner, approval cards, findings table, report export,
  light/dark, Burp+ZAP settings (stored in OS keychain).
- **Reports**: Markdown / PDF / DOCX. **Validation** reproduces candidates before reporting
  ("No Exploit, No Report").
- **149 unit tests passing** (`QT_QPA_PLATFORM=offscreen python -m pytest`).
- **Packaged**: `python -m PyInstaller packaging/Vajra.spec` → `dist/Vajra/Vajra.exe` (onedir).
- **Docs**: `docs/USER-GUIDE.md`, `docs/ARCHITECTURE.md`, `docs/README.md`,
  `docs/vajra-field-guide.html` (also an Artifact), `docs/Vajra-Documentation.docx`,
  `docs/Vajra-Management-Deck.pptx` (14 slides).

---

## 2. What the last session did (chronological)

1. **Stood up the environment** (was empty) and got the suite green.
2. **Renamed the whole project `aegis` → `vajra`** — package dir, imports, CLI, `VAJRA_*` env vars,
   assets, docs, PyInstaller spec.
3. **Redesigned the UI** into a modern sidebar app shell (was a single scrolling form); added an
   app icon (`src/vajra/ui/assets/vajra.{png,ico}`), light/dark themes (`ui/theme.py`).
4. **Added 12 tools + Burp** to the registry with parsers + tests (`tests/unit/test_new_tools.py`).
5. **Fixed Docker/Long-Path/litellm environment issues** (see gotchas) and got Docker working; pulled
   all 14 tool images + nuclei templates.
6. **Built Direct scan** (no-LLM fixed pipeline) and **Deep scan** (crawl + inject) UI modes.
7. **Built ZAP AJAX-spider auto-discovery** + auto-start of a local ZAP daemon; wired into Deep scan.
8. **Improved the SQLi validator** to inject into the *existing* parameter (so real injections now
   promote CANDIDATE → CONFIRMED) — `src/vajra/core/validation.py`, `SQLiValidator`.
9. **Added a live tool-status banner** to the Activity page; broadened nuclei tag coverage.
10. **Wrote the documentation set** (guide/architecture/web/word) and a **14-slide management deck**.

---

## 3. Standing the environment back up (new machine)

Assumes Windows + Docker Desktop. Adjust for Linux/Mac (paths, Long Path is Windows-only).

```bash
# 1) Python 3.11+ (3.13 fine). Install deps:
python -m pip install pydantic litellm PySide6 langgraph langgraph-checkpoint-sqlite \
  langchain-core mcp sqlmodel keyring jinja2 python-docx httpx zaproxy playwright \
  reportlab pyinstaller pytest pytest-asyncio pytest-timeout
#    Windows: enable Long Path support first (admin) or PySide6/litellm installs fail:
#    reg add "HKLM\SYSTEM\CurrentControlSet\Control\FileSystem" /v LongPathsEnabled /t REG_DWORD /d 1 /f

# 2) Verify:
$env:QT_QPA_PLATFORM='offscreen'; python -m pytest -q        # expect 149 passed
python -m vajra doctor

# 3) Docker (for live runs): network + images + nuclei templates
docker network create vajra-net
docker pull projectdiscovery/httpx projectdiscovery/nuclei projectdiscovery/subfinder \
  projectdiscovery/katana instrumentisto/nmap secsi/whatweb secsi/wafw00f alpine/nikto \
  secsi/sqlmap hahwul/dalfox wpscanteam/wpscan drwetter/testssl.sh ghcr.io/oj/gobuster curlimages/curl
docker run --rm -v vajra-nuclei-home:/root projectdiscovery/nuclei -update-templates

# 4) ZAP daemon (for Deep-scan AJAX discovery):
docker run -d --name vajrazap --network vajra-net -p 8090:8080 zaproxy/zap-stable \
  zap.sh -daemon -host 0.0.0.0 -port 8080 -config api.key=vajra \
  -config api.addrs.addr.name='.*' -config api.addrs.addr.regex=true
#    Then in the app Settings, set ZAP URL http://localhost:8090, key vajra (or it auto-starts).

# 5) A safe lab target:
docker run -d --name juiceshop --network vajra-net -p 3000:3000 bkimminich/juice-shop

# 6) Build the app (optional):
python -m PyInstaller packaging/Vajra.spec --noconfirm
```

Run it: `python -m vajra ui` (or `dist/Vajra/Vajra.exe`). Deep-scan the lab: Target
`http://juiceshop:3000`, Scope `juiceshop`, tick **Deep scan + Lab + YOLO**.

---

## 4. Gotchas / hard-won knowledge

- **Container networking:** tool containers reach a lab app by its **container name** on `vajra-net`
  (`http://juiceshop:3000`), NOT `localhost` (that's the container itself). The host browser reaches
  it at `localhost:3000`. Scope host must match the target host.
- **Juice Shop crashes (exit 139)** under scan load — `docker start juiceshop` to recover. The CLI
  helper scripts auto-restart it; the UI does not.
- **ZAP is slow + memory-hungry:** ~1–2 min first boot, can exit 255 under memory pressure. Its API
  is served on the proxy port — a plain HTTP GET returns 502; use the `zapv2` client (that's what
  `zap_reachable` does). If "ZAP discovered 0 URLs", recreate `vajrazap` and wait ~30s.
- **litellm broken-install:** a half-written install (no `__init__.py`, no RECORD) makes
  `import litellm` an empty namespace → `litellm.completion` AttributeError in AI mode. Fix: delete
  `site-packages/litellm` + `litellm-*.dist-info`, reinstall. Direct/Deep scan don't use litellm.
- **Windows Long Path** must be enabled or PySide6/litellm fail to install (>260-char paths).
- **PyInstaller:** a running `Vajra.exe` locks `dist/Vajra` — close it before rebuilding. `mcp`
  isn't fully bundled (needs `typer`) — the exe's MCP-server mode is limited; UI/scan/reports fine.
- **Automated scanners can't find business-logic flaws** (IDOR, broken access control, JWT) — that's
  expected, not a bug; those need authenticated/AI/manual testing.

---

## 5. Prioritized next work (upgrades)

1. **Authenticated scanning in the UI** — biggest depth unlock. Plumbing exists
   (`core/auth.py`, `--auth-header`); surface it in New Assessment + thread into Direct/Deep.
2. **Browser-verified XSS in Direct/Deep** — `BrowserXSSValidator` + `core/browser.py` exist but
   aren't wired into the no-LLM `ValidationContext` (needs a host-reachable URL; mind the
   container-name vs localhost split).
3. **Auto-restart the lab / target liveness** in the UI deep scan (CLI already does this).
4. **Bundle `typer`** so the packaged app's `mcp-serve` works; general PyInstaller hardening.
5. **More tools** from the architecture diagram (masscan needs NET_RAW — currently excluded), and
   broader nuclei coverage for capable targets.
6. **`vajra init` setup wizard** (#16) + hardening review (#17) from the original HANDOFF.
7. **Scheduling / CI integration**; POST-body injection coverage in deep scan.

---

## 6. Map (where things live)

```
src/vajra/  core/{executor,engine,llm,blackboard,validation,browser,auth}.py
            safety/{scope,ssrf,policy,audit}.py   sandbox/docker_exec.py
            tools/{registry,parsers,zap,burp}.py  vault/{store,capability}.py
            reporting/*  mcp_servers/*  mcp_client/*  ui/{app,main_window,worker,theme}.py
tests/unit/*   packaging/{Vajra.spec,vajra_gui.py}   docs/*
CLAUDE.md · HANDOFF.md · README.md · CONTINUATION-HANDOFF.md (this file)
```

Design rules (non-negotiable): LLM only proposes; every tool sandboxed; No Exploit No Report;
secrets never in source/logs/prompts. Add features with tests; keep the suite green.
