# CLAUDE.md — Vajra

**Vajra** is an authorized-use, human-in-the-loop **AI web-application pentest orchestrator**. An LLM
plans (PLAN→ACT→OBSERVE); deterministic, sandboxed code decides *how* and *whether* every action runs.
This is defensive/authorized security tooling — safety guards are first-class.

📄 **Read [HANDOFF.md](HANDOFF.md) first** — it has the full project state, architecture, package map,
gotchas, and remaining work. This file is just the quick orientation.

## Conventions
- Python 3.14, `src/` layout. `pyproject.toml` sets `pythonpath=src`, so run tools with `python -m vajra …`.
- **Run tests:** `python -m pytest` (set `QT_QPA_PLATFORM=offscreen` for the PySide6 UI tests). Currently **129 passing** — keep them green.
- Add features with tests. Validators/tools/reporters are injectable so most things are testable offline (no LLM/Docker/network).
- The LLM client is provider-pluggable via LiteLLM (`--model anthropic/… | ollama/… | openai/…`). Local `ollama/` models need no API key.

## Non-negotiable design rules
- The LLM only **proposes**; `vajra/core/executor.py` (the guarded spine) enforces scope → SSRF → risk/approval → sandbox → parse → sealed evidence. Never let model output reach a shell.
- Every tool runs in an ephemeral Docker container (`vajra/sandbox/`). Nothing runs on the host.
- **"No Exploit, No Report":** findings are reportable only when CONFIRMED with evidence. Validation only *promotes* on proof; it never auto-marks false positives.
- Secrets (API keys, auth tokens) never go into source, the audit log, or model prompts.

## Environment quick facts (see HANDOFF.md §5–6 for detail)
- Docker network `vajra-net`; `juiceshop` container (⚠️ crashes with exit 139 — `docker start juiceshop`); ZAP daemon `vajrazap:8080`; nuclei templates in volume `vajra-nuclei-home`.
- Container tools reach the lab app as `http://juiceshop:3000`; host-side browser/Ollama reach it as `http://localhost:3000` (`host.docker.internal` is not routable from the host here).
- Ollama (`qwen2.5vl:7b`) available as a free local LLM. The pasted Anthropic key is valid but the account has no credits — and it should be rotated (it's in the transcript).

## Remaining work
`vajra init` setup wizard + OS keychain (#16); hardening review (#17). See HANDOFF.md §7.
