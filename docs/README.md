# Vajra Documentation

**Vajra** — an authorized-use, human-in-the-loop AI web-application penetration-testing orchestrator.
An LLM proposes; deterministic, Docker-sandboxed code decides *how* and *whether* every action runs.

## Start here

| Doc | For | Covers |
|---|---|---|
| **[User & Reference Guide](USER-GUIDE.md)** | Operators | Principle, the guarded spine, the 6-phase flow, scan modes, the 15 tools, setup, desktop app, CLI, safety model, troubleshooting, limitations |
| **[Architecture & Developer Guide](ARCHITECTURE.md)** | Contributors | Package map, request lifecycle, how to add a tool / validator / report format, testing, packaging |
| **[Field Guide (web)](vajra-field-guide.html)** | Sharing | The same reference as a polished, self-contained HTML page (also published as an Artifact) |
| **[HANDOFF.md](../HANDOFF.md)** | Continuity | Full project state, gotchas, environment notes, remaining work |

## Quick start

```bash
python -m vajra doctor              # check environment + resolved tools
python -m vajra demo --yolo --lab   # offline scripted pipeline (no Docker/key)
python -m vajra ui                  # launch the desktop app
python -m pytest                    # run the tests (QT_QPA_PLATFORM=offscreen for UI tests)
```

## The three scan modes

- **AI-driven** (`assess`) — the LLM plans and picks tools; needs an API key or local Ollama + Docker.
- **Direct scan** (UI) — a fixed real-tool pipeline against your URL; Docker only, no key.
- **Deep scan** (UI) — Direct + endpoint discovery (katana + ZAP AJAX spider) + sqlmap/dalfox; no key.

See the [User Guide](USER-GUIDE.md) for the full walkthrough.
