"""Deterministic parsers for tool output.

We never ask the LLM to interpret raw tool output — parsing happens here, in code,
so evidence is reproducible and cheap. Parsers are tolerant: malformed lines are
skipped, not fatal.
"""

from __future__ import annotations

import json
from typing import Any

from vajra.models.schemas import Severity

# nuclei severity strings -> our scale
_NUCLEI_SEVERITY = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "unknown": Severity.INFO,
}


def _iter_json_lines(text: str) -> list[dict[str, Any]]:
    """Parse JSON-lines output, skipping blanks and unparseable lines."""
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def _load_json(text: str) -> Any:
    """Best-effort parse of a whole-document JSON blob (object or array). None on failure.

    Tolerant of tools that print a banner line before the JSON: retries from the first
    ``{`` or ``[``.
    """
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    for opener in ("{", "["):
        i = text.find(opener)
        if i > 0:
            try:
                return json.loads(text[i:])
            except json.JSONDecodeError:
                continue
    return None


def _sev(value: str) -> str:
    v = str(value or "info").lower()
    return _NUCLEI_SEVERITY.get(v, Severity.INFO).value


def parse_httpx(stdout: str) -> dict[str, Any]:
    """Parse ProjectDiscovery httpx JSONL into a normalized probe summary."""
    rows = _iter_json_lines(stdout)
    hosts = []
    for r in rows:
        hosts.append(
            {
                "url": r.get("url") or r.get("input"),
                "status_code": r.get("status_code"),
                "title": r.get("title"),
                "webserver": r.get("webserver"),
                "tech": r.get("tech") or r.get("technologies") or [],
                "content_type": r.get("content_type"),
            }
        )
    return {"tool": "httpx", "count": len(hosts), "hosts": hosts}


def parse_nuclei(stdout: str) -> dict[str, Any]:
    """Parse nuclei JSONL into structured candidate findings.

    Returns a dict with a ``findings`` list; each entry is shaped so the engine can
    lift it directly into a :class:`vajra.models.schemas.Finding` (as a CANDIDATE —
    it still must be validated before it is reportable).
    """
    rows = _iter_json_lines(stdout)
    findings: list[dict[str, Any]] = []
    for r in rows:
        info = r.get("info", {}) if isinstance(r.get("info"), dict) else {}
        classification = info.get("classification", {}) or {}
        sev = str(info.get("severity", "info")).lower()

        cwe_ids = classification.get("cwe-id") or []
        if isinstance(cwe_ids, str):
            cwe_ids = [cwe_ids]
        cwe = cwe_ids[0].upper() if cwe_ids else None

        findings.append(
            {
                "template_id": r.get("template-id") or r.get("templateID"),
                "title": info.get("name") or r.get("template-id") or "nuclei finding",
                "severity": _NUCLEI_SEVERITY.get(sev, Severity.INFO).value,
                "target": r.get("matched-at") or r.get("host") or r.get("matched"),
                "description": info.get("description", ""),
                "cwe": cwe,
                "reference": info.get("reference") or [],
                "matcher_name": r.get("matcher-name"),
                "curl_command": r.get("curl-command"),
            }
        )
    return {"tool": "nuclei", "count": len(findings), "findings": findings}


# --- network / recon ----------------------------------------------------------

def parse_nmap(stdout: str) -> dict[str, Any]:
    """Parse nmap greppable output (``-oG -``) into hosts with open ports."""
    hosts: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        if not line.startswith("Host:") or "Ports:" not in line:
            continue
        host = line.split("Host:", 1)[1].strip().split(" ", 1)[0]
        ports_blob = line.split("Ports:", 1)[1].split("\t")[0]
        ports = []
        for tok in ports_blob.split(","):
            fields = tok.strip().split("/")
            if len(fields) >= 5 and fields[1] == "open":
                ports.append({
                    "port": int(fields[0]) if fields[0].isdigit() else fields[0],
                    "proto": fields[2],
                    "service": fields[4] or None,
                })
        if ports:
            summary = ", ".join(f"{p['port']}/{p['proto']}" for p in ports)
            hosts.append({"host": host, "title": f"{host}: {summary}", "ports": ports})
    return {"tool": "nmap", "count": len(hosts), "hosts": hosts}


def parse_subfinder(stdout: str) -> dict[str, Any]:
    """Parse subfinder output (one subdomain per line, or JSONL with ``host``)."""
    subs: list[str] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                subs.append(json.loads(line).get("host", ""))
                continue
            except json.JSONDecodeError:
                pass
        subs.append(line)
    subs = sorted({s for s in subs if s})
    return {"tool": "subfinder", "count": len(subs), "subdomains": subs}


def parse_katana(stdout: str) -> dict[str, Any]:
    """Parse katana crawl output (JSONL with ``endpoint``/``url``, or plain URLs)."""
    urls: list[str] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                urls.append(obj.get("endpoint") or obj.get("url") or "")
                continue
            except json.JSONDecodeError:
                pass
        urls.append(line)
    urls = sorted({u for u in urls if u})
    return {"tool": "katana", "count": len(urls), "urls": urls}


# --- fingerprint / passive ----------------------------------------------------

def parse_whatweb(stdout: str) -> dict[str, Any]:
    """Parse WhatWeb ``--log-json`` output into per-target plugin fingerprints.

    Tolerates both the array form (``[{...}, {...}]``) and one-object-per-line JSONL.
    """
    doc = _load_json(stdout)
    rows = doc if isinstance(doc, list) else _iter_json_lines(stdout)
    apps = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        plugins = r.get("plugins") or {}
        apps.append({
            "target": r.get("target"),
            "http_status": r.get("http_status"),
            "plugins": sorted(plugins.keys()) if isinstance(plugins, dict) else [],
        })
    return {"tool": "whatweb", "count": len(apps), "apps": apps}


def parse_wafw00f(stdout: str) -> dict[str, Any]:
    """Parse wafw00f ``-f json`` output (object or array) into WAF detection."""
    obj = _load_json(stdout)
    rows = obj if isinstance(obj, list) else ([obj] if isinstance(obj, dict) else [])
    wafs = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        wafs.append({
            "url": r.get("url"),
            "detected": bool(r.get("detected")),
            "firewall": r.get("firewall"),
            "manufacturer": r.get("manufacturer"),
        })
    return {"tool": "wafw00f", "count": len(wafs), "wafs": wafs}


# --- vulnerability scanners (produce candidate findings) ----------------------

def parse_nikto(stdout: str) -> dict[str, Any]:
    """Parse Nikto text output; each ``+ …`` result line becomes an info candidate."""
    findings = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("+ ") and len(line) > 3:
            msg = line[2:].strip()
            # skip pure banner/summary lines
            if msg.lower().startswith(("target ip", "target hostname", "target port",
                                       "start time", "end time", "host(s) tested")):
                continue
            findings.append({
                "title": msg[:120],
                "severity": Severity.INFO.value,
                "description": msg,
                "cwe": None,
            })
    return {"tool": "nikto", "count": len(findings), "findings": findings}


def parse_sqlmap(stdout: str) -> dict[str, Any]:
    """Detect a confirmed SQL-injection point in sqlmap's stdout → CWE-89 candidate."""
    findings = []
    low = stdout.lower()
    if ("sqlmap identified the following injection point" in low
            or "is vulnerable" in low
            or "parameter:" in low and "type:" in low):
        # pull the parameter name if present
        param = None
        for line in stdout.splitlines():
            if line.strip().lower().startswith("parameter:"):
                param = line.split(":", 1)[1].strip()
                break
        findings.append({
            "title": f"SQL injection in parameter {param}" if param else "SQL injection",
            "severity": Severity.HIGH.value,
            "description": "sqlmap reported a confirmed SQL injection point.",
            "cwe": "CWE-89",
        })
    return {"tool": "sqlmap", "count": len(findings), "findings": findings}


def parse_dalfox(stdout: str) -> dict[str, Any]:
    """Parse dalfox JSON output into XSS candidate findings (CWE-79)."""
    obj = _load_json(stdout)
    rows = obj if isinstance(obj, list) else (obj.get("pocs", []) if isinstance(obj, dict) else [])
    findings = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        findings.append({
            "title": f"XSS ({r.get('type', 'reflected')}) via {r.get('param') or 'parameter'}",
            "severity": Severity.HIGH.value,
            "target": r.get("data") or r.get("url"),
            "description": r.get("evidence") or r.get("message_str") or "dalfox reported an XSS PoC.",
            "cwe": "CWE-79",
        })
    return {"tool": "dalfox", "count": len(findings), "findings": findings}


def parse_wpscan(stdout: str) -> dict[str, Any]:
    """Parse WPScan ``--format json`` into vulnerability candidate findings."""
    obj = _load_json(stdout)
    findings: list[dict[str, Any]] = []
    if not isinstance(obj, dict):
        return {"tool": "wpscan", "count": 0, "findings": findings}

    def _collect(vulns, subject):
        for v in vulns or []:
            if not isinstance(v, dict):
                continue
            refs = v.get("references", {}) or {}
            cwe = None
            cwe_list = refs.get("cwe") or []
            if cwe_list:
                cwe = f"CWE-{cwe_list[0]}" if not str(cwe_list[0]).upper().startswith("CWE") else cwe_list[0]
            findings.append({
                "title": f"{subject}: {v.get('title', 'vulnerability')}",
                "severity": Severity.HIGH.value,
                "description": v.get("title", ""),
                "cwe": cwe,
            })

    version = obj.get("version") or {}
    _collect(version.get("vulnerabilities"), "WordPress core")
    for slug, plug in (obj.get("plugins") or {}).items():
        if isinstance(plug, dict):
            _collect(plug.get("vulnerabilities"), f"plugin {slug}")
    for slug, theme in (obj.get("themes") or {}).items():
        if isinstance(theme, dict):
            _collect(theme.get("vulnerabilities"), f"theme {slug}")
    return {"tool": "wpscan", "count": len(findings), "findings": findings}


def parse_testssl(stdout: str) -> dict[str, Any]:
    """Parse testssl.sh ``--json`` output; MEDIUM+ severities become candidate findings."""
    obj = _load_json(stdout)
    rows = obj if isinstance(obj, list) else (obj.get("scanResult", []) if isinstance(obj, dict) else [])
    findings = []
    rank = {"info": 0, "ok": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    for r in rows:
        if not isinstance(r, dict):
            continue
        sev_raw = str(r.get("severity", "info")).lower()
        if rank.get(sev_raw, 0) >= 2:  # medium and up are worth flagging
            findings.append({
                "title": f"TLS: {r.get('id', 'issue')}",
                "severity": _sev(sev_raw),
                "description": r.get("finding", ""),
                "cwe": None,
            })
    return {"tool": "testssl", "count": len(findings), "findings": findings}


def parse_gobuster(stdout: str) -> dict[str, Any]:
    """Parse gobuster ``dir`` output lines (``/path (Status: 200) [Size: N]``)."""
    import re
    paths = []
    for line in stdout.splitlines():
        line = line.strip()
        m = re.match(r"^(/\S*)\s+\(Status:\s*(\d+)\)", line)
        if m:
            paths.append({"path": m.group(1), "status": int(m.group(2))})
    return {"tool": "gobuster", "count": len(paths), "paths": paths}
