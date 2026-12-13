"""Offline tests for the newly integrated tools: deterministic parsers + Burp scanner.

No Docker/network — each parser is fed representative tool output and checked for the
normalized shape the executor/engine expect (recon tools return their own keys; vuln
tools return a ``findings`` list of finding-shaped dicts).
"""

from __future__ import annotations

from vajra.tools import burp, parsers, zap
from vajra.tools.registry import TOOLS, get_tool


# --- registry wiring ----------------------------------------------------------

def test_all_new_tools_registered():
    for name in ("nmap", "subfinder", "katana", "whatweb", "wafw00f", "nikto",
                 "sqlmap", "dalfox", "wpscan", "testssl", "gobuster", "burp"):
        spec = get_tool(name)
        assert spec.name == name
        # every tool has either a docker image+build_args or a service run()
        assert (spec.image and spec.build_args) or spec.run is not None


def test_nmap_build_args_extracts_host_and_is_capless():
    spec = TOOLS["nmap"]
    args = spec.build_args("http://juiceshop:3000/login", {"top_ports": 100})
    assert "juiceshop" in args and "3000" not in " ".join(args)  # host only
    assert "-sT" in args  # TCP connect scan → runs under cap-drop ALL


# --- recon parsers ------------------------------------------------------------

def test_parse_nmap_greppable():
    out = (
        "# Nmap 7.94 scan initiated\n"
        "Host: 10.0.0.5 (app)\tPorts: 22/open/tcp//ssh///, 80/open/tcp//http///, "
        "443/closed/tcp//https///\tIgnored State: closed (997)\n"
        "# Nmap done\n"
    )
    res = parsers.parse_nmap(out)
    assert res["count"] == 1
    host = res["hosts"][0]
    assert host["host"] == "10.0.0.5"
    assert [p["port"] for p in host["ports"]] == [22, 80]  # closed port dropped


def test_parse_subfinder_dedupes():
    out = "a.example.com\nb.example.com\na.example.com\n\n"
    res = parsers.parse_subfinder(out)
    assert res["subdomains"] == ["a.example.com", "b.example.com"]


def test_parse_katana_jsonl_and_plain():
    out = '{"endpoint":"http://x/a"}\nhttp://x/b\n{"url":"http://x/a"}\n'
    res = parsers.parse_katana(out)
    assert res["urls"] == ["http://x/a", "http://x/b"]


# --- fingerprint parsers ------------------------------------------------------

def test_parse_whatweb_array_form():
    out = '[{"target":"http://x","http_status":200,"plugins":{"nginx":{},"PHP":{}}}]'
    res = parsers.parse_whatweb(out)
    assert res["count"] == 1
    assert res["apps"][0]["plugins"] == ["PHP", "nginx"]


def test_parse_wafw00f_detects():
    out = '[{"url":"http://x","detected":true,"firewall":"Cloudflare","manufacturer":"Cloudflare Inc."}]'
    res = parsers.parse_wafw00f(out)
    assert res["wafs"][0]["detected"] is True
    assert res["wafs"][0]["firewall"] == "Cloudflare"


# --- vulnerability parsers (produce candidate findings) -----------------------

def test_parse_nikto_lines_become_findings():
    out = (
        "- Nikto v2.5.0\n"
        "+ Target IP: 127.0.0.1\n"
        "+ Server: Apache/2.4.49\n"
        "+ /admin/: Admin login page found.\n"
    )
    res = parsers.parse_nikto(out)
    titles = [f["title"] for f in res["findings"]]
    assert any("Server: Apache" in t for t in titles)
    assert any("Admin login" in t for t in titles)
    assert not any(t.lower().startswith("target ip") for t in titles)


def test_parse_sqlmap_confirms_injection():
    out = ("sqlmap identified the following injection point with a total of 42 HTTP requests:\n"
           "Parameter: id (GET)\n    Type: boolean-based blind\n")
    res = parsers.parse_sqlmap(out)
    assert res["count"] == 1
    f = res["findings"][0]
    assert f["cwe"] == "CWE-89" and f["severity"] == "high"
    assert "id" in f["title"]


def test_parse_sqlmap_negative():
    assert parsers.parse_sqlmap("all tested parameters do not appear to be injectable")["count"] == 0


def test_parse_dalfox_xss():
    out = '[{"type":"R","param":"q","data":"http://x?q=<svg>","evidence":"reflected"}]'
    res = parsers.parse_dalfox(out)
    assert res["count"] == 1
    assert res["findings"][0]["cwe"] == "CWE-79"


def test_parse_wpscan_vulns():
    out = """{
      "version": {"number":"5.0","vulnerabilities":[
        {"title":"WP Core XSS","references":{"cwe":["79"]}}]},
      "plugins": {"contact-form-7":{"vulnerabilities":[{"title":"CF7 SQLi","references":{"cwe":["89"]}}]}}
    }"""
    res = parsers.parse_wpscan(out)
    cwes = {f["cwe"] for f in res["findings"]}
    assert cwes == {"CWE-79", "CWE-89"}
    assert res["count"] == 2


def test_parse_testssl_medium_and_up_only():
    out = ('[{"id":"cipher_x","severity":"HIGH","finding":"weak cipher"},'
           '{"id":"proto","severity":"OK","finding":"fine"},'
           '{"id":"note","severity":"INFO","finding":"note"}]')
    res = parsers.parse_testssl(out)
    assert res["count"] == 1
    assert res["findings"][0]["severity"] == "high"


def test_parse_gobuster_paths():
    out = "/admin (Status: 200) [Size: 1234]\n/secret (Status: 301)\nnope\n"
    res = parsers.parse_gobuster(out)
    assert [p["path"] for p in res["paths"]] == ["/admin", "/secret"]


# --- Burp scanner (service tool, injectable client) ---------------------------

class _FakeBurpClient:
    def __init__(self):
        self.polls = 0

    def start_scan(self, target):
        self.started = target
        return "task-1"

    def status(self, task_id):
        self.polls += 1
        return 100 if self.polls >= 2 else 0

    def issues(self, task_id):
        return {"issue_events": [
            {"issue": {"name": "SQL injection", "severity": "high", "origin": "http://x",
                       "path": "/p", "vulnerability_classifications": [{"reference": "CWE-89: SQLi"}]}}
        ]}


def test_burp_scanner_polls_then_parses():
    client = _FakeBurpClient()
    scanner = burp.BurpScanner(client, poll_interval=0, sleep=lambda _s: None)
    payload = scanner.scan("http://x", timeout_s=10)
    parsed = burp.parse_burp_issues(payload)
    assert client.started == "http://x"
    assert parsed["count"] == 1
    f = parsed["findings"][0]
    assert f["severity"] == "high" and f["cwe"] == "CWE-89"


def test_zap_discover_urls_runs_both_spiders(monkeypatch):
    calls = {"spider": False, "ajax": False}

    class _Spider:
        def scan(self, t): calls["spider"] = True; return "1"
        def status(self, sid): return "100"

    class _Ajax:
        status = "stopped"
        def set_option_max_duration(self, m): pass
        def scan(self, t): calls["ajax"] = True

    class _Core:
        def urls(self):
            return ["http://x/rest/products/search?q=", "http://x/socket.io/?EIO=4", "http://x/"]

    class _Client:
        spider, ajaxSpider, core = _Spider(), _Ajax(), _Core()

    urls = zap.discover_urls("http://x", client=_Client(), sleep=lambda _s: None)
    assert calls["spider"] and calls["ajax"]
    assert "http://x/rest/products/search?q=" in urls


def test_zap_discover_urls_no_config_returns_empty(monkeypatch):
    monkeypatch.delenv("VAJRA_ZAP_URL", raising=False)
    assert zap.discover_urls("http://x") == []


def test_zap_ensure_daemon_no_config_is_false(monkeypatch):
    monkeypatch.delenv("VAJRA_ZAP_URL", raising=False)
    assert zap.ensure_daemon() is False


def test_zap_ensure_daemon_returns_true_when_already_up(monkeypatch):
    monkeypatch.setattr(zap, "zap_reachable", lambda url, key=None, **k: True)
    assert zap.ensure_daemon(api_url="http://localhost:8090", api_key="x") is True


def test_run_burp_unconfigured_fails_cleanly(monkeypatch):
    monkeypatch.delenv("VAJRA_BURP_URL", raising=False)
    monkeypatch.delenv("VAJRA_BURP_KEY", raising=False)
    monkeypatch.setattr(burp, "burp_config", lambda: (None, None))
    from vajra.sandbox.docker_exec import SandboxLimits

    res = burp.run_burp("http://x", {}, SandboxLimits())
    assert res.exit_code == 1 and "not configured" in res.stderr
    # parser tolerates the empty stdout
    assert burp.parse_burp_stdout(res.stdout)["count"] == 0
