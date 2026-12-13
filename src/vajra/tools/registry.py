"""Tool registry — the catalogue of runnable tools and their risk metadata.

Each :class:`ToolSpec` binds a tool name to: the container image, a pure function
that builds the container arguments from a target + options, the deterministic
parser for its output, and a :class:`~vajra.models.schemas.RiskLevel` that the
policy engine uses to decide whether human approval is required.

Building arguments is a *pure function of (target, options)* — the LLM never hands
us a raw command line. It may only pick a registered tool and fill declared options.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from vajra.models.schemas import RiskLevel
from vajra.tools import burp, parsers, zap

if TYPE_CHECKING:
    from vajra.sandbox.docker_exec import SandboxLimits, SandboxResult


@dataclass(frozen=True)
class ToolSpec:
    """A runnable tool.

    Two execution modes:
      * **Docker one-shot** (default): set ``image`` + ``build_args``; the executor
        runs it in an ephemeral container.
      * **Service-based**: set ``run`` — a callable ``(target, options, limits) ->
        SandboxResult`` — for tools backed by a long-running daemon (e.g. ZAP).
    """

    name: str
    risk: RiskLevel
    passive: bool
    description: str
    # raw stdout -> structured dict
    parse: Callable[[str], dict[str, Any]]
    image: str = ""
    # (target, options) -> list of container arguments  (Docker one-shot mode)
    build_args: Callable[[str, dict[str, Any]], list[str]] | None = None
    # (target, options, limits) -> SandboxResult  (service mode; overrides Docker)
    run: "Callable[[str, dict[str, Any], SandboxLimits], SandboxResult] | None" = None
    # persistent Docker volume mounts ("volname:/container/path"), e.g. a tool's cache/db.
    # Also provides a writable location under the read-only rootfs.
    volumes: tuple[str, ...] = ()
    # option keys the LLM is allowed to set, with a one-line meaning each
    options_schema: dict[str, str] = field(default_factory=dict)


def _header_args(options: dict[str, Any]) -> list[str]:
    """Emit ``-H 'Name: value'`` args from an injected ``headers`` map (auth material)."""
    out: list[str] = []
    for key, value in (options.get("headers") or {}).items():
        out += ["-H", f"{key}: {value}"]
    return out


def _host(target: str) -> str:
    """Extract a bare host from a URL or host string (for host-oriented tools)."""
    parts = urlsplit(target if "://" in target else f"//{target}")
    return parts.hostname or target


def _host_port(target: str, default: int = 443) -> str:
    """Return ``host:port`` for TLS tools (port from the URL, else the default)."""
    parts = urlsplit(target if "://" in target else f"//{target}")
    host = parts.hostname or target
    port = parts.port or (443 if (parts.scheme in ("https", "") and default == 443) else default)
    return f"{host}:{port}"


def _httpx_args(target: str, options: dict[str, Any]) -> list[str]:
    args = [
        "-u", target,
        "-json", "-silent",
        "-title", "-status-code", "-tech-detect", "-web-server",
        "-no-color",
    ]
    if options.get("follow_redirects"):
        args.append("-follow-redirects")
    args += _header_args(options)
    return args


def _nuclei_args(target: str, options: dict[str, Any]) -> list[str]:
    args = ["-u", target, "-jsonl", "-silent", "-no-color"]
    severities = options.get("severity")
    if severities:
        # e.g. ["medium","high","critical"]
        args += ["-severity", ",".join(severities)]
    tags = options.get("tags")
    if tags:
        args += ["-tags", ",".join(tags)]
    if options.get("rate_limit"):
        args += ["-rate-limit", str(int(options["rate_limit"]))]
    args += _header_args(options)
    return args


# --- new tool argument builders (pure functions of target + options) ----------

def _nmap_args(target: str, options: dict[str, Any]) -> list[str]:
    # -sT (TCP connect) needs no raw-socket capability, so it runs under the
    # cap-drop ALL sandbox; -Pn skips host discovery (also cap-free).
    args = ["-sT", "-Pn", "-oG", "-"]
    if options.get("ports"):
        args += ["-p", str(options["ports"])]
    elif options.get("top_ports"):
        args += ["--top-ports", str(int(options["top_ports"]))]
    if options.get("service_detection"):
        args.append("-sV")
    args.append(_host(target))
    return args


def _subfinder_args(target: str, options: dict[str, Any]) -> list[str]:
    return ["-d", _host(target), "-silent"]


def _katana_args(target: str, options: dict[str, Any]) -> list[str]:
    args = ["-u", target, "-jsonl", "-silent"]
    if options.get("depth"):
        args += ["-depth", str(int(options["depth"]))]
    if options.get("js_crawl"):
        # parse JavaScript for endpoints (needed to discover SPA/REST API URLs)
        args += ["-jc", "-kf", "all"]
    args += _header_args(options)
    return args


def _whatweb_args(target: str, options: dict[str, Any]) -> list[str]:
    return ["--colour=never", "--log-json=/dev/stdout", "--no-errors", target]


def _wafw00f_args(target: str, options: dict[str, Any]) -> list[str]:
    return ["-a", "-f", "json", "-o", "/dev/stdout", target]


def _nikto_args(target: str, options: dict[str, Any]) -> list[str]:
    return ["-h", target, "-nointeractive", "-maxtime", "120s"]


def _sqlmap_args(target: str, options: dict[str, Any]) -> list[str]:
    args = ["-u", target, "--batch", "--disable-coloring", "--output-dir", "/tmp",
            "--level", str(int(options.get("level", 1))),
            "--risk", str(int(options.get("risk", 1)))]
    if options.get("data"):
        args += ["--data", str(options["data"])]
    return args


def _dalfox_args(target: str, options: dict[str, Any]) -> list[str]:
    return ["url", target, "--format", "json", "--no-color", "--silence"]


def _wpscan_args(target: str, options: dict[str, Any]) -> list[str]:
    return ["--url", target, "--format", "json", "--no-banner", "--random-user-agent"]


def _testssl_args(target: str, options: dict[str, Any]) -> list[str]:
    return ["--quiet", "--color", "0", "--jsonfile", "/dev/stdout", _host_port(target)]


def _gobuster_args(target: str, options: dict[str, Any]) -> list[str]:
    wordlist = options.get("wordlist") or "/usr/share/wordlists/dirb/common.txt"
    args = ["dir", "-u", target, "-q", "-w", wordlist]
    if options.get("extensions"):
        args += ["-x", str(options["extensions"])]
    return args


TOOLS: dict[str, ToolSpec] = {
    "httpx": ToolSpec(
        name="httpx",
        image="projectdiscovery/httpx:latest",
        risk=RiskLevel.SAFE,
        passive=True,
        description="Probe a URL: status, title, web server, technology fingerprint.",
        build_args=_httpx_args,
        parse=parsers.parse_httpx,
        options_schema={"follow_redirects": "bool — follow HTTP redirects"},
    ),
    "nuclei": ToolSpec(
        name="nuclei",
        image="projectdiscovery/nuclei:latest",
        risk=RiskLevel.MEDIUM,
        passive=False,
        description="Template-based vulnerability scan against a URL.",
        build_args=_nuclei_args,
        parse=parsers.parse_nuclei,
        # Persist the ~4200 templates (and give nuclei a writable HOME under read-only rootfs)
        # so they install once instead of on every ephemeral run.
        volumes=("vajra-nuclei-home:/root",),
        options_schema={
            "severity": "list[str] — restrict to these severities",
            "tags": "list[str] — restrict to these template tags (e.g. cve, xss)",
            "rate_limit": "int — max requests/sec",
        },
    ),
    "zap": ToolSpec(
        name="zap",
        risk=RiskLevel.MEDIUM,
        passive=False,
        description="OWASP ZAP DAST: spider then active-scan a web app and return alerts.",
        parse=zap.parse_zap_stdout,
        run=zap.run_zap,
        options_schema={},
    ),
    "burp": ToolSpec(
        name="burp",
        risk=RiskLevel.MEDIUM,
        passive=False,
        description="Burp Suite Professional DAST via its REST API (spider + active scan). "
                    "Requires a Burp REST API URL + key; falls back cleanly if unreachable.",
        parse=burp.parse_burp_stdout,
        run=burp.run_burp,
        options_schema={},
    ),
    # --- network / recon ---
    "nmap": ToolSpec(
        name="nmap",
        image="instrumentisto/nmap:latest",
        risk=RiskLevel.MEDIUM,
        passive=False,
        description="Port/service scan (TCP connect) of a host: open ports and services.",
        build_args=_nmap_args,
        parse=parsers.parse_nmap,
        options_schema={
            "ports": "str — port spec, e.g. '1-1000' or '80,443,8080'",
            "top_ports": "int — scan the N most common ports instead",
            "service_detection": "bool — probe versions (-sV)",
        },
    ),
    "subfinder": ToolSpec(
        name="subfinder",
        image="projectdiscovery/subfinder:latest",
        risk=RiskLevel.SAFE,
        passive=True,
        description="Passive subdomain enumeration for a domain.",
        build_args=_subfinder_args,
        parse=parsers.parse_subfinder,
        options_schema={},
    ),
    "katana": ToolSpec(
        name="katana",
        image="projectdiscovery/katana:latest",
        risk=RiskLevel.LOW,
        passive=False,
        description="Crawl a web app to discover endpoints/URLs (attack surface mapping).",
        build_args=_katana_args,
        parse=parsers.parse_katana,
        options_schema={"depth": "int — crawl depth"},
    ),
    # --- fingerprint / passive ---
    "whatweb": ToolSpec(
        name="whatweb",
        image="secsi/whatweb:latest",
        risk=RiskLevel.SAFE,
        passive=True,
        description="Identify web technologies/CMS/frameworks on a URL.",
        build_args=_whatweb_args,
        parse=parsers.parse_whatweb,
        options_schema={},
    ),
    "wafw00f": ToolSpec(
        name="wafw00f",
        image="secsi/wafw00f:latest",
        risk=RiskLevel.SAFE,
        passive=True,
        description="Detect and fingerprint a Web Application Firewall in front of a URL.",
        build_args=_wafw00f_args,
        parse=parsers.parse_wafw00f,
        options_schema={},
    ),
    # --- vulnerability scanners ---
    "nikto": ToolSpec(
        name="nikto",
        image="alpine/nikto:latest",
        risk=RiskLevel.MEDIUM,
        passive=False,
        description="Web server misconfiguration / dangerous-file scan; each hit is a candidate.",
        build_args=_nikto_args,
        parse=parsers.parse_nikto,
        options_schema={},
    ),
    "sqlmap": ToolSpec(
        name="sqlmap",
        image="secsi/sqlmap:latest",
        risk=RiskLevel.HIGH,
        passive=False,
        description="Automated SQL-injection detection/exploitation against a URL (CWE-89).",
        build_args=_sqlmap_args,
        parse=parsers.parse_sqlmap,
        options_schema={
            "level": "int 1-5 — test thoroughness",
            "risk": "int 1-3 — payload risk",
            "data": "str — POST body to test",
        },
    ),
    "dalfox": ToolSpec(
        name="dalfox",
        image="hahwul/dalfox:latest",
        risk=RiskLevel.HIGH,
        passive=False,
        description="XSS scanning/parameter analysis against a URL (CWE-79).",
        build_args=_dalfox_args,
        parse=parsers.parse_dalfox,
        options_schema={},
    ),
    "wpscan": ToolSpec(
        name="wpscan",
        image="wpscanteam/wpscan:latest",
        risk=RiskLevel.MEDIUM,
        passive=False,
        description="WordPress vulnerability scan (core/plugins/themes).",
        build_args=_wpscan_args,
        parse=parsers.parse_wpscan,
        options_schema={},
    ),
    "testssl": ToolSpec(
        name="testssl",
        image="drwetter/testssl.sh:latest",
        risk=RiskLevel.LOW,
        passive=True,
        description="TLS/SSL configuration analysis (protocols, ciphers, known flaws).",
        build_args=_testssl_args,
        parse=parsers.parse_testssl,
        options_schema={},
    ),
    "gobuster": ToolSpec(
        name="gobuster",
        image="ghcr.io/oj/gobuster:latest",
        risk=RiskLevel.MEDIUM,
        passive=False,
        description="Directory/file brute-force to discover hidden paths on a web app.",
        build_args=_gobuster_args,
        parse=parsers.parse_gobuster,
        options_schema={
            "wordlist": "str — container path to a wordlist",
            "extensions": "str — comma list, e.g. 'php,txt'",
        },
    ),
}


def get_tool(name: str) -> ToolSpec:
    try:
        return TOOLS[name]
    except KeyError as exc:
        raise KeyError(f"unknown tool: {name!r}") from exc


def list_tools() -> list[ToolSpec]:
    return list(TOOLS.values())
