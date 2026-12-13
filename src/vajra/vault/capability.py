"""Capability resolver + community fallback map.

The setup wizard asks for every key up front (:data:`KEY_CATALOG`). At run time,
for each capability we pick the best tool the present keys unlock; if a licensed
tool's key is missing, we transparently fall back to the community equivalent.

    Capability          Professional (needs key)       Community fallback (auto)
    -----------------   ----------------------------   --------------------------
    DAST / proxy scan   Burp Suite Pro (REST/GraphQL)   OWASP ZAP
    OSINT / recon       SpiderFoot + paid API modules   SpiderFoot OSS
    Network vuln scan   Nessus / Tenable                nuclei
    Exploitation        Metasploit Pro                  Metasploit Framework
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from vajra.vault.store import SecretStore


class Capability(str, Enum):
    DAST = "dast"                    # dynamic web-app scanning / proxy
    OSINT = "osint"                  # recon / open-source intelligence
    NETWORK_VULN = "network_vuln"    # network vulnerability scanning
    EXPLOITATION = "exploitation"    # validated exploitation


@dataclass(frozen=True)
class KeySpec:
    """A single secret the wizard asks for."""

    name: str                 # storage key, e.g. "burp_api_key"
    label: str                # human label for the wizard
    unlocks: str              # what enabling it buys
    required: bool = False    # if True, absence disables the pro tool entirely
    secret: bool = True       # render as a password field


@dataclass(frozen=True)
class ToolOption:
    """One way to satisfy a capability."""

    name: str
    capability: Capability
    tier: str                              # "professional" | "community"
    description: str
    required_keys: tuple[str, ...] = ()    # all must be present to select this option
    enhancing_keys: tuple[str, ...] = ()   # optional keys that improve results

    @property
    def is_community(self) -> bool:
        return self.tier == "community"


# --- Every key the setup wizard collects, grouped for the UI -------------------

KEY_CATALOG: dict[str, list[KeySpec]] = {
    "LLM provider": [
        KeySpec("openai_api_key", "OpenAI API key", "GPT models via LiteLLM"),
        KeySpec("anthropic_api_key", "Anthropic API key", "Claude models via LiteLLM"),
        KeySpec("google_api_key", "Google API key", "Gemini models via LiteLLM"),
        KeySpec("groq_api_key", "Groq API key", "fast hosted open models"),
        KeySpec("deepseek_api_key", "DeepSeek API key", "DeepSeek models"),
    ],
    "Burp Suite Pro (DAST)": [
        KeySpec("burp_api_url", "Burp REST API URL", "drives Burp's scanner", secret=False),
        KeySpec("burp_api_key", "Burp API key", "authenticates to Burp's REST API"),
    ],
    "OSINT modules": [
        KeySpec("shodan_api_key", "Shodan API key", "host/service intel in SpiderFoot"),
        KeySpec("virustotal_api_key", "VirusTotal API key", "domain/IP reputation"),
        KeySpec("censys_api_id", "Censys API ID", "certificate/host discovery", secret=False),
        KeySpec("censys_api_secret", "Censys API secret", "certificate/host discovery"),
        KeySpec("securitytrails_api_key", "SecurityTrails API key", "DNS history / subdomains"),
    ],
    "Network vuln scan": [
        KeySpec("nessus_url", "Nessus/Tenable URL", "Nessus scanner endpoint", secret=False),
        KeySpec("nessus_access_key", "Nessus access key", "Nessus API auth"),
        KeySpec("nessus_secret_key", "Nessus secret key", "Nessus API auth"),
    ],
    "Exploitation": [
        KeySpec("msf_pro_key", "Metasploit Pro key", "Metasploit Pro automation"),
    ],
}


# --- Capability -> ordered options (professional first, community last) --------

_REGISTRY: dict[Capability, list[ToolOption]] = {
    Capability.DAST: [
        ToolOption(
            name="burp-pro",
            capability=Capability.DAST,
            tier="professional",
            description="Burp Suite Professional via REST/GraphQL API",
            required_keys=("burp_api_url", "burp_api_key"),
        ),
        ToolOption(
            name="zap",
            capability=Capability.DAST,
            tier="community",
            description="OWASP ZAP (spider + active scan) via its REST API",
        ),
    ],
    Capability.OSINT: [
        ToolOption(
            name="spiderfoot",
            capability=Capability.OSINT,
            tier="community",
            description="SpiderFoot OSS; paid API modules activate automatically when keyed",
            enhancing_keys=(
                "shodan_api_key",
                "virustotal_api_key",
                "censys_api_id",
                "censys_api_secret",
                "securitytrails_api_key",
            ),
        ),
    ],
    Capability.NETWORK_VULN: [
        ToolOption(
            name="nessus",
            capability=Capability.NETWORK_VULN,
            tier="professional",
            description="Nessus / Tenable authenticated vulnerability scan",
            required_keys=("nessus_url", "nessus_access_key", "nessus_secret_key"),
        ),
        ToolOption(
            name="nuclei",
            capability=Capability.NETWORK_VULN,
            tier="community",
            description="ProjectDiscovery nuclei template-based scanning",
        ),
    ],
    Capability.EXPLOITATION: [
        ToolOption(
            name="metasploit-pro",
            capability=Capability.EXPLOITATION,
            tier="professional",
            description="Metasploit Pro automation",
            required_keys=("msf_pro_key",),
        ),
        ToolOption(
            name="metasploit-framework",
            capability=Capability.EXPLOITATION,
            tier="community",
            description="Metasploit Framework via RPC",
        ),
    ],
}


@dataclass
class Resolution:
    capability: Capability
    chosen: ToolOption | None
    fell_back: bool                       # a pro option existed but its keys were missing
    active_enhancements: list[str] = field(default_factory=list)
    reason: str = ""


def resolve(
    capability: Capability,
    store: SecretStore,
    *,
    allow_community: bool = True,
) -> Resolution:
    """Pick the best available tool for a capability given the keys on hand."""
    options = _REGISTRY[capability]
    pro_seen = False

    for option in options:
        if not option.is_community:
            pro_seen = True
            if option.required_keys and not store.has_all(list(option.required_keys)):
                continue  # missing license/keys — try the next option
        elif not allow_community:
            continue

        enhancements = [k for k in option.enhancing_keys if store.has(k)]
        fell_back = option.is_community and pro_seen
        reason = (
            f"using community '{option.name}' (no license keys for the professional option)"
            if fell_back
            else f"using '{option.name}'"
        )
        return Resolution(
            capability=capability,
            chosen=option,
            fell_back=fell_back,
            active_enhancements=enhancements,
            reason=reason,
        )

    return Resolution(
        capability=capability,
        chosen=None,
        fell_back=False,
        reason="no tool available for this capability",
    )


def resolve_all(store: SecretStore, *, allow_community: bool = True) -> dict[Capability, Resolution]:
    """Resolve every capability at once — used to render the setup summary."""
    return {cap: resolve(cap, store, allow_community=allow_community) for cap in Capability}


def missing_keys_report(store: SecretStore) -> dict[str, list[str]]:
    """For the wizard: which professional options are unavailable and what keys they need."""
    report: dict[str, list[str]] = {}
    for options in _REGISTRY.values():
        for option in options:
            if option.is_community or not option.required_keys:
                continue
            missing = [k for k in option.required_keys if not store.has(k)]
            if missing:
                report[option.name] = missing
    return report
