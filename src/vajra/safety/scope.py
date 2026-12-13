"""Scope enforcement — a hard code invariant, never delegated to the LLM.

``is_in_scope`` is called by every tool executor with the concrete target *before*
any container starts. Matching is purely lexical/address-based (no DNS); DNS
resolution and internal-range checks live in :mod:`vajra.safety.ssrf`.

Deny-by-default: a target is in scope only if it matches at least one ``in_scope``
pattern AND matches no ``out_of_scope`` pattern (out-of-scope always wins).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

from vajra.models.schemas import Scope


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    host: str
    reason: str
    matched_pattern: str | None = None


def extract_host(target: str) -> str:
    """Return the bare, lowercased host from a URL or ``host[:port]`` string.

    Strips scheme, userinfo, port, and surrounding brackets on IPv6 literals.
    Raises ``ValueError`` if no host can be determined.
    """
    if target is None:
        raise ValueError("target is None")
    raw = target.strip()
    if not raw:
        raise ValueError("empty target")

    # urlsplit needs a scheme to populate netloc; add a placeholder if absent.
    candidate = raw if "://" in raw else f"//{raw}"
    parts = urlsplit(candidate, scheme="")
    host = parts.hostname  # already lowercased, brackets stripped, userinfo/port removed
    if not host:
        raise ValueError(f"could not extract host from target: {target!r}")
    return host


def _as_ip(value: str) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _as_network(value: str) -> ipaddress._BaseNetwork | None:
    if "/" not in value:
        return None
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _matches(host: str, pattern: str) -> bool:
    """True if ``host`` matches a single scope ``pattern``."""
    host = host.lower().rstrip(".")
    pattern = pattern.lower().strip().rstrip(".")
    if not pattern:
        return False

    host_ip = _as_ip(host)

    # CIDR pattern: only meaningful for IP hosts.
    net = _as_network(pattern)
    if net is not None:
        return host_ip is not None and host_ip in net

    # Literal IP pattern.
    pat_ip = _as_ip(pattern)
    if pat_ip is not None:
        return host_ip is not None and host_ip == pat_ip

    # Wildcard subdomain: "*.example.com" matches "a.example.com" and "a.b.example.com"
    # but NOT the apex "example.com".
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return host.endswith(suffix) and len(host) > len(suffix)

    # Exact host match.
    return host == pattern


def is_in_scope(target: str, scope: Scope) -> ScopeDecision:
    """Evaluate a target against the engagement scope. Out-of-scope always wins."""
    try:
        host = extract_host(target)
    except ValueError as exc:
        return ScopeDecision(allowed=False, host="", reason=f"invalid target: {exc}")

    for pattern in scope.out_of_scope:
        if _matches(host, pattern):
            return ScopeDecision(
                allowed=False,
                host=host,
                reason=f"host matches out-of-scope pattern '{pattern}'",
                matched_pattern=pattern,
            )

    for pattern in scope.in_scope:
        if _matches(host, pattern):
            return ScopeDecision(
                allowed=True,
                host=host,
                reason=f"host matches in-scope pattern '{pattern}'",
                matched_pattern=pattern,
            )

    return ScopeDecision(
        allowed=False,
        host=host,
        reason="host does not match any in-scope pattern (deny by default)",
    )
