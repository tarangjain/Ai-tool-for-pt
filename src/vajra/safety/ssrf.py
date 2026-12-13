"""SSRF / internal-network guard.

Even when a target is *in scope* lexically, we must not let the agent reach
loopback, RFC1918/private, link-local, or cloud-metadata addresses — a classic
way an assessment can pivot into infrastructure it was never authorized to touch,
or be tricked there via DNS rebinding.

The guard resolves the host to *every* address it maps to (A + AAAA) and blocks
if any of them is internal. The resolver is injectable so this is fully testable
offline.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass, field

# Cloud instance-metadata endpoints. Hard-blocked unless lab mode is on.
CLOUD_METADATA_IPS: frozenset[str] = frozenset(
    {
        "169.254.169.254",   # AWS / GCP / Azure / OpenStack (IMDS)
        "100.100.100.200",   # Alibaba Cloud
        "fd00:ec2::254",     # AWS IPv6 IMDS
    }
)

# Signature: hostname -> list of resolved IP strings.
Resolver = Callable[[str], list[str]]


@dataclass(frozen=True)
class SSRFDecision:
    allowed: bool
    host: str
    reason: str
    resolved_ips: list[str] = field(default_factory=list)


def default_resolver(host: str) -> list[str]:
    """Resolve a host to all A/AAAA addresses using the system resolver."""
    results: list[str] = []
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return results
    for info in infos:
        ip = info[4][0]
        # Strip IPv6 scope id if present (e.g. "fe80::1%eth0").
        ip = ip.split("%", 1)[0]
        if ip not in results:
            results.append(ip)
    return results


def _classify(ip: ipaddress._BaseAddress) -> str | None:
    """Return a block reason if ``ip`` is internal/unsafe, else ``None``."""
    if str(ip) in CLOUD_METADATA_IPS:
        return "cloud metadata endpoint"
    if ip.is_loopback:
        return "loopback address"
    if ip.is_link_local:
        return "link-local address"
    if ip.is_private:
        return "private (RFC1918/ULA) address"
    if ip.is_reserved:
        return "reserved address"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_unspecified:
        return "unspecified address"
    return None


def evaluate_ssrf(
    target: str,
    *,
    allow_private: bool = False,
    resolver: Resolver | None = None,
) -> SSRFDecision:
    """Decide whether ``target`` is safe to contact.

    ``allow_private`` (lab mode) permits private/loopback/link-local ranges but
    still blocks cloud-metadata endpoints — those are almost never a legitimate
    web-app test target and are the highest-value SSRF pivot.
    """
    from vajra.safety.scope import extract_host  # local import avoids cycle

    try:
        host = extract_host(target)
    except ValueError as exc:
        return SSRFDecision(allowed=False, host="", reason=f"invalid target: {exc}")

    resolver = resolver or default_resolver

    # If the host is already an IP literal, classify it directly (no DNS).
    literal = None
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        pass

    if literal is not None:
        ips = [str(literal)]
    else:
        ips = resolver(host)
        if not ips:
            # A name that doesn't resolve on the host is normal for a lab container
            # addressed by its Docker network name (e.g. http://juiceshop:3000). In
            # lab mode we permit it — scope still had to allow the host to get here.
            if allow_private:
                return SSRFDecision(
                    allowed=True,
                    host=host,
                    reason="host does not resolve on the host; permitted in lab mode",
                )
            return SSRFDecision(
                allowed=False,
                host=host,
                reason="host could not be resolved to any address",
            )

    for ip_str in ips:
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return SSRFDecision(
                allowed=False, host=host, reason=f"unparseable resolved address {ip_str!r}",
                resolved_ips=ips,
            )
        reason = _classify(ip)
        if reason is None:
            continue
        # Cloud metadata is blocked even in lab mode.
        if str(ip) in CLOUD_METADATA_IPS:
            return SSRFDecision(
                allowed=False, host=host,
                reason=f"blocked: {host} resolves to {ip} ({reason})", resolved_ips=ips,
            )
        if not allow_private:
            return SSRFDecision(
                allowed=False, host=host,
                reason=f"blocked: {host} resolves to {ip} ({reason})", resolved_ips=ips,
            )

    return SSRFDecision(
        allowed=True, host=host, reason="all resolved addresses are public/allowed",
        resolved_ips=ips,
    )
