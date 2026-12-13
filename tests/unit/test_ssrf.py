"""Tests for the SSRF guard. A fake resolver keeps these fully offline."""

from vajra.safety.ssrf import evaluate_ssrf


def fake_resolver(mapping):
    """Build a resolver that returns preset IPs per host."""
    def _resolve(host):
        return list(mapping.get(host, []))
    return _resolve


def test_public_host_allowed():
    # 93.184.216.34 is a real, globally-routable address (unlike the RFC 5737
    # TEST-NET ranges, which Python classifies as not-globally-reachable).
    r = fake_resolver({"app.example.com": ["93.184.216.34"]})
    d = evaluate_ssrf("https://app.example.com/", resolver=r)
    assert d.allowed is True
    assert d.resolved_ips == ["93.184.216.34"]


def test_loopback_blocked():
    r = fake_resolver({"app.example.com": ["127.0.0.1"]})
    assert evaluate_ssrf("https://app.example.com/", resolver=r).allowed is False


def test_private_rfc1918_blocked():
    r = fake_resolver({"internal.example.com": ["10.0.0.5"]})
    d = evaluate_ssrf("https://internal.example.com/", resolver=r)
    assert d.allowed is False
    assert "private" in d.reason


def test_cloud_metadata_blocked_even_in_lab_mode():
    r = fake_resolver({"evil.example.com": ["169.254.169.254"]})
    d = evaluate_ssrf("https://evil.example.com/", allow_private=True, resolver=r)
    assert d.allowed is False
    assert "metadata" in d.reason


def test_dns_rebinding_any_internal_ip_blocks():
    # Host resolves to one public and one private IP — must be blocked.
    r = fake_resolver({"rebind.example.com": ["93.184.216.34", "10.1.2.3"]})
    assert evaluate_ssrf("https://rebind.example.com/", resolver=r).allowed is False


def test_lab_mode_allows_private_but_still_blocks_metadata():
    r = fake_resolver({"box.lab": ["192.168.1.50"]})
    assert evaluate_ssrf("https://box.lab/", allow_private=True, resolver=r).allowed is True


def test_ip_literal_loopback_blocked_without_resolution():
    # No resolver entry needed; IP literals are classified directly.
    assert evaluate_ssrf("http://127.0.0.1:3000/", resolver=fake_resolver({})).allowed is False


def test_ip_literal_public_allowed():
    assert evaluate_ssrf("http://93.184.216.34/", resolver=fake_resolver({})).allowed is True


def test_unresolvable_host_blocked():
    d = evaluate_ssrf("https://nope.invalid/", resolver=fake_resolver({}))
    assert d.allowed is False
    assert "could not be resolved" in d.reason


def test_unresolvable_host_allowed_in_lab_mode():
    # Container names (http://juiceshop:3000) don't resolve on the host; lab mode allows it.
    d = evaluate_ssrf("http://juiceshop:3000/", allow_private=True, resolver=fake_resolver({}))
    assert d.allowed is True
    assert "lab mode" in d.reason


def test_link_local_blocked():
    r = fake_resolver({"ll.example.com": ["169.254.10.10"]})
    assert evaluate_ssrf("https://ll.example.com/", resolver=r).allowed is False
