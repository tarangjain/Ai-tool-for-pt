"""Tests for the scope guard — the deny-by-default engagement boundary."""

import pytest

from vajra.models.schemas import Scope
from vajra.safety.scope import extract_host, is_in_scope


@pytest.mark.parametrize(
    "target,expected",
    [
        ("https://app.example.com/login?x=1", "app.example.com"),
        ("http://user:pass@app.example.com:8443/", "app.example.com"),
        ("app.example.com", "app.example.com"),
        ("app.example.com:3000", "app.example.com"),
        ("APP.Example.COM", "app.example.com"),
        ("https://[2001:db8::1]:443/", "2001:db8::1"),
        ("203.0.113.10", "203.0.113.10"),
    ],
)
def test_extract_host(target, expected):
    assert extract_host(target) == expected


@pytest.mark.parametrize("bad", ["", "   ", "http://", "///path"])
def test_extract_host_invalid(bad):
    with pytest.raises(ValueError):
        extract_host(bad)


def test_exact_domain_in_scope():
    scope = Scope(in_scope=["app.example.com"])
    assert is_in_scope("https://app.example.com/x", scope).allowed is True


def test_domain_not_in_scope_denied_by_default():
    scope = Scope(in_scope=["app.example.com"])
    d = is_in_scope("https://evil.com/", scope)
    assert d.allowed is False
    assert "deny by default" in d.reason


def test_out_of_scope_wins_over_in_scope():
    scope = Scope(in_scope=["*.example.com"], out_of_scope=["admin.example.com"])
    assert is_in_scope("https://admin.example.com/", scope).allowed is False
    assert is_in_scope("https://shop.example.com/", scope).allowed is True


def test_wildcard_matches_subdomains_not_apex():
    scope = Scope(in_scope=["*.example.com"])
    assert is_in_scope("https://a.example.com/", scope).allowed is True
    assert is_in_scope("https://a.b.example.com/", scope).allowed is True
    # apex must NOT match a *.example.com wildcard
    assert is_in_scope("https://example.com/", scope).allowed is False


def test_wildcard_does_not_match_sibling_domain():
    scope = Scope(in_scope=["*.example.com"])
    assert is_in_scope("https://example.com.evil.com/", scope).allowed is False


def test_ip_literal_in_scope():
    scope = Scope(in_scope=["203.0.113.10"])
    assert is_in_scope("http://203.0.113.10:8080/", scope).allowed is True
    assert is_in_scope("http://203.0.113.11/", scope).allowed is False


def test_cidr_range_in_scope():
    scope = Scope(in_scope=["203.0.113.0/24"])
    assert is_in_scope("http://203.0.113.55/", scope).allowed is True
    assert is_in_scope("http://203.0.114.55/", scope).allowed is False


def test_cidr_does_not_match_domain():
    scope = Scope(in_scope=["203.0.113.0/24"])
    assert is_in_scope("https://app.example.com/", scope).allowed is False


def test_invalid_target_denied():
    scope = Scope(in_scope=["*.example.com"])
    assert is_in_scope("", scope).allowed is False
