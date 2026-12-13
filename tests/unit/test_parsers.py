"""Tests for deterministic tool-output parsers, using sample JSONL fixtures."""

from vajra.models.schemas import Severity
from vajra.tools.parsers import parse_httpx, parse_nuclei
from vajra.tools.registry import get_tool


HTTPX_SAMPLE = (
    '{"url":"https://app.example.com","status_code":200,"title":"Shop",'
    '"webserver":"nginx","tech":["Node.js","Express"]}\n'
    "not json — should be skipped\n"
    '{"url":"https://app.example.com/admin","status_code":403,"title":"Forbidden"}\n'
)

NUCLEI_SAMPLE = (
    '{"template-id":"CVE-2021-1234","info":{"name":"Example RCE","severity":"critical",'
    '"description":"boom","classification":{"cwe-id":["cwe-78"]}},'
    '"matched-at":"https://app.example.com/x","curl-command":"curl ..."}\n'
    '{"template-id":"tech-detect","info":{"name":"Nginx","severity":"info"},'
    '"host":"app.example.com"}\n'
)


def test_parse_httpx_skips_bad_lines():
    out = parse_httpx(HTTPX_SAMPLE)
    assert out["count"] == 2
    assert out["hosts"][0]["title"] == "Shop"
    assert "Express" in out["hosts"][0]["tech"]
    assert out["hosts"][1]["status_code"] == 403


def test_parse_nuclei_maps_severity_and_cwe():
    out = parse_nuclei(NUCLEI_SAMPLE)
    assert out["count"] == 2
    crit = out["findings"][0]
    assert crit["severity"] == Severity.CRITICAL.value
    assert crit["cwe"] == "CWE-78"
    assert crit["target"] == "https://app.example.com/x"
    info = out["findings"][1]
    assert info["severity"] == Severity.INFO.value


def test_parse_nuclei_empty():
    assert parse_nuclei("")["count"] == 0


def test_registry_build_args_are_pure():
    httpx = get_tool("httpx")
    args = httpx.build_args("https://app.example.com", {})
    assert "-u" in args and "https://app.example.com" in args
    assert "-json" in args

    nuclei = get_tool("nuclei")
    args = nuclei.build_args(
        "https://app.example.com", {"severity": ["high", "critical"], "rate_limit": 50}
    )
    assert "-severity" in args and "high,critical" in args
    assert "-rate-limit" in args and "50" in args


def test_registry_risk_metadata():
    assert get_tool("httpx").passive is True
    assert get_tool("nuclei").passive is False
