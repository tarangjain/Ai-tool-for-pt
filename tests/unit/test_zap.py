"""Tests for the ZAP scanner + alert parser, using a fake ZAP API client."""

import json

from vajra.models.schemas import Severity
from vajra.tools.registry import get_tool
from vajra.tools.zap import ZapScanner, parse_zap_alerts, parse_zap_stdout


class FakeSpider:
    def __init__(self, statuses):
        self._statuses = list(statuses)
        self.scanned = None

    def scan(self, target):
        self.scanned = target
        return "0"

    def status(self, scan_id):
        return self._statuses.pop(0) if self._statuses else "100"


class FakeAscan(FakeSpider):
    pass


class FakeCore:
    def __init__(self, alerts):
        self._alerts = alerts
        self.baseurl = None

    def alerts(self, baseurl=None):
        self.baseurl = baseurl
        return self._alerts


class FakeZap:
    def __init__(self, alerts, spider_statuses=("50", "100"), ascan_statuses=("30", "100")):
        self.spider = FakeSpider(spider_statuses)
        self.ascan = FakeAscan(ascan_statuses)
        self.core = FakeCore(alerts)


ALERTS = [
    {
        "alert": "SQL Injection",
        "risk": "High",
        "confidence": "Medium",
        "url": "https://app.example.com/search",
        "description": "SQLi in q param",
        "solution": "Parameterize queries",
        "cweid": "89",
    },
    {
        "alert": "X-Content-Type-Options missing",
        "risk": "Low",
        "url": "https://app.example.com/",
        "cweid": "-1",
    },
]


def test_scanner_polls_and_returns_alerts():
    zap = FakeZap(ALERTS)
    scanner = ZapScanner(zap, poll_interval=0.0, sleep=lambda _: None)
    result = scanner.scan("https://app.example.com", timeout_s=10)
    assert zap.spider.scanned == "https://app.example.com"
    assert zap.core.baseurl == "https://app.example.com"
    assert len(result["alerts"]) == 2


def test_parse_maps_risk_and_cwe():
    parsed = parse_zap_alerts({"alerts": ALERTS})
    assert parsed["count"] == 2
    sqli = parsed["findings"][0]
    assert sqli["severity"] == Severity.HIGH.value
    assert sqli["cwe"] == "CWE-89"
    assert sqli["remediation"] == "Parameterize queries"
    # cweid of -1 becomes None
    assert parsed["findings"][1]["cwe"] is None
    assert parsed["findings"][1]["severity"] == Severity.LOW.value


def test_parse_stdout_roundtrip_and_empty():
    stdout = json.dumps({"alerts": ALERTS})
    assert parse_zap_stdout(stdout)["count"] == 2
    assert parse_zap_stdout("")["count"] == 0
    assert parse_zap_stdout("not json")["count"] == 0


def test_zap_registered_as_service_tool():
    spec = get_tool("zap")
    assert spec.run is not None        # service-mode runner
    assert spec.build_args is None     # not a Docker one-shot tool
    assert spec.passive is False
