"""Tests for the Markdown report generator."""

from vajra.core.blackboard import Blackboard
from vajra.models.schemas import Evidence, Finding, FindingStatus, Severity
from vajra.reporting import render_markdown


def _confirmed_finding(ev_id):
    return Finding(
        title="SQL injection in login",
        severity=Severity.CRITICAL,
        status=FindingStatus.CONFIRMED,
        target="https://app.example.com/login",
        cwe="CWE-89",
        owasp="A03:2021-Injection",
        cvss_score=9.8,
        reproduction="POST ' OR 1=1-- to /login",
        remediation="Use parameterized queries.",
        evidence_ids=[ev_id],
    )


def test_report_includes_confirmed_finding_and_evidence_hash():
    bb = Blackboard(target="https://app.example.com")
    ev = Evidence(tool_name="sqlmap", target="https://app.example.com/login",
                  raw_output="injectable").seal()
    bb.add_evidence(ev)
    bb.findings.append(_confirmed_finding(ev.id))

    md = render_markdown(bb, client="Acme", audit_intact=True)
    assert "# Web Application Security Assessment" in md
    assert "Acme" in md
    assert "SQL injection in login" in md
    assert "CWE-89" in md
    assert ev.content_sha256[:16] in md
    assert "intact" in md
    assert "1 confirmed finding" in md


def test_candidates_go_to_appendix_not_main_body():
    bb = Blackboard(target="https://app.example.com")
    bb.findings.append(
        Finding(title="Possible XSS", severity=Severity.MEDIUM,
                status=FindingStatus.CANDIDATE, target="https://app.example.com/search")
    )
    md = render_markdown(bb)
    assert "No findings were confirmed" in md
    assert "Appendix: unvalidated candidates" in md
    assert "Possible XSS" in md
    assert "No Exploit, No Report" in md


def test_empty_report_is_well_formed():
    md = render_markdown(Blackboard(target="https://app.example.com"))
    assert "Executive summary" in md
    assert "No findings were confirmed" in md
