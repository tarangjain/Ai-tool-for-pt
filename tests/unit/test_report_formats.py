"""Tests for DOCX and PDF report rendering (and the extension dispatcher)."""

from vajra.core.blackboard import Blackboard
from vajra.models.schemas import Evidence, Finding, FindingStatus, Severity
from vajra.reporting import write_report


def _populated_blackboard():
    bb = Blackboard(target="https://app.example.com")
    ev = Evidence(tool_name="validator", target="https://app.example.com/login",
                  raw_output="root:x:0:0:").seal()
    bb.add_evidence(ev)
    bb.findings.append(Finding(
        title="Path Traversal", severity=Severity.HIGH, status=FindingStatus.CONFIRMED,
        target="https://app.example.com/f", cwe="CWE-22",
        reproduction="GET /../../etc/passwd", remediation="Canonicalize paths.",
        evidence_ids=[ev.id]))
    bb.findings.append(Finding(
        title="Possible XSS", severity=Severity.MEDIUM, status=FindingStatus.CANDIDATE,
        target="https://app.example.com/search"))
    return bb


def test_write_docx(tmp_path):
    from docx import Document

    path = str(tmp_path / "r.docx")
    write_report(_populated_blackboard(), path, client="Acme", audit_intact=True)
    doc = Document(path)
    text = "\n".join(p.text for p in doc.paragraphs)
    assert "Web Application Security Assessment" in text
    assert "Path Traversal" in text
    assert "CWE-22" in text
    # candidate went to the appendix table, not the confirmed body paragraphs
    assert any("Possible XSS" in c.text for t in doc.tables for row in t.rows for c in row.cells)


def test_write_pdf(tmp_path):
    path = str(tmp_path / "r.pdf")
    write_report(_populated_blackboard(), path, client="Acme", audit_intact=True)
    with open(path, "rb") as fh:
        head = fh.read(5)
    assert head == b"%PDF-"  # valid PDF signature
    assert (tmp_path / "r.pdf").stat().st_size > 800


def test_write_markdown_default(tmp_path):
    path = str(tmp_path / "r.md")
    write_report(_populated_blackboard(), path, audit_intact=True)
    content = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "# Web Application Security Assessment" in content
    assert "Path Traversal" in content
