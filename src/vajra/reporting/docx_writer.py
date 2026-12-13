"""Render an assessment report to DOCX (python-docx)."""

from __future__ import annotations

from vajra.core.blackboard import Blackboard
from vajra.models.schemas import Finding
from vajra.reporting.model import ReportData, collect

_SEV_RGB = {
    "critical": (0xB7, 0x1C, 0x1C),
    "high": (0xE6, 0x4A, 0x19),
    "medium": (0xF9, 0xA8, 0x25),
    "low": (0x2E, 0x7D, 0x32),
    "info": (0x60, 0x7D, 0x8B),
}


def _finding_heading(doc, f: Finding) -> None:
    from docx.shared import RGBColor

    h = doc.add_heading(level=2)
    run = h.add_run(f"[{f.severity.value.upper()}] {f.title}")
    rgb = _SEV_RGB.get(f.severity.value, (0, 0, 0))
    run.font.color.rgb = RGBColor(*rgb)


def render_docx(
    blackboard: Blackboard,
    path: str,
    *,
    title: str = "Web Application Security Assessment",
    client: str | None = None,
    audit_intact: bool | None = None,
) -> str:
    from docx import Document

    data: ReportData = collect(blackboard, title=title, client=client, audit_intact=audit_intact)
    doc = Document()

    doc.add_heading(data.title, level=0)
    doc.add_paragraph(f"Date: {data.report_date.isoformat()}")
    if data.client:
        doc.add_paragraph(f"Client: {data.client}")
    if data.target:
        doc.add_paragraph(f"Target: {data.target}")

    doc.add_heading("Executive summary", level=1)
    doc.add_paragraph(data.summary_line())
    if data.candidates:
        doc.add_paragraph(
            f"{len(data.candidates)} additional candidate(s) were flagged by scanners but "
            "not yet validated (see appendix)."
        )
    if data.audit_intact is not None:
        state = "intact" if data.audit_intact else "BROKEN"
        doc.add_paragraph(f"Audit chain integrity: {state}.")

    doc.add_heading("Confirmed findings", level=1)
    if not data.confirmed:
        doc.add_paragraph("None.")
    for f in data.confirmed:
        _finding_heading(doc, f)
        meta = []
        if f.target:
            meta.append(f"Target: {f.target}")
        if f.cwe:
            meta.append(f"CWE: {f.cwe}")
        if f.owasp:
            meta.append(f"OWASP: {f.owasp}")
        if f.cvss_score is not None:
            meta.append(f"CVSS: {f.cvss_score}")
        if meta:
            doc.add_paragraph("  |  ".join(meta))
        if f.description:
            doc.add_paragraph(f.description)
        if f.reproduction:
            doc.add_paragraph("Reproduction:", style="Intense Quote")
            doc.add_paragraph(f.reproduction)
        if f.remediation:
            doc.add_paragraph("Remediation:", style="Intense Quote")
            doc.add_paragraph(f.remediation)
        for eid in f.evidence_ids:
            ev = data.evidence_by_id.get(eid)
            if ev:
                doc.add_paragraph(f"Evidence: {ev.tool_name} — sha256 {ev.content_sha256[:16]}…",
                                  style="List Bullet")
        for eid in f.evidence_ids:
            ev = data.evidence_by_id.get(eid)
            if ev and ev.has_screenshot:
                from io import BytesIO

                from docx.shared import Inches

                caption = ("HTTP request/response (Burp-style):"
                           if ev.tool_name == "http-exchange" else "Proof-of-concept screenshot:")
                doc.add_paragraph(caption)
                doc.add_picture(BytesIO(ev.screenshot_png), width=Inches(6.0))

    if data.candidates:
        doc.add_heading("Appendix: unvalidated candidates", level=1)
        doc.add_paragraph('Scanner signals requiring validation ("No Exploit, No Report").')
        table = doc.add_table(rows=1, cols=4)
        table.style = "Light Grid Accent 1"
        hdr = table.rows[0].cells
        hdr[0].text, hdr[1].text, hdr[2].text, hdr[3].text = "Severity", "Title", "Target", "CWE"
        for f in data.candidates:
            row = table.add_row().cells
            row[0].text = f.severity.value
            row[1].text = f.title
            row[2].text = f.target
            row[3].text = f.cwe or ""

    doc.save(path)
    return path
