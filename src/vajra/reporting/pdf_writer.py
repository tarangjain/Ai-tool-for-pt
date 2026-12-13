"""Render an assessment report to PDF (reportlab — pure Python, no system deps)."""

from __future__ import annotations

from html import escape

from vajra.core.blackboard import Blackboard
from vajra.reporting.model import ReportData, collect

_SEV_HEX = {
    "critical": "#b71c1c",
    "high": "#e64a19",
    "medium": "#f9a825",
    "low": "#2e7d32",
    "info": "#607d8b",
}


def render_pdf(
    blackboard: Blackboard,
    path: str,
    *,
    title: str = "Web Application Security Assessment",
    client: str | None = None,
    audit_intact: bool | None = None,
) -> str:
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import (
        Image,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )
    from reportlab.lib import colors
    from reportlab.lib.utils import ImageReader

    data: ReportData = collect(blackboard, title=title, client=client, audit_intact=audit_intact)
    styles = getSampleStyleSheet()
    mono = ParagraphStyle("mono", parent=styles["Code"], fontSize=8, leading=10, alignment=TA_LEFT)
    body = styles["BodyText"]
    story = []

    story.append(Paragraph(escape(data.title), styles["Title"]))
    meta = f"Date: {data.report_date.isoformat()}"
    if data.client:
        meta += f" &nbsp;|&nbsp; Client: {escape(data.client)}"
    if data.target:
        meta += f" &nbsp;|&nbsp; Target: {escape(data.target)}"
    story.append(Paragraph(meta, body))
    story.append(Spacer(1, 0.2 * inch))

    story.append(Paragraph("Executive summary", styles["Heading1"]))
    story.append(Paragraph(escape(data.summary_line()), body))
    if data.candidates:
        story.append(Paragraph(
            f"{len(data.candidates)} additional candidate(s) were flagged by scanners but "
            "not yet validated (see appendix).", body))
    if data.audit_intact is not None:
        story.append(Paragraph(
            f"<i>Audit chain integrity: {'intact' if data.audit_intact else 'BROKEN'}.</i>", body))
    story.append(Spacer(1, 0.15 * inch))

    story.append(Paragraph("Confirmed findings", styles["Heading1"]))
    if not data.confirmed:
        story.append(Paragraph("None.", body))
    for f in data.confirmed:
        color = _SEV_HEX.get(f.severity.value, "#000000")
        story.append(Paragraph(
            f'<font color="{color}"><b>[{f.severity.value.upper()}] {escape(f.title)}</b></font>',
            styles["Heading2"]))
        bits = []
        if f.target:
            bits.append(f"Target: {escape(f.target)}")
        if f.cwe:
            bits.append(f"CWE: {f.cwe}")
        if f.owasp:
            bits.append(f"OWASP: {escape(f.owasp)}")
        if f.cvss_score is not None:
            bits.append(f"CVSS: {f.cvss_score}")
        if bits:
            story.append(Paragraph(" &nbsp;|&nbsp; ".join(bits), body))
        if f.description:
            story.append(Paragraph(escape(f.description), body))
        if f.reproduction:
            story.append(Paragraph("<b>Reproduction</b>", body))
            story.append(Paragraph(escape(f.reproduction).replace("\n", "<br/>"), mono))
        if f.remediation:
            story.append(Paragraph("<b>Remediation</b>", body))
            story.append(Paragraph(escape(f.remediation), body))
        for eid in f.evidence_ids:
            ev = data.evidence_by_id.get(eid)
            if ev:
                story.append(Paragraph(
                    f"• Evidence: {escape(ev.tool_name)} — sha256 {ev.content_sha256[:16]}…", body))
        for eid in f.evidence_ids:
            ev = data.evidence_by_id.get(eid)
            if ev and ev.has_screenshot:
                from io import BytesIO

                caption = ("HTTP request/response (Burp-style)"
                           if ev.tool_name == "http-exchange" else "Proof-of-concept screenshot")
                story.append(Paragraph(f"<b>{caption}</b>", body))
                reader = ImageReader(BytesIO(ev.screenshot_png))
                iw, ih = reader.getSize()
                max_w = 6.0 * inch
                w = min(max_w, iw)
                h = w * ih / iw
                story.append(Image(BytesIO(ev.screenshot_png), width=w, height=h))
        story.append(Spacer(1, 0.12 * inch))

    if data.candidates:
        story.append(Paragraph("Appendix: unvalidated candidates", styles["Heading1"]))
        story.append(Paragraph(
            'Scanner signals requiring validation ("No Exploit, No Report").', body))
        rows = [["Severity", "Title", "Target", "CWE"]]
        for f in data.candidates:
            rows.append([f.severity.value, f.title, f.target, f.cwe or ""])
        table = Table(rows, colWidths=[0.9 * inch, 2.6 * inch, 2.4 * inch, 0.9 * inch])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#37474f")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(table)

    SimpleDocTemplate(path, pagesize=letter,
                      title=data.title).build(story)
    return path
