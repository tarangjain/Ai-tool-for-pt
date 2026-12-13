"""Render an assessment report as Markdown.

Confirmed findings (reproduced, evidence-backed — "No Exploit, No Report") are the
body of the report. Unvalidated candidates are listed separately and clearly marked
as *not yet confirmed*, so a reader never mistakes a scanner hit for a proven issue.
"""

from __future__ import annotations

from datetime import date

from vajra.core.blackboard import Blackboard
from vajra.models.schemas import Evidence, Finding, Severity

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 9))


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    return counts


def _finding_block(f: Finding, evidence_by_id: dict[str, Evidence]) -> str:
    lines = [f"### [{f.severity.value.upper()}] {f.title}", ""]
    meta = []
    if f.target:
        meta.append(f"**Target:** {f.target}")
    if f.cwe:
        meta.append(f"**CWE:** {f.cwe}")
    if f.owasp:
        meta.append(f"**OWASP:** {f.owasp}")
    if f.cvss_score is not None:
        meta.append(f"**CVSS:** {f.cvss_score}")
    if meta:
        lines += ["  ".join(meta), ""]
    if f.description:
        lines += [f.description, ""]
    if f.reproduction:
        lines += ["**Reproduction**", "", "```", f.reproduction, "```", ""]
    if f.remediation:
        lines += ["**Remediation**", "", f.remediation, ""]
    if f.evidence_ids:
        lines.append("**Evidence**")
        lines.append("")
        for eid in f.evidence_ids:
            ev = evidence_by_id.get(eid)
            if ev:
                lines.append(f"- `{ev.tool_name}` — sha256 `{ev.content_sha256[:16]}…`")
            else:
                lines.append(f"- evidence `{eid}`")
        lines.append("")
        for eid in f.evidence_ids:
            ev = evidence_by_id.get(eid)
            if ev and ev.has_screenshot:
                import base64

                caption = ("HTTP request/response (Burp-style)"
                           if ev.tool_name == "http-exchange" else "Proof-of-concept screenshot")
                b64 = base64.b64encode(ev.screenshot_png).decode("ascii")
                lines += [f"*{caption}:*", "",
                          f"![{caption} — {f.title}](data:image/png;base64,{b64})", ""]
    return "\n".join(lines)


def render_markdown(
    blackboard: Blackboard,
    *,
    title: str = "Web Application Security Assessment",
    client: str | None = None,
    audit_intact: bool | None = None,
    report_date: date | None = None,
) -> str:
    report_date = report_date or date.today()
    evidence_by_id = {e.id: e for e in blackboard.evidence}
    confirmed = _sorted(blackboard.reportable_findings())
    candidates = _sorted(blackboard.candidate_findings())

    out: list[str] = [f"# {title}", ""]
    out.append(f"**Date:** {report_date.isoformat()}  ")
    if client:
        out.append(f"**Client:** {client}  ")
    if blackboard.target:
        out.append(f"**Target:** {blackboard.target}  ")
    out.append("")

    # Executive summary
    out += ["## Executive summary", ""]
    counts = _severity_counts(confirmed)
    if confirmed:
        summary = ", ".join(f"{n} {sev}" for sev, n in counts.items())
        out.append(f"{len(confirmed)} confirmed finding(s): {summary}.")
    else:
        out.append("No findings were confirmed with reproducible evidence during this assessment.")
    if candidates:
        out.append(
            f"\n{len(candidates)} additional candidate(s) were flagged by scanners but "
            "**not yet validated** (see appendix)."
        )
    out.append("")

    if audit_intact is not None:
        state = "intact ✓" if audit_intact else "BROKEN ✗"
        out += [f"_Audit chain integrity: {state}._", ""]

    # Confirmed findings
    out += ["## Confirmed findings", ""]
    if confirmed:
        for f in confirmed:
            out.append(_finding_block(f, evidence_by_id))
    else:
        out += ["_None._", ""]

    # Candidates appendix
    if candidates:
        out += ["## Appendix: unvalidated candidates", ""]
        out += ["> These are scanner signals that still require validation before they can be",
                "> reported as vulnerabilities (\"No Exploit, No Report\").", ""]
        out += ["| Severity | Title | Target | CWE |", "| --- | --- | --- | --- |"]
        for f in candidates:
            out.append(f"| {f.severity.value} | {f.title} | {f.target} | {f.cwe or ''} |")
        out.append("")

    return "\n".join(out)
