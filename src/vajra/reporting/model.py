"""Shared report data model — one structured view of the blackboard that every
renderer (Markdown, DOCX, PDF) consumes, so the three formats never drift."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

from vajra.core.blackboard import Blackboard
from vajra.models.schemas import Evidence, Finding, Severity

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def sort_by_severity(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))


@dataclass
class ReportData:
    title: str
    client: str | None
    target: str
    report_date: date
    audit_intact: bool | None
    confirmed: list[Finding]
    candidates: list[Finding]
    evidence_by_id: dict[str, Evidence]

    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.confirmed:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts

    def summary_line(self) -> str:
        if not self.confirmed:
            return "No findings were confirmed with reproducible evidence during this assessment."
        parts = ", ".join(f"{n} {sev}" for sev, n in self.severity_counts().items())
        return f"{len(self.confirmed)} confirmed finding(s): {parts}."


def collect(
    blackboard: Blackboard,
    *,
    title: str = "Web Application Security Assessment",
    client: str | None = None,
    audit_intact: bool | None = None,
    report_date: date | None = None,
) -> ReportData:
    return ReportData(
        title=title,
        client=client,
        target=blackboard.target,
        report_date=report_date or date.today(),
        audit_intact=audit_intact,
        confirmed=sort_by_severity(blackboard.reportable_findings()),
        candidates=sort_by_severity(blackboard.candidate_findings()),
        evidence_by_id={e.id: e for e in blackboard.evidence},
    )
