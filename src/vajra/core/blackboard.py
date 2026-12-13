"""Shared assessment state — the 'blackboard'.

Agents (currently one, later a swarm) coordinate by reading and writing here rather
than passing everything through the conversation. It accumulates evidence and
findings and is the single source the report is generated from.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vajra.models.schemas import Evidence, Finding, FindingStatus


@dataclass
class Blackboard:
    engagement_id: str | None = None
    target: str = ""
    evidence: list[Evidence] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    observations: list[str] = field(default_factory=list)

    def add_evidence(self, ev: Evidence) -> None:
        self.evidence.append(ev)

    def add_observation(self, text: str) -> None:
        self.observations.append(text)

    def upsert_finding(self, finding: Finding) -> Finding:
        """Add a finding, de-duplicating on (title, target)."""
        for existing in self.findings:
            if existing.title == finding.title and existing.target == finding.target:
                return existing
        self.findings.append(finding)
        return finding

    def candidate_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.status == FindingStatus.CANDIDATE]

    def confirmed_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.status == FindingStatus.CONFIRMED]

    def reportable_findings(self) -> list[Finding]:
        """Only CONFIRMED findings with evidence — the 'No Exploit, No Report' set."""
        return [f for f in self.findings if f.is_reportable]
