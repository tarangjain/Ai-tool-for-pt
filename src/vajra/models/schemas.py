"""Core data models for Vajra.

These are deliberately framework-agnostic (pure Pydantic) so the safety and model
layers can be imported and unit-tested without the AI/UI/engine stack installed.
"""

from __future__ import annotations

import hashlib
from datetime import date, datetime, timezone
from enum import Enum
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_id() -> str:
    return uuid4().hex


class Severity(str, Enum):
    """Finding severity, aligned with common reporting scales."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskLevel(str, Enum):
    """Risk classification for a proposed tool action (drives the approval policy)."""

    SAFE = "safe"          # passive, read-only (e.g. httpx GET, whatweb)
    LOW = "low"            # light active probing
    MEDIUM = "medium"      # active scanning (nuclei, ZAP active scan)
    HIGH = "high"          # intrusive / potentially state-changing (sqlmap, fuzzing writes)
    CRITICAL = "critical"  # exploitation / anything that could disrupt the target


class FindingStatus(str, Enum):
    """Lifecycle of a finding. A finding is only reportable once CONFIRMED."""

    CANDIDATE = "candidate"      # proposed by a scanner/agent, not yet validated
    VALIDATING = "validating"    # a validation attempt is in progress
    CONFIRMED = "confirmed"      # reproduced with evidence — "No Exploit, No Report" satisfied
    FALSE_POSITIVE = "false_positive"
    REJECTED = "rejected"


class Scope(BaseModel):
    """Engagement boundaries. Every tool executor re-checks targets against this in code.

    Patterns support:
      - exact host:            ``app.example.com``
      - wildcard subdomain:    ``*.example.com`` (matches sub.example.com, not example.com)
      - IPv4/IPv6 address:     ``203.0.113.10``
      - CIDR range:            ``203.0.113.0/24``
    ``out_of_scope`` always wins over ``in_scope`` (deny-by-default on conflict).
    """

    in_scope: list[str] = Field(default_factory=list)
    out_of_scope: list[str] = Field(default_factory=list)
    # Lab mode explicitly permits otherwise-blocked private/loopback ranges. Off by default.
    allow_private_ranges: bool = False

    @field_validator("in_scope", "out_of_scope", mode="before")
    @classmethod
    def _strip_entries(cls, value: list[str]) -> list[str]:
        if value is None:
            return []
        return [str(v).strip() for v in value if str(v).strip()]


class Engagement(BaseModel):
    """A signed authorization to test. No tool runs without one of these loaded."""

    id: str = Field(default_factory=_new_id)
    client_name: str
    title: str
    scope: Scope
    start_date: date
    end_date: date
    # Authorization is only valid when signed. `signature` holds the sign-off token/hash and
    # `authorized_by` names the person who granted permission.
    authorized_by: str | None = None
    signature: str | None = None
    created_at: datetime = Field(default_factory=_utcnow)

    @property
    def is_signed(self) -> bool:
        return bool(self.authorized_by and self.signature)

    def is_active_on(self, when: date | None = None) -> bool:
        when = when or _utcnow().date()
        return self.start_date <= when <= self.end_date


class ToolInvocation(BaseModel):
    """A single (proposed or executed) tool call — the atomic unit the policy engine gates."""

    id: str = Field(default_factory=_new_id)
    tool_name: str
    target: str
    arguments: dict = Field(default_factory=dict)
    risk: RiskLevel = RiskLevel.MEDIUM
    rationale: str | None = None  # why the agent wants to run this
    created_at: datetime = Field(default_factory=_utcnow)


class Evidence(BaseModel):
    """A tamper-evident record of tool output backing a finding.

    ``content_sha256`` lets the audit log and report generator prove the evidence
    has not been altered after capture.
    """

    id: str = Field(default_factory=_new_id)
    invocation_id: str | None = None
    tool_name: str
    target: str
    # Raw + parsed. Keep raw for reproducibility; parsed is structured for the report.
    raw_output: str = ""
    parsed: dict = Field(default_factory=dict)
    # Optional visual proof (PNG bytes). Excluded from serialization to keep state small.
    screenshot_png: bytes | None = Field(default=None, repr=False, exclude=True)
    content_sha256: str = ""
    captured_at: datetime = Field(default_factory=_utcnow)

    @property
    def has_screenshot(self) -> bool:
        return bool(self.screenshot_png)

    def seal(self) -> "Evidence":
        """Compute the content hash over the raw output (+ screenshot). Call once at capture."""
        h = hashlib.sha256()
        h.update(self.raw_output.encode("utf-8"))
        if self.screenshot_png:
            h.update(self.screenshot_png)
        self.content_sha256 = h.hexdigest()
        return self


class Finding(BaseModel):
    """A vulnerability finding. Only reportable once ``status == CONFIRMED`` with evidence."""

    id: str = Field(default_factory=_new_id)
    title: str
    severity: Severity = Severity.INFO
    status: FindingStatus = FindingStatus.CANDIDATE
    target: str = ""
    description: str = ""
    # Standards mapping for credible reports.
    cwe: str | None = None          # e.g. "CWE-89"
    owasp: str | None = None        # e.g. "A03:2021-Injection"
    cvss_vector: str | None = None  # e.g. "CVSS:3.1/AV:N/AC:L/..."
    cvss_score: float | None = None
    # Reproduction.
    reproduction: str = ""          # steps / PoC to reproduce
    remediation: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)

    @field_validator("cvss_score")
    @classmethod
    def _score_range(cls, value: float | None) -> float | None:
        if value is not None and not (0.0 <= value <= 10.0):
            raise ValueError("cvss_score must be between 0.0 and 10.0")
        return value

    @property
    def is_reportable(self) -> bool:
        """Enforces the 'No Exploit, No Report' rule at the type level."""
        return self.status == FindingStatus.CONFIRMED and bool(self.evidence_ids)
