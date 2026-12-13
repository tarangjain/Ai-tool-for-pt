"""Approval policy — maps a proposed action's risk to whether a human must approve it.

Default posture: only *passive* (SAFE) actions run without approval; anything that
actively touches the target needs an explicit human yes. Lab-only ``yolo`` mode
auto-approves everything the hard guards (scope/SSRF/shell) still allow.
"""

from __future__ import annotations

from dataclasses import dataclass

from vajra.models.schemas import RiskLevel

# Total ordering over risk levels.
_RISK_ORDER: dict[RiskLevel, int] = {
    RiskLevel.SAFE: 0,
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}


def risk_rank(risk: RiskLevel) -> int:
    return _RISK_ORDER[risk]


@dataclass(frozen=True)
class ApprovalPolicy:
    # Actions at or below this risk auto-approve; anything higher needs a human.
    auto_approve_max: RiskLevel = RiskLevel.SAFE
    # Lab mode: auto-approve everything the hard guards permit. Use only on systems
    # you fully own. Does NOT bypass scope, SSRF, or shell-command hard blocks.
    yolo: bool = False

    def requires_approval(self, risk: RiskLevel) -> bool:
        if self.yolo:
            return False
        return risk_rank(risk) > risk_rank(self.auto_approve_max)
