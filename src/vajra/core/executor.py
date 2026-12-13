"""The guarded executor — the single path from a proposed tool call to evidence.

This is the spine of Vajra. The LLM may only ask to run a *registered* tool against
a target with declared options; everything else is enforced here, deterministically:

    registry lookup
      -> scope check          (vajra.safety.scope)
      -> SSRF check           (vajra.safety.ssrf)
      -> risk/approval gate   (vajra.safety.policy + human approval callback)
      -> sandboxed execution  (vajra.sandbox)
      -> deterministic parse  (vajra.tools.parsers)
      -> sealed evidence      (vajra.models.Evidence)

Every step is written to the tamper-evident audit log.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from vajra.models.schemas import Evidence, RiskLevel, Scope, ToolInvocation
from vajra.safety.audit import AuditLog
from vajra.safety.policy import ApprovalPolicy
from vajra.safety.scope import is_in_scope
from vajra.safety.ssrf import Resolver, evaluate_ssrf
from vajra.sandbox.docker_exec import Runner, SandboxLimits, SandboxResult, run_sandboxed
from vajra.tools.registry import get_tool

# Called when an action needs a human decision. Returns True to approve.
ApprovalCallback = Callable[[ToolInvocation], bool]


class OutcomeStatus(str, Enum):
    COMPLETED = "completed"
    REJECTED = "rejected"   # blocked by a guard or denied approval
    ERROR = "error"


@dataclass
class ExecutionOutcome:
    status: OutcomeStatus
    invocation: ToolInvocation
    reason: str = ""
    evidence: Evidence | None = None
    parsed: dict[str, Any] = field(default_factory=dict)
    candidate_findings: list[dict[str, Any]] = field(default_factory=list)
    sandbox_result: SandboxResult | None = None

    @property
    def completed(self) -> bool:
        return self.status == OutcomeStatus.COMPLETED


def _deny_all(_: ToolInvocation) -> bool:
    return False


class ToolExecutor:
    def __init__(
        self,
        scope: Scope,
        *,
        policy: ApprovalPolicy | None = None,
        audit: AuditLog | None = None,
        approval_fn: ApprovalCallback | None = None,
        limits: SandboxLimits | None = None,
        runner: Runner | None = None,
        resolver: Resolver | None = None,
        auth: Any = None,
    ) -> None:
        self.scope = scope
        self.policy = policy or ApprovalPolicy()
        self.audit = audit or AuditLog()
        self.approval_fn = approval_fn or _deny_all
        self.limits = limits or SandboxLimits()
        self._runner = runner
        self._resolver = resolver
        # AuthContext (optional): injected into executed requests, never into the audit.
        self._auth = auth

    def _reject(self, inv: ToolInvocation, reason: str) -> ExecutionOutcome:
        self.audit.append("rejected", {"invocation": inv.id, "tool": inv.tool_name, "reason": reason})
        return ExecutionOutcome(status=OutcomeStatus.REJECTED, invocation=inv, reason=reason)

    def run(
        self,
        tool_name: str,
        target: str,
        options: dict[str, Any] | None = None,
        *,
        rationale: str | None = None,
    ) -> ExecutionOutcome:
        options = options or {}

        # 0) Registry lookup — the LLM cannot invent tools.
        try:
            spec = get_tool(tool_name)
        except KeyError:
            inv = ToolInvocation(tool_name=tool_name, target=target, arguments=options)
            return self._reject(inv, f"unknown tool '{tool_name}'")

        inv = ToolInvocation(
            tool_name=tool_name, target=target, arguments=options,
            risk=spec.risk, rationale=rationale,
        )
        self.audit.append(
            "tool_proposed",
            {"invocation": inv.id, "tool": tool_name, "target": target,
             "risk": spec.risk.value, "rationale": rationale},
        )

        # 1) Scope — hard code invariant.
        scope_d = is_in_scope(target, self.scope)
        if not scope_d.allowed:
            return self._reject(inv, f"scope: {scope_d.reason}")
        self.audit.append("scope_ok", {"invocation": inv.id, "host": scope_d.host})

        # 2) SSRF / internal-range guard.
        ssrf_d = evaluate_ssrf(
            target,
            allow_private=self.scope.allow_private_ranges,
            resolver=self._resolver,
        )
        if not ssrf_d.allowed:
            return self._reject(inv, f"ssrf: {ssrf_d.reason}")
        self.audit.append("ssrf_ok", {"invocation": inv.id, "resolved": ssrf_d.resolved_ips})

        # 3) Risk / approval gate.
        if self.policy.requires_approval(spec.risk):
            self.audit.append("approval_required", {"invocation": inv.id, "risk": spec.risk.value})
            approved = bool(self.approval_fn(inv))
            self.audit.append(
                "approved" if approved else "denied", {"invocation": inv.id}
            )
            if not approved:
                return self._reject(inv, "human denied approval")
        else:
            self.audit.append("auto_approved", {"invocation": inv.id, "risk": spec.risk.value})

        # 4) Execution — service-based tools (e.g. ZAP) override the Docker path.
        #    Auth headers are merged into a local copy only (kept out of the audited options).
        exec_options = options
        if self._auth is not None and not self._auth.is_empty():
            merged = {**(options.get("headers") or {}), **self._auth.effective_headers()}
            exec_options = {**options, "headers": merged}
        try:
            if spec.run is not None and self._runner is None:
                result = spec.run(target, exec_options, self.limits)
            else:
                args = spec.build_args(target, exec_options) if spec.build_args else []
                volume_flags: list[str] = []
                for vol in spec.volumes:
                    volume_flags += ["-v", vol]
                result = run_sandboxed(
                    spec.image, args, self.limits, runner=self._runner,
                    extra_flags=volume_flags or None,
                )
        except Exception as exc:  # noqa: BLE001 — surface any executor failure as ERROR
            self.audit.append("error", {"invocation": inv.id, "error": str(exc)})
            return ExecutionOutcome(status=OutcomeStatus.ERROR, invocation=inv, reason=str(exc))

        self.audit.append(
            "executed",
            {"invocation": inv.id, "exit_code": result.exit_code,
             "timed_out": result.timed_out, "duration_s": result.duration_s},
        )

        # 5) Deterministic parse + 6) sealed evidence.
        parsed = spec.parse(result.stdout)
        evidence = Evidence(
            invocation_id=inv.id, tool_name=tool_name, target=target,
            raw_output=result.stdout, parsed=parsed,
        ).seal()
        self.audit.append(
            "evidence_sealed",
            {"invocation": inv.id, "evidence": evidence.id, "sha256": evidence.content_sha256},
        )

        candidate_findings = parsed.get("findings", []) if isinstance(parsed, dict) else []
        return ExecutionOutcome(
            status=OutcomeStatus.COMPLETED,
            invocation=inv,
            evidence=evidence,
            parsed=parsed,
            candidate_findings=candidate_findings,
            sandbox_result=result,
        )
