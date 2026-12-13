"""Tests for the guarded executor spine, plus policy and audit-log behavior."""

from vajra.core.executor import OutcomeStatus, ToolExecutor
from vajra.models.schemas import RiskLevel, Scope
from vajra.safety.audit import AuditLog
from vajra.safety.policy import ApprovalPolicy


# --- fixtures ------------------------------------------------------------------

def public_resolver(host):
    # Everything resolves to a public IP so the SSRF guard allows it.
    return ["93.184.216.34"]


def fake_httpx_runner(argv, timeout):
    return 0, '{"url":"https://app.example.com","status_code":200,"title":"Shop"}\n', "", False


def fake_nuclei_runner(argv, timeout):
    line = (
        '{"template-id":"CVE-1","info":{"name":"RCE","severity":"high",'
        '"classification":{"cwe-id":["cwe-78"]}},"matched-at":"https://app.example.com/x"}\n'
    )
    return 0, line, "", False


def make_executor(**kwargs):
    scope = kwargs.pop("scope", Scope(in_scope=["*.example.com", "app.example.com"]))
    return ToolExecutor(scope, resolver=public_resolver, **kwargs)


# --- policy --------------------------------------------------------------------

def test_policy_auto_approves_safe_only():
    p = ApprovalPolicy()
    assert p.requires_approval(RiskLevel.SAFE) is False
    assert p.requires_approval(RiskLevel.MEDIUM) is True


def test_policy_yolo_approves_everything():
    p = ApprovalPolicy(yolo=True)
    assert p.requires_approval(RiskLevel.CRITICAL) is False


# --- executor happy path -------------------------------------------------------

def test_passive_tool_runs_without_approval():
    audit = AuditLog()
    ex = make_executor(audit=audit, runner=fake_httpx_runner)
    out = ex.run("httpx", "https://app.example.com")
    assert out.status is OutcomeStatus.COMPLETED
    assert out.evidence is not None
    assert out.evidence.content_sha256  # sealed
    assert out.parsed["hosts"][0]["title"] == "Shop"
    events = [e.event for e in audit.entries()]
    assert "auto_approved" in events
    assert "evidence_sealed" in events


def test_active_tool_requires_approval_and_can_be_denied():
    ex = make_executor(runner=fake_nuclei_runner, approval_fn=lambda inv: False)
    out = ex.run("nuclei", "https://app.example.com")
    assert out.status is OutcomeStatus.REJECTED
    assert "denied approval" in out.reason


def test_active_tool_runs_when_approved_and_yields_candidate_findings():
    ex = make_executor(
        runner=fake_nuclei_runner,
        policy=ApprovalPolicy(),
        approval_fn=lambda inv: True,
    )
    out = ex.run("nuclei", "https://app.example.com")
    assert out.completed
    assert out.candidate_findings
    assert out.candidate_findings[0]["cwe"] == "CWE-78"


# --- executor guard rejections -------------------------------------------------

def test_out_of_scope_rejected_before_execution():
    ran = []

    def spy_runner(argv, timeout):
        ran.append(argv)
        return 0, "", "", False

    ex = make_executor(runner=spy_runner)
    out = ex.run("httpx", "https://evil.com")
    assert out.status is OutcomeStatus.REJECTED
    assert "scope" in out.reason
    assert ran == []  # never reached the sandbox


def test_ssrf_blocked_target_rejected():
    ex = ToolExecutor(
        Scope(in_scope=["*.example.com"]),
        resolver=lambda host: ["127.0.0.1"],
        runner=fake_httpx_runner,
    )
    out = ex.run("httpx", "https://app.example.com")
    assert out.status is OutcomeStatus.REJECTED
    assert "ssrf" in out.reason


def test_unknown_tool_rejected():
    ex = make_executor()
    out = ex.run("sqlmap-9000", "https://app.example.com")
    assert out.status is OutcomeStatus.REJECTED
    assert "unknown tool" in out.reason


# --- audit integrity -----------------------------------------------------------

def test_audit_chain_verifies_and_detects_tampering():
    audit = AuditLog()
    ex = make_executor(audit=audit, runner=fake_httpx_runner)
    ex.run("httpx", "https://app.example.com")
    assert audit.verify() is True
    # Tamper with an entry's data; the chain must break.
    entries = audit.entries()
    object.__setattr__(entries[1], "data", {"tampered": True})
    assert audit.verify() is False


def test_audit_persists_to_file(tmp_path):
    log_file = tmp_path / "audit.jsonl"
    audit = AuditLog(path=log_file)
    ex = make_executor(audit=audit, runner=fake_httpx_runner)
    ex.run("httpx", "https://app.example.com")
    assert log_file.exists()
    assert log_file.read_text(encoding="utf-8").strip()
