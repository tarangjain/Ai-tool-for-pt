"""Tests for the LangGraph agent loop, driven by a scripted fake LLM (no network)."""

import json
from types import SimpleNamespace

from vajra.core.blackboard import Blackboard
from vajra.core.engine import Engine
from vajra.core.executor import ToolExecutor
from vajra.core.llm import LLMClient
from vajra.models.schemas import Scope
from vajra.safety.policy import ApprovalPolicy


# --- fake LLM plumbing ---------------------------------------------------------

def _resp(content=None, tool_calls=None):
    msg = SimpleNamespace(content=content, tool_calls=tool_calls)
    return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


def _tc(name, args, cid="c1"):
    return SimpleNamespace(
        id=cid, function=SimpleNamespace(name=name, arguments=json.dumps(args))
    )


class ScriptedLLM:
    """Returns preset responses in order; records the messages it was called with."""

    def __init__(self, responses):
        self._responses = responses
        self.calls = []

    def __call__(self, **kwargs):
        self.calls.append(kwargs)
        return self._responses[len(self.calls) - 1]


# --- tool runners (stubbed container output) -----------------------------------

def stub_runner(argv, timeout):
    joined = " ".join(argv)
    if "httpx" in joined:
        return 0, '{"url":"http://localhost:3000","status_code":200,"title":"Juice Shop"}\n', "", False
    if "nuclei" in joined:
        return 0, (
            '{"template-id":"CVE-1","info":{"name":"Path Traversal","severity":"high",'
            '"classification":{"cwe-id":["cwe-22"]}},"matched-at":"http://localhost:3000/x"}\n'
        ), "", False
    return 0, "", "", False


def public_resolver(host):
    return ["93.184.216.34"]


def make_engine(script_responses, *, approval_fn=None, yolo=True, events=None, checkpointer=None):
    scope = Scope(in_scope=["localhost"], allow_private_ranges=True)
    executor = ToolExecutor(
        scope,
        policy=ApprovalPolicy(yolo=yolo),
        approval_fn=approval_fn,
        runner=stub_runner,
        resolver=public_resolver,
    )
    llm = LLMClient(completion_fn=ScriptedLLM(script_responses))
    bb = Blackboard()
    on_event = None
    if events is not None:
        on_event = lambda kind, payload: events.append((kind, payload))  # noqa: E731
    return Engine(executor, llm, bb, on_event=on_event, max_steps=8, checkpointer=checkpointer), bb


# --- tests ---------------------------------------------------------------------

def test_full_loop_runs_tools_and_collects_finding():
    events = []
    engine, bb = make_engine(
        [
            _resp(tool_calls=[_tc("run_httpx", {"target": "http://localhost:3000"})]),
            _resp(tool_calls=[_tc("run_nuclei", {"target": "http://localhost:3000",
                                                 "severity": ["high", "critical"]})]),
            _resp(tool_calls=[_tc("finish", {"summary": "Found a path traversal candidate."})]),
        ],
        events=events,
    )
    final = engine.run("http://localhost:3000")

    assert final["done"] is True
    assert "path traversal" in final["finish_summary"].lower()
    # a candidate finding was lifted onto the blackboard, backed by evidence
    assert len(bb.candidate_findings()) == 1
    assert bb.candidate_findings()[0].cwe == "CWE-22"
    assert len(bb.evidence) == 2  # httpx + nuclei
    # events were emitted for the UI to stream
    kinds = [k for k, _ in events]
    assert "tool_result" in kinds and "finding" in kinds and "finish" in kinds


def test_finding_requires_validation_before_reportable():
    engine, bb = make_engine(
        [
            _resp(tool_calls=[_tc("run_nuclei", {"target": "http://localhost:3000"})]),
            _resp(tool_calls=[_tc("finish", {"summary": "done"})]),
        ]
    )
    engine.run("http://localhost:3000")
    # candidate exists, but nothing is reportable yet ("No Exploit, No Report")
    assert bb.candidate_findings()
    assert bb.reportable_findings() == []


def test_denied_approval_blocks_tool_and_loop_adapts():
    engine, bb = make_engine(
        [
            _resp(tool_calls=[_tc("run_nuclei", {"target": "http://localhost:3000"})]),
            _resp(tool_calls=[_tc("finish", {"summary": "blocked, nothing to report"})]),
        ],
        approval_fn=lambda inv: False,
        yolo=False,
    )
    final = engine.run("http://localhost:3000")
    assert final["done"] is True
    assert bb.findings == []  # nothing ran, so nothing found


def test_out_of_scope_target_is_rejected_and_fed_back():
    engine, bb = make_engine(
        [
            _resp(tool_calls=[_tc("run_httpx", {"target": "http://evil.com"})]),
            _resp(tool_calls=[_tc("finish", {"summary": "target was out of scope"})]),
        ]
    )
    engine.run("http://localhost:3000")
    # the tool observation fed back to the LLM should mention rejection
    assert any("rejected" in o or "scope" in o for o in bb.observations)


def test_plain_text_response_ends_loop():
    engine, bb = make_engine([_resp(content="I have no safe action to take.")])
    final = engine.run("http://localhost:3000")
    assert final["done"] is True
    assert "no safe action" in final["finish_summary"].lower()


def test_sqlite_checkpointer_persists_session(tmp_path):
    from vajra.core.engine import sqlite_checkpointer

    db = str(tmp_path / "sessions.db")
    engine, _ = make_engine(
        [
            _resp(tool_calls=[_tc("run_httpx", {"target": "http://localhost:3000"})]),
            _resp(tool_calls=[_tc("finish", {"summary": "done"})]),
        ],
        checkpointer=sqlite_checkpointer(db),
    )
    engine.run("http://localhost:3000", thread_id="sess-1")

    # A fresh engine pointed at the same DB can read back the saved session state.
    reopened = sqlite_checkpointer(db)
    engine2, _ = make_engine([_resp(content="noop")], checkpointer=reopened)
    snapshot = engine2._graph.get_state({"configurable": {"thread_id": "sess-1"}})
    assert snapshot.values.get("done") is True
    assert len(snapshot.values.get("messages", [])) > 0
