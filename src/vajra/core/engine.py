"""The agent loop — PLAN → ACT → OBSERVE — built on LangGraph.

A LangGraph ``StateGraph`` gives us a resumable, checkpointed loop:

    agent  ──(tool calls)──▶  tools  ──▶  agent  ──(finish / none / limit)──▶  END

The ``agent`` node calls the LLM (via :class:`vajra.core.llm.LLMClient`); the ``tools``
node runs each proposed call through the guarded :class:`~vajra.core.executor.ToolExecutor`,
which is where scope/SSRF/approval enforcement lives. The LLM only ever *proposes* —
it cannot bypass a single guard.
"""

from __future__ import annotations

import json
import operator
from collections.abc import Callable
from typing import Annotated, Any, TypedDict

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph

try:  # optional: resumable sessions persisted to disk
    from langgraph.checkpoint.sqlite import SqliteSaver
except ImportError:  # pragma: no cover - sqlite checkpointer is an optional dep
    SqliteSaver = None  # type: ignore[assignment,misc]

from vajra.core.blackboard import Blackboard
from vajra.core.executor import ExecutionOutcome, OutcomeStatus, ToolExecutor
from vajra.core.llm import (
    AssistantTurn,
    LLMClient,
    build_tool_schemas,
    tool_name_to_registry,
)
from vajra.models.schemas import Finding, FindingStatus, Severity

EventEmitter = Callable[[str, dict[str, Any]], None]

SYSTEM_PROMPT = """You are Vajra, an authorized web-application penetration-testing agent.

Rules you must follow:
- You are testing ONLY the target and scope given to you, under written authorization.
- You act by calling the provided tools. You never receive a raw shell; you may only
  choose a registered tool and its declared options.
- Every action is independently checked for scope and SSRF safety and may require human
  approval. If a call is rejected, adapt — do not retry the same blocked action.
- Work in phases, low-impact first:
    1. Recon / attack surface — subfinder (subdomains), nmap (ports/services), katana (crawl).
    2. Fingerprint — httpx, whatweb, wafw00f (identify tech, CMS, WAF).
    3. Vulnerability scan — nuclei, and DAST (burp if configured, else zap). For a WordPress
       target use wpscan; for TLS use testssl; for hidden paths use gobuster.
    4. Targeted checks — sqlmap (SQLi), dalfox (XSS), nikto (server misconfig).
  Prefer passive/low-risk tools before active ones; pick the tool that fits the target.
- A scanner hit is only a CANDIDATE. Do not claim a vulnerability is confirmed without
  validating evidence ("No Exploit, No Report").
- When no further useful action remains, call `finish` with a concise summary.
Be methodical and concise in your reasoning."""


class AgentState(TypedDict):
    messages: Annotated[list[dict[str, Any]], operator.add]
    target: str
    step: int
    done: bool
    finish_summary: str


def _summarize_outcome(outcome: ExecutionOutcome) -> str:
    """Compact, token-cheap observation string fed back to the LLM."""
    if outcome.status is not OutcomeStatus.COMPLETED:
        return f"{outcome.status.value}: {outcome.reason}"
    parsed = outcome.parsed or {}
    if "hosts" in parsed:
        titles = [h.get("title") for h in parsed["hosts"]]
        return f"probed {parsed.get('count', 0)} host(s); titles={titles}"
    if "findings" in parsed:
        items = [f"[{f['severity']}] {f['title']}" for f in parsed["findings"]]
        return f"{parsed.get('count', 0)} candidate finding(s): {items}"
    return "completed"


def sqlite_checkpointer(db_path: str):
    """A LangGraph checkpointer that persists sessions to ``db_path`` (resumable across restarts)."""
    if SqliteSaver is None:  # pragma: no cover
        raise RuntimeError("langgraph-checkpoint-sqlite is not installed")
    import sqlite3

    # check_same_thread=False: the engine runs on a worker thread in the UI.
    conn = sqlite3.connect(db_path, check_same_thread=False)
    return SqliteSaver(conn)


class Engine:
    def __init__(
        self,
        executor: ToolExecutor,
        llm: LLMClient,
        blackboard: Blackboard,
        *,
        on_event: EventEmitter | None = None,
        max_steps: int = 12,
        checkpointer=None,
    ) -> None:
        self.executor = executor
        self.llm = llm
        self.blackboard = blackboard
        self.on_event = on_event or (lambda *_: None)
        self.max_steps = max_steps
        # In-memory by default; pass sqlite_checkpointer(path) for durable sessions.
        self.checkpointer = checkpointer or InMemorySaver()
        self.tool_schemas = build_tool_schemas()
        self._graph = self._build_graph()

    # --- nodes ----------------------------------------------------------------

    def _agent_node(self, state: AgentState) -> dict[str, Any]:
        turn: AssistantTurn = self.llm.chat(state["messages"], tools=self.tool_schemas)
        if turn.content:
            self.on_event("assistant", {"text": turn.content})

        assistant_msg: dict[str, Any] = {"role": "assistant", "content": turn.content or ""}
        if turn.tool_calls:
            assistant_msg["tool_calls"] = [
                {
                    "id": tc.id or f"call_{i}",
                    "type": "function",
                    "function": {"name": tc.name, "arguments": json.dumps(tc.arguments)},
                }
                for i, tc in enumerate(turn.tool_calls)
            ]

        update: dict[str, Any] = {"messages": [assistant_msg], "step": state["step"] + 1}

        finish = next((tc for tc in turn.tool_calls if tc.name == "finish"), None)
        if finish is not None:
            update["done"] = True
            update["finish_summary"] = finish.arguments.get("summary", "")
            self.on_event("finish", {"summary": update["finish_summary"]})
        elif not turn.tool_calls:
            # A plain text response with no tool call also ends the loop.
            update["done"] = True
            update["finish_summary"] = turn.content or ""
        return update

    def _tools_node(self, state: AgentState) -> dict[str, Any]:
        last = state["messages"][-1]
        target = state["target"]
        tool_msgs: list[dict[str, Any]] = []

        for call in last.get("tool_calls", []):
            call_id = call["id"]
            fn = call["function"]
            tool_name = tool_name_to_registry(fn["name"])
            if tool_name is None:  # 'finish' handled in agent node
                continue
            try:
                args = json.loads(fn["arguments"]) if fn.get("arguments") else {}
            except json.JSONDecodeError:
                args = {}
            call_target = args.pop("target", target)

            self.on_event("tool_proposed", {"tool": tool_name, "target": call_target, "options": args})
            outcome = self.executor.run(tool_name, call_target, args)
            summary = _summarize_outcome(outcome)
            self.on_event(
                "tool_result",
                {"tool": tool_name, "status": outcome.status.value, "summary": summary},
            )

            if outcome.evidence is not None:
                self.blackboard.add_evidence(outcome.evidence)
            self._lift_findings(outcome, call_target)
            self.blackboard.add_observation(f"{tool_name}({call_target}): {summary}")

            tool_msgs.append({"role": "tool", "tool_call_id": call_id, "content": summary})

        return {"messages": tool_msgs}

    def _lift_findings(self, outcome: ExecutionOutcome, target: str) -> None:
        ev_id = outcome.evidence.id if outcome.evidence else None
        for cf in outcome.candidate_findings:
            finding = Finding(
                title=cf.get("title", "finding"),
                severity=Severity(cf.get("severity", "info")),
                status=FindingStatus.CANDIDATE,
                target=cf.get("target") or target,
                description=cf.get("description", ""),
                cwe=cf.get("cwe"),
                evidence_ids=[ev_id] if ev_id else [],
            )
            self.blackboard.upsert_finding(finding)
            self.on_event(
                "finding",
                {"title": finding.title, "severity": finding.severity.value, "status": "candidate"},
            )

    # --- routing --------------------------------------------------------------

    def _route(self, state: AgentState) -> str:
        if state.get("done"):
            return END
        if state["step"] >= self.max_steps:
            return END
        last = state["messages"][-1]
        has_runnable_calls = any(
            c["function"]["name"] != "finish" for c in last.get("tool_calls", [])
        )
        return "tools" if has_runnable_calls else END

    def _build_graph(self):
        g = StateGraph(AgentState)
        g.add_node("agent", self._agent_node)
        g.add_node("tools", self._tools_node)
        g.add_edge(START, "agent")
        g.add_conditional_edges("agent", self._route, {"tools": "tools", END: END})
        g.add_edge("tools", "agent")
        return g.compile(checkpointer=self.checkpointer)

    # --- public API -----------------------------------------------------------

    def run(self, target: str, *, thread_id: str = "default") -> AgentState:
        self.blackboard.target = target
        initial: AgentState = {
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": f"Assess the target: {target}"},
            ],
            "target": target,
            "step": 0,
            "done": False,
            "finish_summary": "",
        }
        config = {"configurable": {"thread_id": thread_id}, "recursion_limit": self.max_steps * 2 + 5}
        return self._graph.invoke(initial, config=config)
