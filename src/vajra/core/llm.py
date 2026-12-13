"""LiteLLM client wrapper — the pluggable LLM box.

Provider/model is a single LiteLLM model string (e.g. ``anthropic/claude-sonnet-4-5``,
``openai/gpt-4o``, ``ollama/llama3``), so the same code path serves every provider.
The API key is passed in from the vault/env at call time and never logged.

``completion_fn`` is injectable so the whole agent loop can be unit-tested with a
scripted fake LLM and no network.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from vajra.tools.registry import list_tools

# Default model. Fully overridable via the setup wizard / VAJRA_MODEL env var.
DEFAULT_MODEL = "anthropic/claude-sonnet-4-5"

CompletionFn = Callable[..., Any]


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class AssistantTurn:
    content: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)

    @property
    def wants_tools(self) -> bool:
        return bool(self.tool_calls)


def build_tool_schemas() -> list[dict[str, Any]]:
    """Expose each registered tool (plus ``finish``) as an OpenAI-style function schema."""
    schemas: list[dict[str, Any]] = []
    for spec in list_tools():
        properties: dict[str, Any] = {
            "target": {"type": "string", "description": "URL to test (must be in scope)"},
        }
        for key, desc in spec.options_schema.items():
            properties[key] = {"description": desc}
        schemas.append(
            {
                "type": "function",
                "function": {
                    "name": f"run_{spec.name}",
                    "description": spec.description,
                    "parameters": {
                        "type": "object",
                        "properties": properties,
                        "required": ["target"],
                    },
                },
            }
        )
    schemas.append(
        {
            "type": "function",
            "function": {
                "name": "finish",
                "description": "Conclude the assessment when no further useful actions remain.",
                "parameters": {
                    "type": "object",
                    "properties": {"summary": {"type": "string"}},
                    "required": ["summary"],
                },
            },
        }
    )
    return schemas


def tool_name_to_registry(fn_name: str) -> str | None:
    """Map an LLM function name (``run_httpx``) back to a registry tool (``httpx``)."""
    if fn_name == "finish":
        return None
    return fn_name[4:] if fn_name.startswith("run_") else fn_name


def _parse_tool_calls(raw_calls: Any) -> list[ToolCall]:
    calls: list[ToolCall] = []
    for c in raw_calls or []:
        # Support both object-style (litellm) and dict-style (fakes) tool calls.
        cid = getattr(c, "id", None) or (c.get("id") if isinstance(c, dict) else None) or ""
        fn = getattr(c, "function", None) or (c.get("function") if isinstance(c, dict) else None)
        name = getattr(fn, "name", None) or (fn.get("name") if isinstance(fn, dict) else None) or ""
        raw_args = getattr(fn, "arguments", None)
        if raw_args is None and isinstance(fn, dict):
            raw_args = fn.get("arguments")
        if isinstance(raw_args, str):
            try:
                args = json.loads(raw_args) if raw_args.strip() else {}
            except json.JSONDecodeError:
                args = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            args = {}
        calls.append(ToolCall(id=cid, name=name, arguments=args))
    return calls


class LLMClient:
    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        *,
        api_key: str | None = None,
        temperature: float = 0.0,
        completion_fn: CompletionFn | None = None,
    ) -> None:
        self.model = model
        self.api_key = api_key
        self.temperature = temperature
        self._completion_fn = completion_fn

    def _completion(self) -> CompletionFn:
        if self._completion_fn is not None:
            return self._completion_fn
        import litellm  # lazy: keeps import-time light and offline-testable

        return litellm.completion

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> AssistantTurn:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"
        if self.api_key:
            kwargs["api_key"] = self.api_key

        response = self._completion()(**kwargs)
        message = response.choices[0].message
        content = getattr(message, "content", None)
        raw_calls = getattr(message, "tool_calls", None)
        return AssistantTurn(content=content, tool_calls=_parse_tool_calls(raw_calls))
