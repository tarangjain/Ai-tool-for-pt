"""Deterministic safety layer.

Nothing in the agent loop is trusted to keep the engagement safe — these guards
are plain code that every tool executor must pass through before a target is touched.
"""

from vajra.safety.scope import ScopeDecision, extract_host, is_in_scope
from vajra.safety.ssrf import SSRFDecision, evaluate_ssrf

__all__ = [
    "ScopeDecision",
    "SSRFDecision",
    "extract_host",
    "evaluate_ssrf",
    "is_in_scope",
]
