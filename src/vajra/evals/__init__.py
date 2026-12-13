"""Evaluation harness — score the validation layer against known ground truth.

Deterministic and offline: each scenario supplies fixture HTTP/browser behaviour and
the set of candidates that *should* confirm. The harness runs the real
:class:`~vajra.core.validation.ValidationEngine` and scores detection (recall) and
false-positives, so a prompt/validator/tool change is measurable instead of vibes.
"""

from vajra.evals.harness import (
    Scorecard,
    ScenarioResult,
    run_scenario,
    run_suite,
)
from vajra.evals.scenarios import Scenario, default_scenarios

__all__ = [
    "Scenario",
    "ScenarioResult",
    "Scorecard",
    "default_scenarios",
    "run_scenario",
    "run_suite",
]
