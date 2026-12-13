"""Run scenarios through the validation engine and score them."""

from __future__ import annotations

from dataclasses import dataclass, field

from vajra.core.blackboard import Blackboard
from vajra.core.validation import ValidationContext, ValidationEngine
from vajra.evals.scenarios import Scenario, default_scenarios


@dataclass
class ScenarioResult:
    name: str
    tp: list[str] = field(default_factory=list)  # confirmed & expected  (good)
    fp: list[str] = field(default_factory=list)  # confirmed & unexpected (bad — false positive)
    fn: list[str] = field(default_factory=list)  # missed a real one     (bad — missed detection)
    tn: list[str] = field(default_factory=list)  # correctly left unconfirmed

    @property
    def passed(self) -> bool:
        return not self.fp and not self.fn


@dataclass
class Scorecard:
    results: list[ScenarioResult]

    def _sum(self, attr: str) -> int:
        return sum(len(getattr(r, attr)) for r in self.results)

    @property
    def tp(self) -> int:
        return self._sum("tp")

    @property
    def fp(self) -> int:
        return self._sum("fp")

    @property
    def fn(self) -> int:
        return self._sum("fn")

    @property
    def tn(self) -> int:
        return self._sum("tn")

    @property
    def detection_rate(self) -> float:
        """Recall over the vulnerabilities that should have been confirmed."""
        denom = self.tp + self.fn
        return 1.0 if denom == 0 else self.tp / denom

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return 1.0 if denom == 0 else self.tp / denom

    @property
    def passed(self) -> bool:
        return all(r.passed for r in self.results)

    def summary_lines(self) -> list[str]:
        lines = []
        for r in self.results:
            mark = "PASS" if r.passed else "FAIL"
            detail = []
            if r.fp:
                detail.append(f"false-positive: {r.fp}")
            if r.fn:
                detail.append(f"missed: {r.fn}")
            lines.append(f"  [{mark}] {r.name}" + (f"  ({'; '.join(detail)})" if detail else ""))
        lines.append("")
        lines.append(f"  detection rate : {self.detection_rate:.0%}  ({self.tp}/{self.tp + self.fn})")
        lines.append(f"  precision      : {self.precision:.0%}  (false positives: {self.fp})")
        lines.append(f"  scenarios      : {sum(r.passed for r in self.results)}/{len(self.results)} passed")
        return lines


def run_scenario(scenario: Scenario) -> ScenarioResult:
    bb = Blackboard(target="eval://" + scenario.name)
    for candidate in scenario.candidates:
        bb.findings.append(candidate)

    ctx = ValidationContext(
        fetch=scenario.fetch,
        fetch_raw=scenario.fetch_raw,
        collaborator=scenario.collaborator,
        capture=scenario.capture,
    )
    ValidationEngine().validate_all(bb, ctx)
    confirmed = {f.title for f in bb.confirmed_findings()}

    result = ScenarioResult(name=scenario.name)
    for candidate in scenario.candidates:
        expected = candidate.title in scenario.expected_confirm
        got = candidate.title in confirmed
        if expected and got:
            result.tp.append(candidate.title)
        elif expected and not got:
            result.fn.append(candidate.title)
        elif not expected and got:
            result.fp.append(candidate.title)
        else:
            result.tn.append(candidate.title)
    return result


def run_suite(scenarios: list[Scenario] | None = None) -> Scorecard:
    scenarios = scenarios if scenarios is not None else default_scenarios()
    return Scorecard([run_scenario(s) for s in scenarios])
