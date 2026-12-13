"""Tests for the evaluation harness."""

from vajra.core.validation import HttpResponse
from vajra.evals import Scenario, default_scenarios, run_scenario, run_suite
from vajra.models.schemas import Finding, FindingStatus, Severity


def _cand(title, cwe):
    return Finding(title=title, severity=Severity.HIGH, status=FindingStatus.CANDIDATE,
                   target="http://lab.test/x", cwe=cwe)


def test_default_suite_is_all_pass():
    """The shipped validators must score 100% on the ground-truth suite."""
    card = run_suite()
    assert card.passed, [r.name for r in card.results if not r.passed]
    assert card.detection_rate == 1.0
    assert card.fp == 0
    # the suite exercises both true positives and false-positive traps
    assert card.tp >= 4
    assert card.tn >= 2


def test_scoring_counts_a_missed_detection_as_fn():
    # expected to confirm, but the fetch never yields the signature → false negative
    scn = Scenario(
        name="missed traversal",
        candidates=[_cand("Path Traversal", "CWE-22")],
        fetch=lambda url: HttpResponse(404, {}, "not found"),
        expected_confirm={"Path Traversal"},
    )
    result = run_scenario(scn)
    assert result.fn == ["Path Traversal"]
    assert not result.passed


def test_scoring_counts_a_false_confirmation_as_fp():
    # a candidate that should NOT confirm but the fetch makes it → false positive
    scn = Scenario(
        name="bogus traversal confirmation",
        candidates=[_cand("Path Traversal", "CWE-22")],
        fetch=lambda url: HttpResponse(200, {}, "root:x:0:0:root:/root:/bin/bash"),
        expected_confirm=set(),
    )
    result = run_scenario(scn)
    assert result.fp == ["Path Traversal"]
    assert not result.passed


def test_suite_has_false_positive_traps():
    names = [s.name for s in default_scenarios()]
    assert any("false-positive" in n for n in names)
