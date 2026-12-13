"""Headless smoke tests for the PySide6 UI (offscreen platform, no display needed)."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from vajra.models.schemas import RiskLevel, ToolInvocation  # noqa: E402
from vajra.ui.worker import ApprovalRequest, RunConfig  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def test_main_window_constructs(app):
    from vajra.ui.main_window import MainWindow

    w = MainWindow()
    assert w.windowTitle().startswith("Vajra")
    assert w.findings.columnCount() == 4
    assert w.approval_card.isVisible() is False


def test_add_finding_row(app):
    from vajra.ui.main_window import MainWindow

    w = MainWindow()
    w._add_finding_row({"severity": "high", "title": "Path Traversal", "target": "t",
                        "status": "candidate"})
    assert w.findings.rowCount() == 1
    assert w.findings.item(0, 1).text() == "Path Traversal"


def test_approval_card_shows_and_responds(app):
    from vajra.ui.main_window import MainWindow

    w = MainWindow()
    req = ApprovalRequest(
        invocation=ToolInvocation(tool_name="nuclei", target="http://localhost:3000",
                                  risk=RiskLevel.MEDIUM)
    )
    w._on_approval(req)
    assert "nuclei" in w.approval_label.text()
    assert w._pending is req

    w._respond(True, remember=True)
    assert req.approved is True
    assert req.remember_session is True
    assert req.event.is_set()
    assert w._pending is None


def test_provider_change_updates_model(app):
    from vajra.ui.main_window import MainWindow

    w = MainWindow()
    w.provider_combo.setCurrentText("OpenAI")
    assert "gpt" in w.model_edit.text()


def test_approval_request_respond_sets_event():
    req = ApprovalRequest(invocation=ToolInvocation(tool_name="httpx", target="http://x"))
    assert req.event.is_set() is False
    req.respond(True)
    assert req.approved is True
    assert req.event.is_set() is True


def test_runconfig_defaults():
    cfg = RunConfig(target="http://x", target_host="x")
    assert cfg.lab is False and cfg.yolo is False and cfg.stub_tools is False
    assert cfg.demo is False


def test_demo_mode_runs_fully_offline(app):
    """Demo mode: scripted LLM + stub tools, no API key, no Docker — end to end."""
    from vajra.ui.worker import EngineWorker

    cfg = RunConfig(target="http://localhost:3000", target_host="localhost",
                    lab=True, yolo=True, demo=True)
    worker = EngineWorker(cfg)
    results: dict = {}
    errors: list = []
    worker.finished.connect(lambda bb, ok: results.update(bb=bb, audit_ok=ok))
    worker.failed.connect(lambda m: errors.append(m))
    worker.run()  # synchronous (same-thread direct connections)

    assert errors == []
    bb = results["bb"]
    assert results["audit_ok"] is True
    # the validation phase promoted the path-traversal candidate to a confirmed,
    # reportable finding (offline demo fetch returns the /etc/passwd signature)
    assert len(bb.confirmed_findings()) == 1
    assert bb.confirmed_findings()[0].cwe == "CWE-22"
    assert len(bb.reportable_findings()) == 1


def test_demo_toggle_disables_llm_fields(app):
    from vajra.ui.main_window import MainWindow

    w = MainWindow()
    w.demo_check.setChecked(True)
    assert w.key_edit.isEnabled() is False
    assert w.model_edit.isEnabled() is False
    w.demo_check.setChecked(False)
    assert w.key_edit.isEnabled() is True
