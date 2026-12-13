"""Tests for screenshot PoC: browser XSS validation, engine capture, report embedding."""

import struct
import zlib

from vajra.core.blackboard import Blackboard
from vajra.core.browser import ShotResult
from vajra.core.validation import (
    BrowserXSSValidator,
    ValidationContext,
    ValidationEngine,
)
from vajra.models.schemas import Evidence, Finding, FindingStatus, Severity
from vajra.reporting import write_report


def _make_png(w=16, h=16, color=(200, 30, 30)) -> bytes:
    """Build a valid RGB PNG so docx/reportlab can embed it."""
    def chunk(typ, data):
        c = typ + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)

    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    raw = b"".join(b"\x00" + bytes(color) * w for _ in range(h))
    idat = chunk(b"IDAT", zlib.compress(raw))
    iend = chunk(b"IEND", b"")
    return sig + ihdr + idat + iend


PNG_1x1 = _make_png()


def _candidate(title, cwe=None, target="http://app/x"):
    return Finding(title=title, severity=Severity.HIGH, status=FindingStatus.CANDIDATE,
                   target=target, cwe=cwe)


# --- browser-verified XSS ------------------------------------------------------

def test_browser_xss_confirms_when_js_executes():
    def capture(url, *, eval_js=None, detect_dialog=False):
        # simulate the injected script running: window.__vajra == marker
        marker = url.split("vajra")[-1][:8]  # not exact; use eval marker instead
        return ShotResult(png=PNG_1x1, eval_result=_MARKER_HOLDER["m"], dialog_text=None)

    _MARKER_HOLDER = {}
    ctx = ValidationContext(fetch=lambda u: None, capture=capture)
    _MARKER_HOLDER["m"] = ctx.marker  # make the fake browser "execute" our marker

    out = BrowserXSSValidator().validate(_candidate("Reflected XSS", cwe="CWE-79"), ctx)
    assert out.confirmed is True
    assert out.evidence is not None and out.evidence.has_screenshot


def test_browser_xss_confirms_on_alert_and_attaches_exchange():
    # alert() fired (execution proof) and a Burp-style exchange image was captured
    def capture(url, *, eval_js=None, detect_dialog=False):
        return ShotResult(png=PNG_1x1, eval_result=None, alerts=["VAJRA-XSS m"],
                          exchange_png=PNG_1x1)

    out = BrowserXSSValidator().validate(
        _candidate("XSS", cwe="CWE-79"),
        ValidationContext(fetch=lambda u: None, capture=capture))
    assert out.confirmed is True
    assert out.evidence.has_screenshot                       # page shot (with alert overlay)
    assert len(out.extra_evidence) == 1
    assert out.extra_evidence[0].tool_name == "http-exchange"  # request/response shot
    assert out.extra_evidence[0].has_screenshot


def test_browser_xss_inconclusive_without_capturer():
    out = BrowserXSSValidator().validate(
        _candidate("XSS", cwe="CWE-79"),
        ValidationContext(fetch=lambda u: None),
    )
    assert out.confirmed is False
    assert "browser" in out.reason


def test_browser_xss_not_confirmed_when_no_execution():
    def capture(url, *, eval_js=None, detect_dialog=False):
        return ShotResult(png=PNG_1x1, eval_result=None, dialog_text=None)

    out = BrowserXSSValidator().validate(
        _candidate("XSS", cwe="CWE-79"), ValidationContext(fetch=lambda u: None, capture=capture))
    assert out.confirmed is False


# --- engine attaches a screenshot to confirmed findings ------------------------

def test_engine_attaches_screenshot_to_confirmed_finding():
    bb = Blackboard(target="http://app")
    bb.findings.append(_candidate("Path Traversal", cwe="CWE-22"))

    def fetch(url):
        from vajra.core.validation import HttpResponse
        return HttpResponse(200, {}, "root:x:0:0:root:/root:/bin/bash" if "passwd" in url else "x")

    captured = {"n": 0}

    def capture(url, *, eval_js=None, detect_dialog=False):
        captured["n"] += 1
        return ShotResult(png=PNG_1x1)

    events = []
    ValidationEngine().validate_all(
        bb, ValidationContext(fetch=fetch, capture=capture),
        on_event=lambda k, p: events.append((k, p)))

    confirmed = bb.confirmed_findings()
    assert len(confirmed) == 1
    # a screenshot evidence is attached to the confirmed finding
    shots = [e for e in bb.evidence if e.has_screenshot and e.id in confirmed[0].evidence_ids]
    assert len(shots) == 1
    assert ("screenshot", {"title": "Path Traversal", "ok": True}) in events


# --- report embedding ----------------------------------------------------------

def _bb_with_screenshot():
    bb = Blackboard(target="http://app")
    ev = Evidence(tool_name="browser", target="http://app/x",
                  raw_output="xss executed", screenshot_png=PNG_1x1).seal()
    bb.add_evidence(ev)
    bb.findings.append(Finding(
        title="XSS", severity=Severity.HIGH, status=FindingStatus.CONFIRMED,
        target="http://app/x", cwe="CWE-79", evidence_ids=[ev.id]))
    return bb


def test_markdown_embeds_screenshot_as_data_uri(tmp_path):
    path = str(tmp_path / "r.md")
    write_report(_bb_with_screenshot(), path)
    content = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "data:image/png;base64," in content


def test_report_labels_burp_exchange_screenshot(tmp_path):
    bb = Blackboard(target="http://app")
    page = Evidence(tool_name="browser", target="http://app/x",
                    raw_output="xss", screenshot_png=PNG_1x1).seal()
    exchange = Evidence(tool_name="http-exchange", target="http://app/x",
                        raw_output="req/resp", screenshot_png=PNG_1x1).seal()
    bb.add_evidence(page)
    bb.add_evidence(exchange)
    bb.findings.append(Finding(
        title="XSS", severity=Severity.HIGH, status=FindingStatus.CONFIRMED,
        target="http://app/x", cwe="CWE-79", evidence_ids=[page.id, exchange.id]))

    path = str(tmp_path / "r.md")
    write_report(bb, path)
    content = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "HTTP request/response (Burp-style)" in content


def test_docx_and_pdf_embed_screenshot(tmp_path):
    from docx import Document

    dpath = str(tmp_path / "r.docx")
    write_report(_bb_with_screenshot(), dpath)
    doc = Document(dpath)
    # an inline image produces at least one drawing in the document part
    assert len(doc.inline_shapes) >= 1

    ppath = str(tmp_path / "r.pdf")
    write_report(_bb_with_screenshot(), ppath)
    with open(ppath, "rb") as fh:
        assert fh.read(5) == b"%PDF-"
