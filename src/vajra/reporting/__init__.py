"""Report generation from confirmed findings + evidence (Markdown / DOCX / PDF)."""

from __future__ import annotations

import os

from vajra.core.blackboard import Blackboard
from vajra.reporting.generator import render_markdown

__all__ = ["render_markdown", "render_docx", "render_pdf", "write_report"]


def render_docx(blackboard: Blackboard, path: str, **meta) -> str:
    from vajra.reporting.docx_writer import render_docx as _r

    return _r(blackboard, path, **meta)


def render_pdf(blackboard: Blackboard, path: str, **meta) -> str:
    from vajra.reporting.pdf_writer import render_pdf as _r

    return _r(blackboard, path, **meta)


def write_report(blackboard: Blackboard, path: str, **meta) -> str:
    """Write a report, choosing the format from the file extension (.md/.docx/.pdf)."""
    ext = os.path.splitext(path)[1].lower()
    if ext == ".docx":
        return render_docx(blackboard, path, **meta)
    if ext == ".pdf":
        return render_pdf(blackboard, path, **meta)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_markdown(blackboard, **meta))
    return path
