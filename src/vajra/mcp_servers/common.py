"""Shared helpers for Vajra MCP tool servers (scope + auth from the environment)."""

from __future__ import annotations

import os

from vajra.models.schemas import Scope


def _split(name: str) -> list[str]:
    return [h.strip() for h in os.environ.get(name, "").split(",") if h.strip()]


def load_scope() -> Scope:
    """Engagement scope from VAJRA_INSCOPE / VAJRA_OUTSCOPE / VAJRA_LAB."""
    lab = os.environ.get("VAJRA_LAB", "").lower() in {"1", "true", "yes"}
    return Scope(
        in_scope=_split("VAJRA_INSCOPE"),
        out_of_scope=_split("VAJRA_OUTSCOPE"),
        allow_private_ranges=lab,
    )


def auth_headers_from_env() -> dict[str, str]:
    """Optional single auth header from VAJRA_AUTH_HEADER ('Name: value')."""
    raw = os.environ.get("VAJRA_AUTH_HEADER", "").strip()
    if not raw:
        return {}
    from vajra.core.auth import parse_header_arg

    key, value = parse_header_arg(raw)
    return {key: value} if key else {}
