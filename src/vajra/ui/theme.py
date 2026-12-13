"""Vajra desktop theme — a modern, flat, Teams/Outlook-style look.

Two palettes (light/dark) share one accent. ``stylesheet(dark)`` returns a Qt
stylesheet string applied to the top-level window; ``PALETTE`` exposes a few colors
that widgets set programmatically (e.g. severity chips).
"""

from __future__ import annotations

import os

ACCENT = "#5b5bd6"
ACCENT_HOVER = "#6d6de0"
ACCENT_DOWN = "#4a4ac4"

ASSETS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")


def asset(name: str) -> str:
    """Absolute path to a bundled asset (icon, etc.)."""
    return os.path.join(ASSETS_DIR, name)


LIGHT = {
    "bg": "#f4f5f9",
    "surface": "#ffffff",
    "surface_alt": "#eef0f6",
    "border": "#e2e4ec",
    "text": "#1f2233",
    "muted": "#6b7080",
    "sidebar": "#232437",
    "sidebar_text": "#c7c9db",
    "sidebar_sel": "#5b5bd6",
    "sidebar_hover": "#32344d",
}

DARK = {
    "bg": "#16171f",
    "surface": "#1e2029",
    "surface_alt": "#262935",
    "border": "#31343f",
    "text": "#e7e8ef",
    "muted": "#9aa0b0",
    "sidebar": "#111219",
    "sidebar_text": "#b9bccc",
    "sidebar_sel": "#5b5bd6",
    "sidebar_hover": "#22242f",
}


def stylesheet(dark: bool = False) -> str:
    p = DARK if dark else LIGHT
    return f"""
    QWidget {{
        color: {p['text']};
        font-family: 'Segoe UI', Arial, sans-serif;
        font-size: 10pt;
    }}
    #Root {{ background: {p['bg']}; }}

    /* Sidebar */
    #Sidebar {{ background: {p['sidebar']}; }}
    #Brand {{ color: #ffffff; font-size: 15pt; font-weight: 700; }}
    #BrandSub {{ color: {p['sidebar_text']}; font-size: 8pt; }}
    #NavBtn {{
        color: {p['sidebar_text']};
        text-align: left;
        padding: 10px 16px;
        border: none;
        border-radius: 8px;
        font-size: 10.5pt;
    }}
    #NavBtn:hover {{ background: {p['sidebar_hover']}; }}
    #NavBtn:checked {{ background: {ACCENT}; color: #ffffff; font-weight: 600; }}
    #SidebarFoot {{ color: {p['sidebar_text']}; font-size: 8pt; }}

    /* Content */
    #PageTitle {{ font-size: 18pt; font-weight: 700; }}
    #PageSub {{ color: {p['muted']}; font-size: 9.5pt; }}
    #Card {{
        background: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 12px;
    }}
    #Tile {{
        background: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 12px;
    }}
    #TileNum {{ font-size: 22pt; font-weight: 700; }}
    #TileLabel {{ color: {p['muted']}; font-size: 9pt; }}

    QLineEdit, QComboBox, QPlainTextEdit {{
        background: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 8px;
        padding: 7px 10px;
        selection-background-color: {ACCENT};
    }}
    QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus {{ border: 1px solid {ACCENT}; }}
    QComboBox::drop-down {{ border: none; width: 22px; }}

    QPushButton {{
        background: {p['surface_alt']};
        border: 1px solid {p['border']};
        border-radius: 8px;
        padding: 8px 16px;
    }}
    QPushButton:hover {{ background: {p['border']}; }}
    #Primary {{
        background: {ACCENT}; color: #ffffff; border: none; font-weight: 600;
        padding: 10px 20px; border-radius: 8px;
    }}
    #Primary:hover {{ background: {ACCENT_HOVER}; }}
    #Primary:pressed {{ background: {ACCENT_DOWN}; }}
    #Primary:disabled {{ background: {p['surface_alt']}; color: {p['muted']}; }}

    QCheckBox {{ spacing: 8px; }}

    QTableWidget {{
        background: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 10px;
        gridline-color: {p['border']};
    }}
    QHeaderView::section {{
        background: {p['surface_alt']};
        border: none;
        border-bottom: 1px solid {p['border']};
        padding: 8px;
        font-weight: 600;
    }}
    QPlainTextEdit#Feed {{ font-family: 'Cascadia Code', 'Consolas', monospace; font-size: 9.5pt; }}

    #ApprovalCard {{
        background: #fff3e0; border: 1px solid #e65100; border-radius: 10px;
    }}
    #ApprovalCard QLabel {{ color: #5d3a00; }}
    #StatusBar {{ color: {p['muted']}; }}
    #RunStatus {{
        background: {p['surface_alt']};
        border: 1px solid {p['border']};
        border-left: 3px solid {ACCENT};
        border-radius: 8px;
        padding: 8px 12px;
        font-size: 10pt;
    }}
    QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
    QScrollBar::handle:vertical {{ background: {p['border']}; border-radius: 5px; min-height: 24px; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
    """
