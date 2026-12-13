# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the Vajra desktop client.

Build (from the project root):
    python -m PyInstaller packaging/Vajra.spec --noconfirm

Produces ``dist/Vajra/Vajra.exe`` (onedir). Double-click to run — no Python needed.
Demo mode works with zero setup; real LLM-driven runs still need Docker + an API key.
"""

import os
from PyInstaller.utils.hooks import collect_all

ROOT = os.path.abspath(os.getcwd())
ICON = os.path.join(ROOT, "src", "vajra", "ui", "assets", "vajra.ico")

# Ship the icon/logo alongside the code so theme.asset() can find them at runtime.
datas = [(os.path.join(ROOT, "src", "vajra", "ui", "assets"), "vajra/ui/assets")]
binaries = []
# Include modules that are imported lazily (inside functions) so PyInstaller's static
# graph doesn't miss them: httpx (Burp client), reportlab/docx/jinja2 (report export),
# keyring (Burp key vault), zapv2 (ZAP client).
hiddenimports = [
    "vajra", "httpx", "reportlab", "docx", "jinja2", "keyring",
    "keyring.backends", "keyring.backends.Windows",
]

# These packages carry data files / dynamic submodules PyInstaller can't infer.
# litellm is optional at runtime (only real cloud-LLM runs need it) but we bundle it
# so the packaged app can do live assessments too.
for pkg in (
    "litellm",
    "langgraph",
    "langgraph_checkpoint",
    "langgraph_checkpoint_sqlite",
    "langchain_core",
    "mcp",
    "tiktoken",
    "tiktoken_ext",
    "sqlmodel",
    "zapv2",
):
    try:
        d, b, h = collect_all(pkg)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception as exc:  # pragma: no cover - a missing optional pkg is fine
        print(f"[Vajra.spec] skipping {pkg}: {exc}")

a = Analysis(
    [os.path.join(ROOT, "packaging", "vajra_gui.py")],
    pathex=[os.path.join(ROOT, "src")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    # Trim heavy things the desktop app never needs, to keep the bundle smaller.
    excludes=["tkinter", "matplotlib", "PyQt5", "PyQt6", "PySide2", "pytest"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Vajra",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,          # windowed GUI app — no console window
    icon=ICON,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="Vajra",
)
