"""Frozen-app entry point for the Vajra desktop client.

PyInstaller bundles this as ``Vajra.exe``. It just launches the PySide6 UI.
"""

from __future__ import annotations

import multiprocessing
import sys


def main() -> int:
    # Safe no-op in a frozen build; prevents the classic Windows spawn-loop if any
    # dependency uses multiprocessing.
    multiprocessing.freeze_support()
    from vajra.ui.app import run

    return run()


if __name__ == "__main__":
    sys.exit(main())
