"""Launch the Vajra desktop app."""

from __future__ import annotations

import sys


def run() -> int:
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from vajra.ui import theme
    from vajra.ui.main_window import MainWindow

    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("Vajra")
    app.setApplicationDisplayName("Vajra")
    app.setOrganizationName("Vajra")
    app.setWindowIcon(QIcon(theme.asset("vajra.ico")))

    # On Windows, give the app its own taskbar identity (so it shows the Vajra
    # icon instead of the generic Python one).
    try:  # pragma: no cover - platform-specific, best-effort
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Vajra.Pentest.Orchestrator.1")
    except Exception:  # noqa: BLE001
        pass

    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(run())
