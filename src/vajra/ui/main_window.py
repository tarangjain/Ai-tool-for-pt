"""Vajra main window — a modern thick-client shell (Teams/Outlook style).

Layout:
  ┌───────────┬──────────────────────────────────────────────┐
  │  sidebar  │  stacked pages:                              │
  │  ● Vajra  │   Dashboard · New Assessment · Activity ·     │
  │  nav …    │   Findings · Reports · Settings              │
  └───────────┴──────────────────────────────────────────────┘

The engagement form, live activity feed, inline approval card, findings table and
report export are the same widgets as before — re-homed into navigable pages so the
app reads like a real desktop client. Attribute/method names are kept stable because
the UI smoke tests (and the QThread worker bridge) reference them directly.
"""

from __future__ import annotations

import os

from PySide6.QtCore import Qt, QSize, QThread, Slot
from PySide6.QtGui import QColor, QIcon, QPixmap
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vajra import __version__
from vajra.core.llm import DEFAULT_MODEL
from vajra.reporting import write_report
from vajra.ui import theme
from vajra.ui.worker import ApprovalRequest, EngineWorker, RunConfig
from vajra.vault import SecretStore

_SEVERITY_COLORS = {
    "critical": "#b71c1c",
    "high": "#e64a19",
    "medium": "#f9a825",
    "low": "#2e7d32",
    "info": "#607d8b",
}

# sidebar nav: (key, label)
_PAGES = [
    ("dashboard", "Dashboard"),
    ("new", "New Assessment"),
    ("activity", "Activity"),
    ("findings", "Findings"),
    ("reports", "Reports"),
    ("settings", "Settings"),
]


class MainWindow(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("Root")
        self.setWindowTitle("Vajra — AI Web-App Pentest Orchestrator")
        self.resize(1200, 780)
        self.setMinimumSize(980, 640)

        icon_path = theme.asset("vajra.ico")
        self.setWindowIcon(QIcon(icon_path))

        self._thread: QThread | None = None
        self._worker: EngineWorker | None = None
        self._pending: ApprovalRequest | None = None
        self._blackboard = None
        self._audit_intact = None
        self._dark = False
        self._nav: dict[str, QPushButton] = {}
        self._page_index: dict[str, int] = {}
        self._store = None
        self._load_integrations_to_env()  # stored Burp/ZAP config -> env for the worker

        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(self._build_sidebar())

        self.stack = QStackedWidget()
        outer.addWidget(self.stack, stretch=1)
        for key, builder in (
            ("dashboard", self._build_dashboard),
            ("new", self._build_new_assessment),
            ("activity", self._build_activity),
            ("findings", self._build_findings_page),
            ("reports", self._build_reports),
            ("settings", self._build_settings),
        ):
            self._page_index[key] = self.stack.addWidget(builder())

        self._select("dashboard")
        self.setStyleSheet(theme.stylesheet(self._dark))

    # --- sidebar --------------------------------------------------------------

    def _build_sidebar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("Sidebar")
        bar.setFixedWidth(216)
        lay = QVBoxLayout(bar)
        lay.setContentsMargins(14, 18, 14, 14)
        lay.setSpacing(6)

        brand = QHBoxLayout()
        logo = QLabel()
        pix = QPixmap(theme.asset("vajra.png"))
        if not pix.isNull():
            logo.setPixmap(pix.scaled(28, 28, Qt.AspectRatioMode.KeepAspectRatio,
                                      Qt.TransformationMode.SmoothTransformation))
        brand.addWidget(logo)
        title_box = QVBoxLayout()
        title_box.setSpacing(0)
        name = QLabel("Vajra")
        name.setObjectName("Brand")
        sub = QLabel("Pentest Orchestrator")
        sub.setObjectName("BrandSub")
        title_box.addWidget(name)
        title_box.addWidget(sub)
        brand.addLayout(title_box)
        brand.addStretch(1)
        lay.addLayout(brand)
        lay.addSpacing(18)

        group = QButtonGroup(self)
        group.setExclusive(True)
        for key, label in _PAGES:
            btn = QPushButton(label)
            btn.setObjectName("NavBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, k=key: self._select(k))
            group.addButton(btn)
            lay.addWidget(btn)
            self._nav[key] = btn

        lay.addStretch(1)
        foot = QLabel(f"v{__version__} · authorized use only")
        foot.setObjectName("SidebarFoot")
        foot.setWordWrap(True)
        lay.addWidget(foot)
        return bar

    def _select(self, key: str) -> None:
        self.stack.setCurrentIndex(self._page_index[key])
        btn = self._nav.get(key)
        if btn is not None:
            btn.setChecked(True)

    # --- page scaffolding -----------------------------------------------------

    @staticmethod
    def _page(title: str, subtitle: str = "") -> tuple[QWidget, QVBoxLayout]:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(28, 24, 28, 20)
        lay.setSpacing(14)
        head = QLabel(title)
        head.setObjectName("PageTitle")
        lay.addWidget(head)
        if subtitle:
            sub = QLabel(subtitle)
            sub.setObjectName("PageSub")
            lay.addWidget(sub)
        return page, lay

    @staticmethod
    def _card(child_layout) -> QFrame:
        card = QFrame()
        card.setObjectName("Card")
        inner = QVBoxLayout(card)
        inner.setContentsMargins(18, 16, 18, 16)
        inner.addLayout(child_layout)
        return card

    # --- Dashboard ------------------------------------------------------------

    def _build_dashboard(self) -> QWidget:
        page, lay = self._page("Dashboard", "Overview of your latest assessment.")

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self._tiles: dict[str, QLabel] = {}
        for sev in ("critical", "high", "medium", "low", "info"):
            tile = QFrame()
            tile.setObjectName("Tile")
            tl = QVBoxLayout(tile)
            tl.setContentsMargins(16, 14, 16, 14)
            num = QLabel("0")
            num.setObjectName("TileNum")
            num.setStyleSheet(f"color: {_SEVERITY_COLORS[sev]};")
            lab = QLabel(sev.capitalize())
            lab.setObjectName("TileLabel")
            tl.addWidget(num)
            tl.addWidget(lab)
            tiles.addWidget(tile)
            self._tiles[sev] = num
        lay.addLayout(tiles)

        self.dash_status = QLabel("No assessment run yet. Start one to see findings here.")
        self.dash_status.setObjectName("PageSub")
        lay.addWidget(self.dash_status)

        cta_row = QHBoxLayout()
        start_cta = QPushButton("Start a New Assessment")
        start_cta.setObjectName("Primary")
        start_cta.setCursor(Qt.CursorShape.PointingHandCursor)
        start_cta.clicked.connect(lambda: self._select("new"))
        cta_row.addWidget(start_cta)
        cta_row.addStretch(1)
        lay.addLayout(cta_row)
        lay.addStretch(1)
        return page

    def _refresh_dashboard(self) -> None:
        counts = {k: 0 for k in self._tiles}
        if self._blackboard is not None:
            for f in self._blackboard.reportable_findings() + self._blackboard.candidate_findings():
                sev = f.severity.value
                if sev in counts:
                    counts[sev] += 1
        for sev, lbl in self._tiles.items():
            lbl.setText(str(counts[sev]))

    # --- New Assessment (the engagement form) ---------------------------------

    def _build_new_assessment(self) -> QWidget:
        page, lay = self._page("New Assessment",
                               "Define the target and scope. Every risky action still needs your approval.")

        form = QFormLayout()
        form.setSpacing(10)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)

        self.target_edit = QLineEdit("http://localhost:3000")
        self.host_edit = QLineEdit("localhost")
        self.model_edit = QLineEdit(DEFAULT_MODEL)
        self.key_edit = QLineEdit()
        self.key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.key_edit.setPlaceholderText("blank → uses ANTHROPIC_API_KEY from environment")
        self.auth_edit = QLineEdit()
        self.auth_edit.setPlaceholderText("optional, e.g. Authorization: Bearer <token>")

        self.provider_combo = QComboBox()
        self.provider_combo.addItems(["Anthropic (Claude)", "OpenAI", "Google (Gemini)", "Ollama (local)"])
        self.provider_combo.currentTextChanged.connect(self._on_provider_change)

        form.addRow("Target URL", self.target_edit)
        form.addRow("Scope host", self.host_edit)
        form.addRow("Provider", self.provider_combo)
        form.addRow("Model", self.model_edit)
        form.addRow("API key", self.key_edit)
        form.addRow("Auth header", self.auth_edit)

        checks = QHBoxLayout()
        self.direct_check = QCheckBox("Direct scan (no LLM — real tools)")
        self.direct_check.setToolTip("Run a fixed real-tool pipeline (httpx, whatweb, nuclei, "
                                     "nikto) against the target URL. Needs Docker; no API key.")
        self.direct_check.toggled.connect(self._on_direct_toggle)
        self.deep_check = QCheckBox("Deep scan (crawl + inject)")
        self.deep_check.setToolTip("After recon, crawl for parameterized endpoints (katana) then "
                                   "run sqlmap (SQLi) and dalfox (XSS) against each. Slower; finds "
                                   "high-severity injection issues. Implies Direct scan.")
        self.deep_check.toggled.connect(self._on_deep_toggle)
        self.demo_check = QCheckBox("Demo (offline — no key/Docker)")
        self.demo_check.toggled.connect(self._on_demo_toggle)
        self.lab_check = QCheckBox("Lab mode (allow private/loopback)")
        self.yolo_check = QCheckBox("YOLO (auto-approve active tools)")
        self.stub_check = QCheckBox("Stub tools (no Docker)")
        for c in (self.direct_check, self.deep_check, self.demo_check, self.lab_check,
                  self.yolo_check, self.stub_check):
            checks.addWidget(c)
        checks.addStretch(1)

        lay.addWidget(self._card(form))
        lay.addLayout(checks)

        run_row = QHBoxLayout()
        self.start_btn = QPushButton("Start assessment")
        self.start_btn.setObjectName("Primary")
        self.start_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.start_btn.clicked.connect(self._on_start)
        run_row.addWidget(self.start_btn)
        run_row.addStretch(1)
        lay.addLayout(run_row)
        lay.addStretch(1)
        return page

    # --- Activity (approval card + live feed) ---------------------------------

    def _build_activity(self) -> QWidget:
        page, lay = self._page("Activity", "Live reasoning and tool actions stream here.")

        # Live status banner: which tool/phase is running right now.
        self.run_status = QLabel("Idle — start an assessment to see live tool status.")
        self.run_status.setObjectName("RunStatus")
        self.run_status.setWordWrap(True)
        lay.addWidget(self.run_status)

        self.approval_card = QFrame()
        self.approval_card.setObjectName("ApprovalCard")
        acard = QHBoxLayout(self.approval_card)
        acard.setContentsMargins(14, 10, 14, 10)
        self.approval_label = QLabel()
        self.approval_label.setWordWrap(True)
        acard.addWidget(self.approval_label, stretch=1)
        once = QPushButton("Approve once")
        session = QPushButton("Approve session")
        deny = QPushButton("Deny")
        once.clicked.connect(lambda: self._respond(True, False))
        session.clicked.connect(lambda: self._respond(True, True))
        deny.clicked.connect(lambda: self._respond(False, False))
        for b in (once, session, deny):
            acard.addWidget(b)
        self.approval_card.setVisible(False)
        lay.addWidget(self.approval_card)

        self.feed = QPlainTextEdit()
        self.feed.setObjectName("Feed")
        self.feed.setReadOnly(True)
        self.feed.setPlaceholderText("Activity will stream here once an assessment starts…")
        lay.addWidget(self.feed, stretch=1)
        return page

    # --- Findings -------------------------------------------------------------

    def _build_findings_page(self) -> QWidget:
        page, lay = self._page("Findings", "Scanner hits are candidates; only validated issues are confirmed.")
        self.findings = QTableWidget(0, 4)
        self.findings.setHorizontalHeaderLabels(["Severity", "Title", "Target", "Status"])
        self.findings.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.findings.verticalHeader().setVisible(False)
        self.findings.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.findings.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        lay.addWidget(self.findings, stretch=1)
        return page

    # --- Reports --------------------------------------------------------------

    def _build_reports(self) -> QWidget:
        page, lay = self._page("Reports", "Export an evidence-backed report of confirmed findings.")
        row = QHBoxLayout()
        self.export_btn = QPushButton("Export report…")
        self.export_btn.setObjectName("Primary")
        self.export_btn.setEnabled(False)
        self.export_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.export_btn.clicked.connect(self._on_export)
        row.addWidget(self.export_btn)
        row.addStretch(1)
        lay.addLayout(row)
        self.report_hint = QLabel("Run an assessment first — Markdown, PDF and DOCX are supported "
                                  "(format is chosen by the file extension you pick).")
        self.report_hint.setObjectName("PageSub")
        self.report_hint.setWordWrap(True)
        lay.addWidget(self.report_hint)
        lay.addStretch(1)
        return page

    # --- Settings -------------------------------------------------------------

    def _build_settings(self) -> QWidget:
        page, lay = self._page("Settings", "Appearance, integrations and app information.")
        self.dark_check = QCheckBox("Dark mode")
        self.dark_check.toggled.connect(self._on_theme_toggle)
        lay.addWidget(self.dark_check)

        # --- Burp Suite Professional integration (DAST) ---
        burp_title = QLabel("Burp Suite Professional")
        burp_title.setStyleSheet("font-weight: 600; font-size: 11pt;")
        lay.addWidget(burp_title)
        burp_help = QLabel(
            "Provide your Burp REST API URL and key to use Burp as the DAST engine. "
            "Stored securely in the OS keychain. Leave blank to use free OWASP ZAP."
        )
        burp_help.setObjectName("PageSub")
        burp_help.setWordWrap(True)
        lay.addWidget(burp_help)

        burp_form = QFormLayout()
        burp_form.setSpacing(10)
        self.burp_url_edit = QLineEdit()
        self.burp_url_edit.setPlaceholderText("e.g. http://localhost:1337")
        self.burp_key_edit = QLineEdit()
        self.burp_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.burp_key_edit.setPlaceholderText("Burp API key")
        # prefill from the vault (best-effort; never crash the UI on a keyring error)
        try:
            self._store = SecretStore()
            self.burp_url_edit.setText(self._store.get("burp_api_url") or "")
            self.burp_key_edit.setText(self._store.get("burp_api_key") or "")
        except Exception:  # noqa: BLE001
            self._store = None
        burp_form.addRow("Burp API URL", self.burp_url_edit)
        burp_form.addRow("Burp API key", self.burp_key_edit)
        lay.addWidget(self._card(burp_form))

        save_row = QHBoxLayout()
        self.burp_save_btn = QPushButton("Save Burp settings")
        self.burp_save_btn.setObjectName("Primary")
        self.burp_save_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.burp_save_btn.clicked.connect(self._save_burp)
        save_row.addWidget(self.burp_save_btn)
        self.burp_status = QLabel("")
        self.burp_status.setObjectName("PageSub")
        save_row.addWidget(self.burp_status)
        save_row.addStretch(1)
        lay.addLayout(save_row)

        # --- OWASP ZAP (spider/AJAX discovery for Deep scan) ---
        zap_title = QLabel("OWASP ZAP (Deep-scan discovery)")
        zap_title.setStyleSheet("font-weight: 600; font-size: 11pt;")
        lay.addSpacing(6)
        lay.addWidget(zap_title)
        zap_help = QLabel(
            "Point at a running ZAP daemon to power Deep scan's AJAX-spider endpoint "
            "discovery (browser-renders single-page apps to find hidden API URLs). Optional."
        )
        zap_help.setObjectName("PageSub")
        zap_help.setWordWrap(True)
        lay.addWidget(zap_help)

        zap_form = QFormLayout()
        zap_form.setSpacing(10)
        self.zap_url_edit = QLineEdit()
        self.zap_url_edit.setPlaceholderText("e.g. http://localhost:8090")
        self.zap_key_edit = QLineEdit()
        self.zap_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.zap_key_edit.setPlaceholderText("ZAP API key")
        try:
            store = self._store or SecretStore()
            self.zap_url_edit.setText(store.get("zap_api_url") or "")
            self.zap_key_edit.setText(store.get("zap_api_key") or "")
        except Exception:  # noqa: BLE001
            pass
        zap_form.addRow("ZAP API URL", self.zap_url_edit)
        zap_form.addRow("ZAP API key", self.zap_key_edit)
        lay.addWidget(self._card(zap_form))

        zap_row = QHBoxLayout()
        self.zap_save_btn = QPushButton("Save ZAP settings")
        self.zap_save_btn.setObjectName("Primary")
        self.zap_save_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.zap_save_btn.clicked.connect(self._save_zap)
        zap_row.addWidget(self.zap_save_btn)
        self.zap_status = QLabel("")
        self.zap_status.setObjectName("PageSub")
        zap_row.addWidget(self.zap_status)
        zap_row.addStretch(1)
        lay.addLayout(zap_row)

        about = QLabel(
            f"<b>Vajra {__version__}</b><br>"
            "Authorized-use, human-in-the-loop AI web-application pentest orchestrator.<br>"
            "The LLM only proposes; sandboxed code decides how and whether every action runs."
        )
        about.setWordWrap(True)
        about.setObjectName("PageSub")
        lay.addSpacing(8)
        lay.addWidget(about)
        lay.addStretch(1)
        return page

    def _save_burp(self) -> None:
        url = self.burp_url_edit.text().strip()
        key = self.burp_key_edit.text().strip()
        # Apply to the current process immediately so a run this session picks it up…
        if url:
            os.environ["VAJRA_BURP_URL"] = url
        if key:
            os.environ["VAJRA_BURP_KEY"] = key
        # …and persist to the OS keychain for next time.
        try:
            store = self._store or SecretStore()
            if url:
                store.set("burp_api_url", url)
            if key:
                store.set("burp_api_key", key)
            self.burp_status.setText("Saved to keychain ✓" if url or key else "Nothing to save.")
        except Exception as exc:  # noqa: BLE001
            self.burp_status.setText(f"Applied for this session; keychain unavailable ({exc}).")

    def _save_zap(self) -> None:
        url = self.zap_url_edit.text().strip()
        key = self.zap_key_edit.text().strip()
        if url:
            os.environ["VAJRA_ZAP_URL"] = url
        if key:
            os.environ["VAJRA_ZAP_KEY"] = key
        try:
            store = self._store or SecretStore()
            if url:
                store.set("zap_api_url", url)
            if key:
                store.set("zap_api_key", key)
            self.zap_status.setText("Saved to keychain ✓" if url or key else "Nothing to save.")
        except Exception as exc:  # noqa: BLE001
            self.zap_status.setText(f"Applied for this session; keychain unavailable ({exc}).")

    def _load_integrations_to_env(self) -> None:
        """Push stored Burp/ZAP config into the environment so the worker can use it."""
        try:
            store = SecretStore()
        except Exception:  # noqa: BLE001
            return
        for secret, env in (("burp_api_url", "VAJRA_BURP_URL"), ("burp_api_key", "VAJRA_BURP_KEY"),
                            ("zap_api_url", "VAJRA_ZAP_URL"), ("zap_api_key", "VAJRA_ZAP_KEY")):
            if env not in os.environ:
                val = store.get(secret)
                if val:
                    os.environ[env] = val

    def _on_theme_toggle(self, on: bool) -> None:
        self._dark = bool(on)
        self.setStyleSheet(theme.stylesheet(self._dark))

    # --- helpers --------------------------------------------------------------

    def _on_demo_toggle(self, on: bool) -> None:
        for w in (self.model_edit, self.key_edit, self.provider_combo, self.stub_check):
            w.setEnabled(not on)
        if on:
            self.direct_check.setChecked(False)
            self._set_status("Demo mode: offline scripted run — approval cards still appear.")

    def _on_direct_toggle(self, on: bool) -> None:
        # Direct scan needs no LLM; grey the model/key fields and disable demo.
        for w in (self.model_edit, self.key_edit, self.provider_combo):
            w.setEnabled(not on)
        if on:
            self.demo_check.setChecked(False)
            self._set_status("Direct scan: real tools via Docker against your URL — no API key needed.")
        elif not self.deep_check.isChecked():
            for w in (self.model_edit, self.key_edit, self.provider_combo):
                w.setEnabled(True)

    def _on_deep_toggle(self, on: bool) -> None:
        # Deep scan runs inside the Direct-scan path, so turning it on implies Direct.
        if on:
            self.direct_check.setChecked(True)
            self._set_status("Deep scan: crawl for parameterized endpoints, then sqlmap + dalfox "
                             "each. Slower, finds injection issues. No API key needed.")

    def _on_provider_change(self, text: str) -> None:
        defaults = {
            "Anthropic (Claude)": DEFAULT_MODEL,
            "OpenAI": "openai/gpt-4o",
            "Google (Gemini)": "gemini/gemini-1.5-pro",
            "Ollama (local)": "ollama/llama3",
        }
        self.model_edit.setText(defaults.get(text, DEFAULT_MODEL))
        self.key_edit.setPlaceholderText(
            "not needed for Ollama" if text.startswith("Ollama")
            else "blank → uses provider key from environment"
        )

    def _log(self, text: str) -> None:
        self.feed.appendPlainText(text)

    def _set_status(self, text: str) -> None:
        # status now lives on the dashboard; keep a single sink so callers don't care.
        if hasattr(self, "dash_status"):
            self.dash_status.setText(text)

    def _set_run_status(self, html: str) -> None:
        """Live banner on the Activity page showing the currently-running tool/phase."""
        if hasattr(self, "run_status"):
            self.run_status.setText(html)

    # backwards-compatible alias: some call sites used a `status` label.
    @property
    def status(self):  # pragma: no cover - thin shim
        return getattr(self, "dash_status", None)

    # --- run lifecycle --------------------------------------------------------

    def _on_start(self) -> None:
        if self._thread is not None:
            return
        self.findings.setRowCount(0)
        self.feed.clear()
        self.export_btn.setEnabled(False)
        self._blackboard = None

        cfg = RunConfig(
            target=self.target_edit.text().strip(),
            target_host=self.host_edit.text().strip(),
            model=self.model_edit.text().strip() or None,
            api_key=self.key_edit.text().strip() or None,
            lab=self.lab_check.isChecked(),
            yolo=self.yolo_check.isChecked(),
            stub_tools=self.stub_check.isChecked(),
            demo=self.demo_check.isChecked(),
            direct=self.direct_check.isChecked() or self.deep_check.isChecked(),
            deep=self.deep_check.isChecked(),
            auth_headers=[self.auth_edit.text().strip()] if self.auth_edit.text().strip() else [],
        )
        if not cfg.target or not cfg.target_host:
            QMessageBox.warning(self, "Missing input", "Target URL and scope host are required.")
            return

        self.start_btn.setEnabled(False)
        self._set_status("Running…")
        self._set_run_status("▶ Starting assessment…")
        self._select("activity")
        self._log(f"== assessing {cfg.target} (scope: {cfg.target_host}) ==")

        self._thread = QThread(self)
        self._worker = EngineWorker(cfg)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.event.connect(self._on_event)
        self._worker.approvalRequested.connect(self._on_approval)
        self._worker.finished.connect(self._on_finished)
        self._worker.failed.connect(self._on_failed)
        self._thread.start()

    @Slot(str, dict)
    def _on_event(self, kind: str, payload: dict) -> None:
        if kind == "assistant" and payload.get("text"):
            self._log(f"\n🧠 {payload['text'].strip()}")
        elif kind == "tool_proposed":
            self._log(f"  → {payload['tool']} {payload.get('target', '')} {payload.get('options') or ''}")
            self._set_run_status(f"⏳ Running <b>{payload['tool']}</b> against "
                                 f"{payload.get('target', '')}…")
        elif kind == "tool_result":
            self._log(f"    {payload['status']}: {payload['summary']}")
            self._set_run_status(f"✓ <b>{payload.get('tool', 'tool')}</b> "
                                 f"{payload.get('status', '')} — {payload.get('summary', '')}")
        elif kind == "finding":
            self._add_finding_row(payload)
        elif kind == "finish":
            self._log(f"\n✔ {payload.get('summary', '')}")
        elif kind == "info":
            self._log(f"  · {payload.get('text', '')}")
            self._set_run_status(f"· {payload.get('text', '')}")
        elif kind == "phase":
            self._log(f"\n— {payload.get('text', '')} —")
            self._set_run_status(f"▶ {payload.get('text', '')}")
        elif kind == "validation_attempt":
            self._log(f"  validating: {payload.get('title', '')}")
        elif kind == "validation":
            result = payload.get("result", "")
            self._log(f"    {payload.get('title', '')}: {result}")
            if result == "confirmed":
                self._update_finding_status(payload.get("title", ""), "confirmed")
        elif kind == "screenshot":
            if payload.get("ok"):
                self._log(f"    📷 screenshot captured for {payload.get('title', '')}")
            else:
                self._log(f"    (screenshot skipped: {payload.get('error', 'n/a')})")

    def _add_finding_row(self, payload: dict) -> None:
        row = self.findings.rowCount()
        self.findings.insertRow(row)
        sev = payload.get("severity", "info")
        sev_item = QTableWidgetItem(sev)
        sev_item.setForeground(QColor(_SEVERITY_COLORS.get(sev, "#607d8b")))
        self.findings.setItem(row, 0, sev_item)
        self.findings.setItem(row, 1, QTableWidgetItem(payload.get("title", "")))
        self.findings.setItem(row, 2, QTableWidgetItem(payload.get("target", "")))
        self.findings.setItem(row, 3, QTableWidgetItem(payload.get("status", "candidate")))

    def _update_finding_status(self, title: str, status: str) -> None:
        for row in range(self.findings.rowCount()):
            item = self.findings.item(row, 1)
            if item is not None and item.text() == title:
                self.findings.setItem(row, 3, QTableWidgetItem(status))
                return

    @Slot(object)
    def _on_approval(self, req: ApprovalRequest) -> None:
        self._pending = req
        inv = req.invocation
        self.approval_label.setText(
            f"⚠ Approve running <b>{inv.tool_name}</b> ({inv.risk.value}) against "
            f"<b>{inv.target}</b>?" + (f"<br><i>{inv.rationale}</i>" if inv.rationale else "")
        )
        self.approval_card.setVisible(True)
        self._select("activity")

    def _respond(self, approved: bool, remember: bool) -> None:
        if self._pending is None:
            return
        self._pending.respond(approved, remember_session=remember)
        self._pending = None
        self.approval_card.setVisible(False)

    @Slot(object, object)
    def _on_finished(self, blackboard, audit_intact) -> None:
        self._blackboard = blackboard
        self._audit_intact = bool(audit_intact)
        n_candidate = len(blackboard.candidate_findings())
        n_report = len(blackboard.reportable_findings())
        self._set_status(
            f"Done. {n_report} confirmed, {n_candidate} candidate(s), "
            f"{len(blackboard.evidence)} evidence item(s). Audit chain "
            f"{'intact' if self._audit_intact else 'BROKEN'}."
        )
        self.export_btn.setEnabled(True)
        self.report_hint.setText(f"Ready to export: {n_report} confirmed, {n_candidate} candidate(s).")
        self._set_run_status(f"✔ Finished — {n_report} confirmed, {n_candidate} candidate(s).")
        self._refresh_dashboard()
        self._teardown_thread()
        self._select("findings")

    @Slot(str)
    def _on_failed(self, message: str) -> None:
        self._log(f"\n✗ error: {message}")
        self._set_status(f"Failed: {message}")
        self._set_run_status(f"✗ Failed: {message}")
        QMessageBox.critical(self, "Assessment failed", message)
        self._teardown_thread()

    def _teardown_thread(self) -> None:
        if self._thread is not None:
            self._thread.quit()
            self._thread.wait(2000)
        self._thread = None
        self._worker = None
        self.start_btn.setEnabled(True)

    def _on_export(self) -> None:
        if self._blackboard is None:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save report", "vajra-report.md",
            "Markdown (*.md);;Word document (*.docx);;PDF (*.pdf)",
        )
        if not path:
            return
        try:
            write_report(self._blackboard, path, audit_intact=self._audit_intact)
        except Exception as exc:  # noqa: BLE001 — surface render failures to the user
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        self._set_status(f"Report written to {path}")
        self.report_hint.setText(f"Last report: {path}")
