"""
Scan View — Virus & threat protection page.
Modelled after Windows Security scan page.
"""
import os
from typing import Optional, Callable

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QFileDialog, QTableWidget,
    QTableWidgetItem, QHeaderView, QSplitter,
    QScrollArea, QFrame,
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont

from ui.theme import C
from ui.widgets import TerminalLog, ScanProgressCard, ThreatBadge, Divider


class _ScanOption(QFrame):
    """A single scan option row — like Windows Security scan options list."""
    clicked_sig = pyqtSignal()

    def __init__(self, title: str, desc: str, parent=None):
        super().__init__(parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._set_normal()
        lo = QHBoxLayout(self)
        lo.setContentsMargins(16, 12, 16, 12)
        lo.setSpacing(14)

        txt = QVBoxLayout()
        txt.setSpacing(2)
        t = QLabel(title)
        t.setStyleSheet(f"color:{C['text']}; font-size:13px; font-weight:600; background:transparent;")
        d = QLabel(desc)
        d.setStyleSheet(f"color:{C['text3']}; font-size:11px; background:transparent;")
        d.setWordWrap(True)
        txt.addWidget(t)
        txt.addWidget(d)
        lo.addLayout(txt, 1)

        arrow = QLabel("›")
        arrow.setStyleSheet(f"color:{C['text4']}; font-size:20px; background:transparent;")
        lo.addWidget(arrow)

    def _set_normal(self):
        self.setStyleSheet(
            f"QFrame{{background:{C['surface2']};border:1px solid {C['border']};"
            f"border-radius:8px;}}"
            f"QFrame:hover{{background:{C['surface3']};border-color:{C['border2']};}}"
        )

    def mousePressEvent(self, e):
        self.clicked_sig.emit()

    def setEnabled(self, on: bool):
        super().setEnabled(on)
        opacity = "1.0" if on else "0.4"
        self.setStyleSheet(
            f"QFrame{{background:{C['surface2']};border:1px solid {C['border']};"
            f"border-radius:8px;opacity:{opacity};}}"
        )


class ScanView(QWidget):
    scan_requested = pyqtSignal(str, list)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._build()

    def _build(self):
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea{border:none;}")

        page = QWidget()
        page.setStyleSheet(f"background:{C['win_base']};")
        lo = QVBoxLayout(page)
        lo.setContentsMargins(28, 22, 28, 28)
        lo.setSpacing(16)
        scroll.setWidget(page)
        outer.addWidget(scroll)

        # heading
        hdr = QHBoxLayout()
        h1 = QLabel("Virus & threat protection")
        h1.setStyleSheet(f"color:{C['text']}; font-size:22px; font-weight:700;")
        self._status_lbl = QLabel("No current threats.")
        self._status_lbl.setStyleSheet(f"color:{C['text3']}; font-size:12px;")
        hdr.addWidget(h1)
        hdr.addStretch()
        hdr.addWidget(self._status_lbl)
        lo.addLayout(hdr)

        sub = QLabel("Protect your device by scanning for threats.")
        sub.setStyleSheet(f"color:{C['text3']}; font-size:13px;")
        lo.addWidget(sub)
        lo.addWidget(Divider())

        # scan progress
        self.scan_progress = ScanProgressCard()
        lo.addWidget(self.scan_progress)
        self.scan_progress.hide()

        # quick action buttons row
        qa_row = QHBoxLayout()
        qa_row.setSpacing(10)
        self._quick_btn = QPushButton("Quick scan")
        self._quick_btn.setObjectName("AccentBtn")
        self._quick_btn.setFixedHeight(36)
        self._stop_btn = QPushButton("Cancel scan")
        self._stop_btn.setObjectName("DestructBtn")
        self._stop_btn.setFixedHeight(36)
        self._stop_btn.setEnabled(False)
        qa_row.addWidget(self._quick_btn)
        qa_row.addWidget(self._stop_btn)
        qa_row.addStretch()
        lo.addLayout(qa_row)

        # scan options section
        opt_lbl = QLabel("Scan options")
        opt_lbl.setStyleSheet(
            f"color:{C['text']}; font-size:15px; font-weight:700; margin-top:6px;"
        )
        lo.addWidget(opt_lbl)

        self._opts: dict[str, _ScanOption] = {}
        options = [
            ("full",   "Full scan",
             "Check all files and running programs on your device. This may take over an hour."),
            ("folder", "Custom scan",
             "Choose which files and locations you want to check."),
            ("usb",    "Microsoft Defender Offline scan",
             "Scan removable drives and USB devices for threats."),
        ]
        for mode, title, desc in options:
            opt = _ScanOption(title, desc)
            opt.clicked_sig.connect(lambda m=mode: self._on_option(m))
            lo.addWidget(opt)
            self._opts[mode] = opt

        lo.addWidget(Divider())

        # threats section
        threats_hdr = QHBoxLayout()
        tl = QLabel("Current threats")
        tl.setStyleSheet(f"color:{C['text']}; font-size:15px; font-weight:700;")
        self._threat_count = QLabel("No threats found")
        self._threat_count.setStyleSheet(f"color:{C['text3']}; font-size:12px;")
        self._qall_btn = QPushButton("Quarantine all")
        self._qall_btn.setObjectName("DestructBtn")
        self._qall_btn.setFixedHeight(30)
        self._qall_btn.setEnabled(False)
        threats_hdr.addWidget(tl)
        threats_hdr.addStretch()
        threats_hdr.addWidget(self._threat_count)
        threats_hdr.addSpacing(12)
        threats_hdr.addWidget(self._qall_btn)
        lo.addLayout(threats_hdr)

        self._table = QTableWidget()
        self._table.setColumnCount(5)
        self._table.setHorizontalHeaderLabels(
            ["Threat name", "Alert level", "Score", "File", "Details"]
        )
        self._table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self._table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)
        self._table.setAlternatingRowColors(True)
        self._table.setMinimumHeight(180)
        lo.addWidget(self._table)

        lo.addWidget(Divider())
        log_lbl = QLabel("Protection history")
        log_lbl.setStyleSheet(f"color:{C['text']}; font-size:15px; font-weight:700;")
        lo.addWidget(log_lbl)
        self.scan_log = TerminalLog()
        self.scan_log.setFixedHeight(160)
        lo.addWidget(self.scan_log)
        lo.addStretch()

        # wire
        self._quick_btn.clicked.connect(lambda: self.scan_requested.emit("quick", []))
        self._stop_btn.clicked.connect(self._on_stop)
        self._stop_cb: Optional[Callable] = None

    def _on_option(self, mode: str):
        if mode == "folder":
            d = QFileDialog.getExistingDirectory(self, "Select folder", os.path.expanduser("~"))
            if not d: return
            self.scan_requested.emit("folder", [d])
        elif mode == "usb":
            self.scan_requested.emit("usb", [])
        elif mode == "full":
            self.scan_requested.emit("full", [])

    def _on_stop(self):
        if self._stop_cb:
            self._stop_cb()

    def set_stop_callback(self, cb: Callable):
        self._stop_cb = cb

    # ── state updates ───────────────────────────────────────────────────────
    def start_scan_ui(self, name: str):
        self._status_lbl.setText(f"Scan in progress: {name}")
        self._status_lbl.setStyleSheet(f"color:{C['accent_light']}; font-size:12px;")
        self.scan_progress.start_scan(name)
        self.scan_progress.show()
        self._quick_btn.setEnabled(False)
        for o in self._opts.values(): o.setEnabled(False)
        self._stop_btn.setEnabled(True)
        self._table.setRowCount(0)
        self._threat_count.setText("No threats found")
        self.scan_log.clear_log()
        self.scan_log.log("SYSTEM", f"{name} started.")

    def update_progress(self, path: str, files: int, threats: int):
        self.scan_progress.update_progress(path, files, threats)
        n = f"{threats} threat{'s' if threats != 1 else ''} found" if threats else "No threats found"
        self._threat_count.setText(n)

    def finish_scan_ui(self, files: int, threats: int, secs: float):
        self.scan_progress.finish_scan(files, threats, secs)
        self._quick_btn.setEnabled(True)
        for o in self._opts.values(): o.setEnabled(True)
        self._stop_btn.setEnabled(False)
        self._qall_btn.setEnabled(threats > 0)
        color = C["green"] if threats == 0 else C["red"]
        msg = f"No threats found. {files:,} files scanned." if threats == 0 \
              else f"{threats} threat{'s' if threats!=1 else ''} detected. Action recommended."
        self._status_lbl.setText(msg)
        self._status_lbl.setStyleSheet(f"color:{color}; font-size:12px;")
        self.scan_log.log("SYSTEM", f"Complete — {files:,} files · {threats} threats · {secs:.1f}s")

    def add_threat_row(self, path: str, name: str, level: str, score: int, reason: str):
        row = self._table.rowCount()
        self._table.insertRow(row)
        col = {
            "Critical": C["red"], "Dangerous": C["orange"],
            "Suspicious": C["yellow"],
        }.get(level, C["text2"])
        score_txt = f"{score}/100"
        for i, txt in enumerate([
            name, level, score_txt, os.path.basename(path), reason[:70]
        ]):
            item = QTableWidgetItem(txt)
            item.setForeground(QColor(col))
            item.setData(Qt.ItemDataRole.UserRole, path)
            self._table.setItem(row, i, item)
        lvl_log = {"Critical":"CRITICAL","Dangerous":"DANGER","Suspicious":"WARN"}.get(level,"WARN")
        self.scan_log.log(lvl_log, f"[{score}/100] {os.path.basename(path)} — {name}")

    def get_all_file_paths(self) -> list:
        paths = []
        for r in range(self._table.rowCount()):
            it = self._table.item(r, 0)
            if it: paths.append(it.data(Qt.ItemDataRole.UserRole))
        return paths
