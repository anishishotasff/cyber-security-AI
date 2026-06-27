"""USB / Device security view."""
from datetime import datetime
from typing import Optional
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QScrollArea, QFrame,
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from ui.theme import C
from ui.widgets import StatCard, TerminalLog, Divider


class _StatusBanner(QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(60)
        self._lo = QHBoxLayout(self)
        self._lo.setContentsMargins(18, 0, 18, 0)
        self._lo.setSpacing(12)
        self._dot = QLabel("●")
        self._dot.setFixedWidth(18)
        self._msg = QLabel("USB monitor active — watching for removable drives.")
        self._msg.setStyleSheet("background:transparent;")
        self._lo.addWidget(self._dot)
        self._lo.addWidget(self._msg, 1)
        self.set_state("idle")

    def set_state(self, state: str, text: str = ""):
        styles = {
            "idle":    (C["green"],  C["green_bg"],  C["green_border"],
                        "USB monitor active — watching for removable drives."),
            "scanning":(C["yellow"], C["yellow_bg"], C["yellow_border"], text),
            "threat":  (C["red"],    C["red_bg"],    C["red_border"],    text),
            "clean":   (C["green"],  C["green_bg"],  C["green_border"],  text),
        }
        col, bg, bdr, msg = styles.get(state, styles["idle"])
        if text:
            msg = text
        self.setStyleSheet(
            f"QFrame{{background:{bg};border:1px solid {bdr};border-radius:8px;}}"
        )
        self._dot.setStyleSheet(f"color:{col}; font-size:16px; background:transparent;")
        self._msg.setStyleSheet(
            f"color:{col}; font-size:13px; font-weight:600; background:transparent;"
        )
        self._msg.setText(msg)


class USBView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._build()

    def _build(self):
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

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

        h1 = QLabel("Device security")
        h1.setStyleSheet(f"color:{C['text']}; font-size:22px; font-weight:700;")
        sub = QLabel("USB drives are scanned automatically when connected.")
        sub.setStyleSheet(f"color:{C['text3']}; font-size:13px;")
        lo.addWidget(h1)
        lo.addWidget(sub)
        lo.addWidget(Divider())

        self._banner = _StatusBanner()
        lo.addWidget(self._banner)

        # tiles
        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self._t_scanned = StatCard("Drives scanned",  "0", color=C["accent"])
        self._t_threats = StatCard("Threats found",   "0", color=C["red"])
        self._t_safe    = StatCard("Clean drives",    "0", color=C["green"])
        self._t_hidden  = StatCard("Hidden files",    "0", color=C["yellow"])
        for t in [self._t_scanned, self._t_threats, self._t_safe, self._t_hidden]:
            t.setFixedHeight(90)
            tiles.addWidget(t)
        lo.addLayout(tiles)

        # history table
        hist_lbl = QLabel("Scan history")
        hist_lbl.setStyleSheet(f"color:{C['text']}; font-size:15px; font-weight:700;")
        lo.addWidget(hist_lbl)

        self._tbl = QTableWidget()
        self._tbl.setColumnCount(6)
        self._tbl.setHorizontalHeaderLabels(
            ["Time", "Drive", "Label", "Files scanned", "Threats", "Result"]
        )
        self._tbl.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._tbl.verticalHeader().setVisible(False)
        self._tbl.setAlternatingRowColors(True)
        self._tbl.setFixedHeight(150)
        lo.addWidget(self._tbl)

        lo.addWidget(Divider())
        log_lbl = QLabel("Scan details")
        log_lbl.setStyleSheet(f"color:{C['text']}; font-size:15px; font-weight:700;")
        lo.addWidget(log_lbl)
        self.scan_log = TerminalLog()
        lo.addWidget(self.scan_log, 1)

    # ── public ─────────────────────────────────────────────────────────────
    def on_usb_inserted(self, drive: str, label: str):
        self._banner.set_state("scanning", f"Scanning {label} ({drive})…")
        self.scan_log.log("USB", f"Drive inserted: {drive}  ({label})")

    def on_usb_removed(self, drive: str):
        self._banner.set_state("idle")
        self.scan_log.log("USB", f"Drive removed: {drive}")

    def on_scan_complete(self, drive: str, label: str,
                         files: int, threats: int, hidden: int):
        if threats > 0:
            self._banner.set_state(
                "threat", f"{threats} threat(s) found on {drive}. Action recommended."
            )
        else:
            self._banner.set_state(
                "clean", f"{drive} is clean — {files} files scanned, no threats."
            )

        ts = datetime.now().strftime("%H:%M:%S")
        col = C["red"] if threats else C["green"]
        result = f"{threats} threats" if threats else "Clean"
        row = self._tbl.rowCount()
        self._tbl.insertRow(row)
        for c, txt in enumerate([ts, drive, label, str(files), str(threats), result]):
            it = QTableWidgetItem(txt)
            it.setForeground(QColor(col))
            self._tbl.setItem(row, c, it)

        def _inc(card):
            try: card.set_value(str(int(card._val.text()) + 1))
            except Exception: pass

        _inc(self._t_scanned)
        if threats > 0:
            try: self._t_threats.set_value(str(int(self._t_threats._val.text()) + threats))
            except Exception: pass
        else:
            _inc(self._t_safe)
        if hidden > 0:
            try: self._t_hidden.set_value(str(int(self._t_hidden._val.text()) + hidden))
            except Exception: pass

        self.scan_log.log(
            "CRITICAL" if threats else "INFO",
            f"Scan complete: {drive}  files={files}  threats={threats}  hidden={hidden}"
        )

    def log_warning(self, msg: str):
        self.scan_log.log("WARN", msg)
