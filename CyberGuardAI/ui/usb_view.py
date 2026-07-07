"""
USB / Device security view — animated, live scanning UI.
"""
from datetime import datetime
from typing import Optional

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QScrollArea, QFrame, QProgressBar, QPushButton,
    QGraphicsOpacityEffect,
)
from PyQt6.QtCore import (
    Qt, QTimer, QPropertyAnimation, QEasingCurve,
    pyqtProperty, QObject, pyqtSignal, QSequentialAnimationGroup,
    QParallelAnimationGroup,
)
from PyQt6.QtGui import QColor, QFont, QPainter, QPen, QBrush, QPainterPath
from ui.theme import C
from ui.widgets import StatCard, TerminalLog, Divider


# ──────────────────────────────────────────────────────────────────────────────
# Animated pulsing dot
# ──────────────────────────────────────────────────────────────────────────────

class _PulseDot(QWidget):
    """A coloured dot that pulses when active."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(18, 18)
        self._color = QColor(C["green"])
        self._radius = 6.0
        self._pulsing = False
        self._anim: Optional[QPropertyAnimation] = None

    def set_color(self, hex_color: str):
        self._color = QColor(hex_color)
        self.update()

    def set_pulsing(self, on: bool):
        if on == self._pulsing:
            return
        self._pulsing = on
        if on:
            self._anim = QPropertyAnimation(self, b"_dot_radius")
            self._anim.setDuration(700)
            self._anim.setStartValue(4.0)
            self._anim.setEndValue(8.0)
            self._anim.setEasingCurve(QEasingCurve.Type.InOutSine)
            self._anim.setLoopCount(-1)
            self._anim.start()
        else:
            if self._anim:
                self._anim.stop()
                self._anim = None
            self._radius = 6.0
            self.update()

    @pyqtProperty(float)
    def _dot_radius(self) -> float:
        return self._radius

    @_dot_radius.setter
    def _dot_radius(self, v: float):
        self._radius = v
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        cx, cy = self.width() / 2, self.height() / 2
        # Glow ring
        glow = QColor(self._color)
        glow.setAlpha(60)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(glow))
        p.drawEllipse(int(cx - self._radius * 1.6), int(cy - self._radius * 1.6),
                      int(self._radius * 3.2), int(self._radius * 3.2))
        # Core dot
        p.setBrush(QBrush(self._color))
        p.drawEllipse(int(cx - self._radius), int(cy - self._radius),
                      int(self._radius * 2), int(self._radius * 2))


# ──────────────────────────────────────────────────────────────────────────────
# Animated scan progress bar with file counter
# ──────────────────────────────────────────────────────────────────────────────

class _LiveScanBar(QFrame):
    """Live scanning progress bar with animated shimmer and file counter."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(72)
        self.setStyleSheet(
            f"QFrame{{background:{C['surface2']};border:1px solid {C['border']};"
            f"border-radius:10px;}}"
        )
        lo = QVBoxLayout(self)
        lo.setContentsMargins(16, 10, 16, 10)
        lo.setSpacing(6)

        # Top row: label + counter
        top = QHBoxLayout()
        self._lbl = QLabel("Scanning USB drive…")
        self._lbl.setStyleSheet(
            f"color:{C['accent_light']}; font-size:12px; font-weight:600; background:transparent;"
        )
        self._counter = QLabel("0 files scanned")
        self._counter.setStyleSheet(
            f"color:{C['text3']}; font-size:11px; background:transparent;"
        )
        top.addWidget(self._lbl)
        top.addStretch()
        top.addWidget(self._counter)
        lo.addLayout(top)

        # Progress bar
        self._bar = QProgressBar()
        self._bar.setRange(0, 0)   # indeterminate by default
        self._bar.setFixedHeight(5)
        self._bar.setTextVisible(False)
        self._bar.setStyleSheet(f"""
            QProgressBar {{
                background: {C['border']};
                border: none;
                border-radius: 2px;
            }}
            QProgressBar::chunk {{
                background: qlineargradient(
                    x1:0, y1:0, x2:1, y2:0,
                    stop:0 {C['accent']},
                    stop:0.5 {C['accent_light']},
                    stop:1 {C['accent']}
                );
                border-radius: 2px;
            }}
        """)
        lo.addWidget(self._bar)

        # Current file label
        self._file_lbl = QLabel("")
        self._file_lbl.setStyleSheet(
            f"color:{C['text4']}; font-size:10px; background:transparent;"
        )
        self._file_lbl.setWordWrap(False)
        lo.addWidget(self._file_lbl)

        self.hide()

    def start(self, drive: str):
        self._lbl.setText(f"Scanning {drive} for threats…")
        self._counter.setText("0 files scanned")
        self._file_lbl.setText("")
        self._bar.setRange(0, 0)
        self.show()

    def update(self, file_path: str, count: int):
        self._counter.setText(f"{count:,} files scanned")
        # Truncate long paths
        if len(file_path) > 60:
            file_path = "…" + file_path[-57:]
        self._file_lbl.setText(file_path)

    def finish(self, total: int, threats: int):
        self._bar.setRange(0, 100)
        self._bar.setValue(100)
        color = C["red"] if threats > 0 else C["green"]
        msg = f"⚠ {threats} threat(s) found!" if threats > 0 else "✓ Drive is clean"
        self._lbl.setText(msg)
        self._lbl.setStyleSheet(
            f"color:{color}; font-size:12px; font-weight:700; background:transparent;"
        )
        self._counter.setText(f"{total:,} files scanned")
        self._bar.setStyleSheet(f"""
            QProgressBar {{
                background: {C['border']};
                border: none;
                border-radius: 2px;
            }}
            QProgressBar::chunk {{
                background: {color};
                border-radius: 2px;
            }}
        """)

    def hide_after(self, ms: int = 4000):
        QTimer.singleShot(ms, self.hide)


# ──────────────────────────────────────────────────────────────────────────────
# Status Banner (colour-coded, animated)
# ──────────────────────────────────────────────────────────────────────────────

class _StatusBanner(QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(64)
        self._lo = QHBoxLayout(self)
        self._lo.setContentsMargins(18, 0, 18, 0)
        self._lo.setSpacing(14)

        self._dot = _PulseDot()
        self._msg = QLabel("USB monitor active — watching for removable drives.")
        self._msg.setStyleSheet("background:transparent;")

        self._lo.addWidget(self._dot)
        self._lo.addWidget(self._msg, 1)
        self.set_state("idle")

    def set_state(self, state: str, text: str = ""):
        styles = {
            "idle":     (C["green"],  C["green_bg"],  C["green_border"],
                         "USB monitor active — watching for removable drives.", False),
            "scanning": (C["yellow"], C["yellow_bg"], C["yellow_border"], text, True),
            "threat":   (C["red"],    C["red_bg"],    C["red_border"],    text, True),
            "clean":    (C["green"],  C["green_bg"],  C["green_border"],  text, False),
        }
        col, bg, bdr, msg, pulsing = styles.get(state, styles["idle"])
        if text:
            msg = text
        self.setStyleSheet(
            f"QFrame{{background:{bg};border:1px solid {bdr};border-radius:8px;}}"
        )
        self._dot.set_color(col)
        self._dot.set_pulsing(pulsing)
        self._msg.setStyleSheet(
            f"color:{col}; font-size:13px; font-weight:600; background:transparent;"
        )
        self._msg.setText(msg)


# ──────────────────────────────────────────────────────────────────────────────
# Threat alert row (animated pop-in)
# ──────────────────────────────────────────────────────────────────────────────

class _ThreatRow(QFrame):
    """A single detected threat row with pop-in animation."""

    def __init__(self, file_name: str, threat_name: str,
                 level: str, score: int, parent=None):
        super().__init__(parent)
        col = {
            "Critical": C["red"], "Dangerous": C["orange"],
            "Suspicious": C["yellow"],
        }.get(level, C["text2"])

        self.setStyleSheet(
            f"QFrame{{background:{C['surface2']};border:1px solid {col}40;"
            f"border-left:3px solid {col};border-radius:6px;}}"
        )

        lo = QHBoxLayout(self)
        lo.setContentsMargins(14, 10, 14, 10)
        lo.setSpacing(12)

        icon = QLabel("⚠" if level in ("Critical", "Dangerous") else "⚡")
        icon.setStyleSheet(f"color:{col}; font-size:16px; background:transparent;")
        icon.setFixedWidth(22)

        info = QVBoxLayout()
        info.setSpacing(2)
        name_lbl = QLabel(f"{threat_name}")
        name_lbl.setStyleSheet(
            f"color:{col}; font-size:13px; font-weight:700; background:transparent;"
        )
        file_lbl = QLabel(file_name)
        file_lbl.setStyleSheet(
            f"color:{C['text3']}; font-size:11px; background:transparent;"
        )
        info.addWidget(name_lbl)
        info.addWidget(file_lbl)

        badge = QLabel(f"{score}/100")
        badge.setFixedWidth(52)
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        badge.setStyleSheet(
            f"background:{col}20;color:{col};border:1px solid {col}60;"
            f"border-radius:4px;font-size:11px;font-weight:700;padding:3px 6px;"
        )

        lo.addWidget(icon)
        lo.addLayout(info, 1)
        lo.addWidget(badge)

        # Fade-in animation
        effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(effect)
        anim = QPropertyAnimation(effect, b"opacity")
        anim.setDuration(400)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        anim.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)


# ──────────────────────────────────────────────────────────────────────────────
# Main USB View
# ──────────────────────────────────────────────────────────────────────────────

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
        self._lo = QVBoxLayout(page)
        self._lo.setContentsMargins(28, 22, 28, 28)
        self._lo.setSpacing(16)
        scroll.setWidget(page)
        outer.addWidget(scroll)

        # ── Heading ──────────────────────────────────────────────────────
        h1 = QLabel("Device security")
        h1.setStyleSheet(f"color:{C['text']}; font-size:22px; font-weight:700;")
        sub = QLabel("USB drives are scanned automatically when connected. "
                     "All threats are detected in real-time.")
        sub.setStyleSheet(f"color:{C['text3']}; font-size:13px;")
        self._lo.addWidget(h1)
        self._lo.addWidget(sub)
        self._lo.addWidget(Divider())

        # ── Status banner ─────────────────────────────────────────────────
        self._banner = _StatusBanner()
        self._lo.addWidget(self._banner)

        # ── Live scan bar ─────────────────────────────────────────────────
        self._scan_bar = _LiveScanBar()
        self._lo.addWidget(self._scan_bar)

        # ── Stat tiles ────────────────────────────────────────────────────
        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self._t_scanned = StatCard("Drives scanned",  "0", color=C["accent"])
        self._t_threats = StatCard("Threats found",   "0", color=C["red"])
        self._t_safe    = StatCard("Clean drives",    "0", color=C["green"])
        self._t_hidden  = StatCard("Hidden files",    "0", color=C["yellow"])
        for t in [self._t_scanned, self._t_threats, self._t_safe, self._t_hidden]:
            t.setFixedHeight(90)
            tiles.addWidget(t)
        self._lo.addLayout(tiles)

        # ── Current threats section ───────────────────────────────────────
        self._threat_hdr = QLabel("Threats detected")
        self._threat_hdr.setStyleSheet(
            f"color:{C['text']}; font-size:15px; font-weight:700;"
        )
        self._lo.addWidget(self._threat_hdr)

        self._threats_container = QVBoxLayout()
        self._threats_container.setSpacing(8)
        self._no_threats_lbl = QLabel("No threats found on current scan.")
        self._no_threats_lbl.setStyleSheet(
            f"color:{C['text4']}; font-size:12px; padding:6px 0;"
        )
        self._threats_container.addWidget(self._no_threats_lbl)
        self._lo.addLayout(self._threats_container)
        self._threat_rows: list = []

        self._lo.addWidget(Divider())

        # ── Scan history table ────────────────────────────────────────────
        hist_lbl = QLabel("Scan history")
        hist_lbl.setStyleSheet(
            f"color:{C['text']}; font-size:15px; font-weight:700;"
        )
        self._lo.addWidget(hist_lbl)

        self._tbl = QTableWidget()
        self._tbl.setColumnCount(6)
        self._tbl.setHorizontalHeaderLabels(
            ["Time", "Drive", "Label", "Files scanned", "Threats", "Result"]
        )
        self._tbl.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.Stretch
        )
        self._tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._tbl.verticalHeader().setVisible(False)
        self._tbl.setAlternatingRowColors(True)
        self._tbl.setFixedHeight(160)
        self._lo.addWidget(self._tbl)

        self._lo.addWidget(Divider())

        # ── Live log ──────────────────────────────────────────────────────
        log_lbl = QLabel("Scan details")
        log_lbl.setStyleSheet(
            f"color:{C['text']}; font-size:15px; font-weight:700;"
        )
        self._lo.addWidget(log_lbl)
        self.scan_log = TerminalLog()
        self.scan_log.setMinimumHeight(160)
        self._lo.addWidget(self.scan_log, 1)

    # ── Public API ─────────────────────────────────────────────────────────

    def on_usb_inserted(self, drive: str, label: str):
        self._banner.set_state("scanning", f"Scanning {label} ({drive})…")
        self._scan_bar.start(drive)
        self._clear_threats()
        self.scan_log.log("USB", f"Drive inserted: {drive}  ({label})")
        self.scan_log.log("SYSTEM", f"Starting automatic scan of {drive}…")

    def on_usb_removed(self, drive: str):
        self._banner.set_state("idle")
        self._scan_bar.hide()
        self.scan_log.log("USB", f"Drive removed: {drive}")

    def on_scan_progress(self, file_path: str, count: int):
        """Called on every file scanned — live update."""
        self._scan_bar.update(file_path, count)

    def on_scan_complete(self, drive: str, label: str,
                         files: int, threats: int, hidden: int):
        # Finish scan bar
        self._scan_bar.finish(files, threats)
        self._scan_bar.hide_after(5000)

        # Update banner
        if threats > 0:
            self._banner.set_state(
                "threat",
                f"⚠  {threats} threat(s) found on {drive} — action recommended!"
            )
        else:
            self._banner.set_state(
                "clean",
                f"✓  {drive} is clean — {files:,} files scanned, no threats detected."
            )

        # History table row
        ts = datetime.now().strftime("%H:%M:%S")
        col = C["red"] if threats else C["green"]
        result = f"{threats} threats" if threats else "Clean"
        row = self._tbl.rowCount()
        self._tbl.insertRow(row)
        for c, txt in enumerate([ts, drive, label,
                                  str(files), str(threats), result]):
            it = QTableWidgetItem(txt)
            it.setForeground(QColor(col))
            self._tbl.setItem(row, c, it)
        self._tbl.scrollToBottom()

        # Update stat tiles
        def _inc(card):
            try:
                card.set_value(str(int(card._val.text()) + 1))
            except Exception:
                pass

        _inc(self._t_scanned)
        if threats > 0:
            try:
                cur = int(self._t_threats._val.text())
                self._t_threats.set_value(str(cur + threats))
            except Exception:
                pass
        else:
            _inc(self._t_safe)
        if hidden > 0:
            try:
                cur = int(self._t_hidden._val.text())
                self._t_hidden.set_value(str(cur + hidden))
            except Exception:
                pass

        lvl = "CRITICAL" if threats else "INFO"
        self.scan_log.log(
            lvl,
            f"Scan complete: {drive}  "
            f"files={files:,}  threats={threats}  hidden={hidden}"
        )

    def add_threat(self, file_name: str, threat_name: str,
                   level: str, score: int):
        """Add a detected threat row (called per-threat during scan)."""
        if self._no_threats_lbl.isVisible():
            self._no_threats_lbl.hide()

        row = _ThreatRow(file_name, threat_name, level, score)
        self._threats_container.insertWidget(
            self._threats_container.count(), row
        )
        self._threat_rows.append(row)

        col = {"Critical": C["red"], "Dangerous": C["orange"],
               "Suspicious": C["yellow"]}.get(level, C["text2"])
        self.scan_log.log(
            "CRITICAL" if level == "Critical" else "WARN",
            f"[{score}/100] {threat_name} — {file_name}"
        )

    def log_warning(self, msg: str):
        self.scan_log.log("WARN", msg)

    def _clear_threats(self):
        for row in self._threat_rows:
            row.deleteLater()
        self._threat_rows.clear()
        self._no_threats_lbl.show()
