"""
CyberGuard AI — UI Widgets
Windows-native feel: warm greys, Segoe UI, real spacing.
"""

import math, random
from datetime import datetime
from typing import Optional, List

from PyQt6.QtWidgets import (
    QWidget, QLabel, QVBoxLayout, QHBoxLayout,
    QTextEdit, QProgressBar, QFrame, QSizePolicy,
)
from PyQt6.QtCore import Qt, QTimer, QRectF, QPointF
from PyQt6.QtGui import (
    QColor, QPainter, QPen, QBrush, QFont,
    QPainterPath, QTextCursor, QConicalGradient,
    QLinearGradient,
)
from ui.theme import C, COLORS, THREAT_PALETTE


# ── helpers ───────────────────────────────────────────────────────────────

def _sep(parent=None) -> QFrame:
    f = QFrame(parent)
    f.setFrameShape(QFrame.Shape.HLine)
    f.setFixedHeight(1)
    f.setStyleSheet(f"background:{C['border']}; border:none;")
    return f

# public alias
Divider = _sep
NeonSeparator = _sep   # back-compat


# ── StatCard ──────────────────────────────────────────────────────────────

class StatCard(QWidget):
    """
    Windows-style metric tile.
    No emoji icons, clean typography, coloured left border accent.
    """
    def __init__(self, title: str, value: str = "0",
                 icon: str = "", color: str = C["accent"],
                 parent=None) -> None:
        super().__init__(parent)
        self._color = color
        self.setMinimumHeight(100)
        self._build(title, value, color)

    def _build(self, title: str, value: str, color: str) -> None:
        lo = QHBoxLayout(self)
        lo.setContentsMargins(0, 0, 0, 0)
        lo.setSpacing(0)

        # left colour bar
        bar = QFrame()
        bar.setFixedWidth(3)
        bar.setStyleSheet(f"background:{color}; border-radius:2px;")
        self._bar = bar
        lo.addWidget(bar)

        inner = QWidget()
        inner.setStyleSheet(
            f"background:{C['surface2']}; border-radius:0 8px 8px 0;"
            f"border:1px solid {C['border']}; border-left:none;"
        )
        il = QVBoxLayout(inner)
        il.setContentsMargins(16, 14, 16, 14)
        il.setSpacing(6)

        title_lbl = QLabel(title)
        title_lbl.setStyleSheet(f"color:{C['text3']}; font-size:11px; font-weight:600;")

        self._val = QLabel(value)
        self._val.setStyleSheet(
            f"color:{C['text']}; font-size:24px; font-weight:600;"
            f"font-family:'Segoe UI Variable Display','Segoe UI',sans-serif;"
        )
        il.addWidget(title_lbl)
        il.addWidget(self._val)
        lo.addWidget(inner, 1)

    def set_value(self, v: str) -> None:
        self._val.setText(str(v))

    def set_color(self, color: str) -> None:
        self._color = color
        self._bar.setStyleSheet(f"background:{color}; border-radius:2px;")


# ── ThreatBadge ───────────────────────────────────────────────────────────

class ThreatBadge(QLabel):
    """Small inline badge for threat classification."""

    def __init__(self, level: str = "Safe", parent=None) -> None:
        super().__init__(parent)
        self.set_level(level)

    def set_level(self, level: str) -> None:
        color, bg, border = THREAT_PALETTE.get(
            level, (C["text3"], C["surface3"], C["border"])
        )
        self.setText(level)
        self.setStyleSheet(
            f"color:{color}; background:{bg}; border:1px solid {border};"
            f"border-radius:4px; padding:1px 8px;"
            f"font-size:11px; font-weight:600;"
        )
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setFixedHeight(20)


# ── ScoreRing ─────────────────────────────────────────────────────────────

class ScoreRing(QWidget):
    """
    Circular score indicator — arc gauge showing security score.
    No gimmicky radar, just a clean ring like Windows Security uses.
    """
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._score = 100
        self._scanning = True
        self._sweep_angle = 0.0
        self.setMinimumSize(160, 160)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        self._t = QTimer(self)
        self._t.timeout.connect(self._tick)
        self._t.start(30)

    def set_score(self, s: int) -> None:
        self._score = max(0, min(100, s))
        self.update()

    def set_scanning(self, v: bool) -> None:
        self._scanning = v

    def _tick(self) -> None:
        if self._scanning:
            self._sweep_angle = (self._sweep_angle + 2.0) % 360
        self.update()

    def paintEvent(self, e) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        cx, cy = w / 2, h / 2
        r = min(w, h) / 2 - 16
        thick = 8

        # background fill
        p.fillRect(self.rect(), QColor(C["win_base"]))

        # track ring
        p.setPen(QPen(QColor(C["border2"]), thick, Qt.PenStyle.SolidLine,
                      Qt.PenCapStyle.RoundCap))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(QPointF(cx, cy), r, r)

        # score arc — starts at top (-90°), sweeps clockwise
        score_col = (C["green"] if self._score >= 80
                     else C["yellow"] if self._score >= 50 else C["red"])
        arc_span = int(self._score / 100 * 360)
        rect = QRectF(cx - r, cy - r, r * 2, r * 2)
        p.setPen(QPen(QColor(score_col), thick, Qt.PenStyle.SolidLine,
                      Qt.PenCapStyle.RoundCap))
        p.drawArc(rect, 90 * 16, -arc_span * 16)  # Qt uses 1/16th degree

        # scan indicator dot (only when scanning)
        if self._scanning:
            rad = math.radians(self._sweep_angle - 90)
            dx = cx + r * math.cos(rad)
            dy = cy + r * math.sin(rad)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(QColor(C["accent_light"])))
            p.drawEllipse(QPointF(dx, dy), 5, 5)

        # centre text
        p.setPen(QPen(QColor(score_col)))
        p.setFont(QFont("Segoe UI Variable Display", 22, QFont.Weight.Bold))
        p.drawText(QRectF(cx - 38, cy - 22, 76, 30),
                   Qt.AlignmentFlag.AlignCenter, str(self._score))
        p.setPen(QPen(QColor(C["text3"])))
        p.setFont(QFont("Segoe UI", 8))
        p.drawText(QRectF(cx - 38, cy + 10, 76, 16),
                   Qt.AlignmentFlag.AlignCenter, "Security Score")
        p.end()


# ── TerminalLog ───────────────────────────────────────────────────────────

class TerminalLog(QTextEdit):
    """Scrolling log viewer. Monospace, colour-coded by level."""

    MAX_LINES = 800
    LEVELS = {
        "INFO":     ("#6CCB5F", "INFO "),
        "WARN":     ("#FCE100", "WARN "),
        "DANGER":   ("#FC7B1E", "DANGER"),
        "CRITICAL": ("#FC3E3E", "CRIT "),
        "SYSTEM":   ("#60CDFF", "SYS  "),
        "USB":      ("#C19FFF", "USB  "),
        "NETWORK":  ("#60CDFF", "NET  "),
        "DEBUG":    ("#555555", "DEBUG"),
    }

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("LogView")
        self.setReadOnly(True)
        self.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        self._lines = 0

    def log(self, level: str, message: str) -> None:
        lvl = level.upper()
        col, tag = self.LEVELS.get(lvl, (C["text3"], lvl[:5].ljust(5)))
        ts = datetime.now().strftime("%H:%M:%S")
        msg = message.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        html = (
            f'<span style="color:{C["text4"]}">{ts} </span>'
            f'<span style="color:{col};font-weight:600">{tag} </span>'
            f'<span style="color:{C["text3"]}">{msg}</span><br>'
        )
        if self._lines > self.MAX_LINES:
            cur = self.textCursor()
            cur.movePosition(QTextCursor.MoveOperation.Start)
            cur.movePosition(QTextCursor.MoveOperation.Down,
                             QTextCursor.MoveMode.KeepAnchor, 60)
            cur.removeSelectedText()
            self._lines -= 60
        self.moveCursor(QTextCursor.MoveOperation.End)
        self.insertHtml(html)
        self.moveCursor(QTextCursor.MoveOperation.End)
        self._lines += 1

    def clear_log(self) -> None:
        self.clear()
        self._lines = 0


# ── ScanProgressBar ───────────────────────────────────────────────────────

class ScanProgressCard(QWidget):
    """Inline scan progress: title + indeterminate bar + counters."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setStyleSheet(
            f"background:{C['surface2']}; border:1px solid {C['border']};"
            f"border-radius:8px;"
        )
        lo = QVBoxLayout(self)
        lo.setContentsMargins(14, 10, 14, 10)
        lo.setSpacing(6)

        hdr = QHBoxLayout()
        self._lbl = QLabel("Ready")
        self._lbl.setStyleSheet(f"color:{C['text']}; font-size:13px; font-weight:600;")
        self._stat = QLabel("")
        self._stat.setStyleSheet(f"color:{C['text3']}; font-size:12px;")
        hdr.addWidget(self._lbl)
        hdr.addStretch()
        hdr.addWidget(self._stat)
        lo.addLayout(hdr)

        self._file = QLabel("")
        self._file.setStyleSheet(
            f"color:{C['text4']}; font-size:11px;"
            f"font-family:'Cascadia Code','Consolas',monospace;"
        )
        self._file.setWordWrap(True)
        lo.addWidget(self._file)

        self._bar = QProgressBar()
        self._bar.setRange(0, 0)
        self._bar.setTextVisible(False)
        self._bar.setFixedHeight(3)
        lo.addWidget(self._bar)
        self.hide()

    def start_scan(self, name: str) -> None:
        self._lbl.setText(f"Running {name}...")
        self._lbl.setStyleSheet(f"color:{C['accent_light']}; font-size:13px; font-weight:600;")
        self._file.setText("")
        self._stat.setText("0 files  ·  0 threats")
        self._bar.setRange(0, 0)
        self.show()

    def update_progress(self, path: str, files: int, threats: int) -> None:
        short = ("…" + path[-52:]) if len(path) > 55 else path
        self._file.setText(short)
        self._stat.setText(f"{files:,} files  ·  {threats} threats")

    def finish_scan(self, files: int, threats: int, secs: float) -> None:
        self._lbl.setText("Scan complete")
        self._lbl.setStyleSheet(
            f"color:{C['green'] if threats == 0 else C['orange']};"
            f"font-size:13px; font-weight:600;"
        )
        self._file.setText(f"Duration: {secs:.1f}s")
        self._stat.setText(f"{files:,} files  ·  {threats} threats")
        self._bar.setRange(0, 100)
        self._bar.setValue(100)


# ── ProtectionBanner ──────────────────────────────────────────────────────

class ProtectionStatusWidget(QWidget):
    """
    Large protection status banner — like Windows Security's
    "Your device is protected" / "Action recommended" banner.
    """
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setFixedHeight(72)
        self._active = True
        self._build(True)

        self._pulse = True
        self._pt = QTimer(self)
        self._pt.timeout.connect(self._do_pulse)
        self._pt.start(1400)

    def _build(self, active: bool) -> None:
        # clear existing
        while self.layout() and self.layout().count():
            item = self.layout().takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        if not self.layout():
            lo = QHBoxLayout(self)
        else:
            lo = self.layout()
        lo.setContentsMargins(20, 0, 20, 0)
        lo.setSpacing(14)

        col = C["green"] if active else C["red"]
        bg  = C["green_bg"] if active else C["red_bg"]
        bdr = C["green_border"] if active else C["red_border"]

        self.setStyleSheet(
            f"background:{bg}; border:1px solid {bdr}; border-radius:8px;"
        )

        self._dot_lbl = QLabel("●")
        self._dot_lbl.setStyleSheet(f"color:{col}; font-size:18px; background:transparent;")
        self._dot_lbl.setFixedWidth(22)
        lo.addWidget(self._dot_lbl)

        txt = QVBoxLayout()
        txt.setSpacing(2)
        h = QLabel("Your device is protected" if active else "Protection is disabled")
        h.setStyleSheet(
            f"color:{C['text']}; font-size:14px; font-weight:700; background:transparent;"
        )
        s = QLabel(
            "Real-time protection, process monitoring and network guard are running."
            if active else
            "Real-time protection is off. Your device may be at risk."
        )
        s.setStyleSheet(f"color:{C['text3']}; font-size:11px; background:transparent;")
        s.setWordWrap(True)
        txt.addWidget(h)
        txt.addWidget(s)
        lo.addLayout(txt, 1)

        badge = QLabel("Protected" if active else "At risk")
        badge.setStyleSheet(
            f"color:{col}; background:{bg}; border:1px solid {col}40;"
            f"border-radius:4px; padding:4px 12px;"
            f"font-size:11px; font-weight:700; background:transparent;"
        )
        lo.addWidget(badge)

    def set_active(self, active: bool) -> None:
        self._active = active
        self._build(active)
        if active:
            self._pt.start(1400)
        else:
            self._pt.stop()

    def _do_pulse(self) -> None:
        self._pulse = not self._pulse
        col = C["green"] if self._active else C["red"]
        alpha = "ff" if self._pulse else "77"
        if hasattr(self, "_dot_lbl"):
            self._dot_lbl.setStyleSheet(
                f"color:{col}{alpha}; font-size:18px; background:transparent;"
            )
