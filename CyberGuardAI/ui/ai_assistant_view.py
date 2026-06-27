"""Security advisor — AI assistant view."""
import os
from datetime import datetime
from typing import Optional
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QScrollArea, QFrame, QPushButton,
)
from PyQt6.QtCore import Qt, QTimer
from ui.theme import C, THREAT_PALETTE
from ui.widgets import ThreatBadge, Divider


class _AlertCard(QFrame):
    """Single alert card — left-border style, no gimmicks."""
    def __init__(self, level: str, title: str, body: str, parent=None):
        super().__init__(parent)
        col = THREAT_PALETTE.get(level, (C["accent"], C["accent_subtle"], C["border"]))[0]
        self.setStyleSheet(
            f"QFrame{{background:{C['surface2']};"
            f"border:1px solid {C['border']};"
            f"border-left:3px solid {col};"
            f"border-radius:0 8px 8px 0;}}"
        )
        lo = QVBoxLayout(self)
        lo.setContentsMargins(16, 12, 16, 12)
        lo.setSpacing(6)

        hdr = QHBoxLayout()
        t = QLabel(title)
        t.setStyleSheet(
            f"color:{C['text']}; font-size:13px; font-weight:600; background:transparent;"
        )
        badge = ThreatBadge(level)
        ts = QLabel(datetime.now().strftime("%H:%M:%S"))
        ts.setStyleSheet(f"color:{C['text4']}; font-size:11px; background:transparent;")
        hdr.addWidget(t)
        hdr.addSpacing(8)
        hdr.addWidget(badge)
        hdr.addStretch()
        hdr.addWidget(ts)
        lo.addLayout(hdr)

        b = QLabel(body)
        b.setWordWrap(True)
        b.setStyleSheet(f"color:{C['text3']}; font-size:12px; background:transparent;")
        lo.addWidget(b)


class _SystemCard(QFrame):
    """System / info message card."""
    def __init__(self, title: str, body: str, parent=None):
        super().__init__(parent)
        self.setStyleSheet(
            f"QFrame{{background:{C['surface2']};"
            f"border:1px solid {C['border']};"
            f"border-left:3px solid {C['accent']};"
            f"border-radius:0 8px 8px 0;}}"
        )
        lo = QVBoxLayout(self)
        lo.setContentsMargins(16, 12, 16, 12)
        lo.setSpacing(6)

        hdr = QHBoxLayout()
        t = QLabel(title)
        t.setStyleSheet(
            f"color:{C['text']}; font-size:13px; font-weight:600; background:transparent;"
        )
        ts = QLabel(datetime.now().strftime("%H:%M:%S"))
        ts.setStyleSheet(f"color:{C['text4']}; font-size:11px; background:transparent;")
        hdr.addWidget(t)
        hdr.addStretch()
        hdr.addWidget(ts)
        lo.addLayout(hdr)

        b = QLabel(body)
        b.setWordWrap(True)
        b.setStyleSheet(f"color:{C['text3']}; font-size:12px; background:transparent;")
        lo.addWidget(b)


class AIAssistantView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._build()
        self._welcome()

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
        lo.setSpacing(14)
        scroll.setWidget(page)
        outer.addWidget(scroll)

        hdr = QHBoxLayout()
        h1 = QLabel("Security advisor")
        h1.setStyleSheet(f"color:{C['text']}; font-size:22px; font-weight:700;")
        clear_btn = QPushButton("Clear")
        clear_btn.setFixedSize(72, 30)
        clear_btn.clicked.connect(self._clear)
        hdr.addWidget(h1)
        hdr.addStretch()
        hdr.addWidget(clear_btn)
        lo.addLayout(hdr)

        sub = QLabel(
            "Security events are analyzed by the AI engine and explained here in plain language."
        )
        sub.setStyleSheet(f"color:{C['text3']}; font-size:13px;")
        lo.addWidget(sub)
        lo.addWidget(Divider())

        # feed
        self._feed_scroll = QScrollArea()
        self._feed_scroll.setWidgetResizable(True)
        self._feed_scroll.setStyleSheet("QScrollArea{border:none; background:transparent;}")
        self._feed_w = QWidget()
        self._feed_w.setStyleSheet("background:transparent;")
        self._feed_lo = QVBoxLayout(self._feed_w)
        self._feed_lo.setContentsMargins(0, 0, 4, 0)
        self._feed_lo.setSpacing(10)
        self._feed_lo.addStretch()
        self._feed_scroll.setWidget(self._feed_w)
        lo.addWidget(self._feed_scroll, 1)

    def _clear(self):
        while self._feed_lo.count() > 1:
            it = self._feed_lo.takeAt(0)
            if it.widget():
                it.widget().deleteLater()

    def _scroll_bottom(self):
        QTimer.singleShot(40, lambda: (
            self._feed_scroll.verticalScrollBar().setValue(
                self._feed_scroll.verticalScrollBar().maximum()
            )
        ))

    def _add(self, card: QFrame):
        self._feed_lo.insertWidget(self._feed_lo.count() - 1, card)
        self._scroll_bottom()

    def _welcome(self):
        self._add(_SystemCard(
            "CyberGuard AI — online",
            "All protection modules are running. Real-time file monitoring, process analysis, "
            "network guard, and USB detection are active. Threat events will appear here."
        ))

    # ── public API ──────────────────────────────────────────────────────────
    def report_threat(self, path: str, name: str, level: str, score: int, reasons: list):
        fname = os.path.basename(path)
        reason_str = "; ".join(reasons[:3]) if reasons else "Multiple heuristic indicators."
        body = (
            f"File: {fname}\n"
            f"Location: {os.path.dirname(path)}\n"
            f"Detection: {name}  —  risk score {score}/100\n\n"
            f"Why flagged: {reason_str}"
        )
        self._add(_AlertCard(level, f"Threat detected — {name}", body))

    def report_usb_threat(self, drive: str, count: int, warnings: list):
        body = (
            f"Drive {drive} — {count} threat(s) found.\n"
            + "\n".join(f"• {w}" for w in warnings[:4])
            + "\n\nRestrict access and quarantine affected files before use."
        )
        self._add(_AlertCard("Critical", f"USB threat — {drive}", body))

    def report_process_alert(self, pid: int, name: str, score: int, reasons: list):
        body = (
            f"Process: {name}  (PID {pid})  —  score {score}/100\n"
            f"Behavior: {'; '.join(reasons[:3])}"
        )
        lvl = "Critical" if score >= 75 else "Dangerous" if score >= 50 else "Suspicious"
        self._add(_AlertCard(lvl, f"Suspicious process — {name}", body))

    def report_network_alert(self, process: str, details: str, alert_type: str):
        body = (
            f"Process: {process}\n"
            f"Type: {alert_type}\n"
            f"Detail: {details}"
        )
        self._add(_AlertCard("Suspicious", f"Network alert — {alert_type}", body))

    def system_message(self, msg: str):
        self._add(_SystemCard("System", msg))
