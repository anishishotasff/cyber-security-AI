"""
CyberGuard AI — Advanced Security Advisor
Interactive threat feed with MITRE ATT&CK cards, confidence meters,
live threat timeline chart, and detailed analysis reports.
"""
import os, math
from datetime import datetime
from typing import List, Optional
from collections import deque

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QScrollArea, QFrame, QPushButton, QTextEdit,
    QSplitter, QProgressBar, QGraphicsOpacityEffect,
)
from PyQt6.QtCore import Qt, QTimer, QRectF, QPointF, QPropertyAnimation, QEasingCurve
from PyQt6.QtGui import (
    QColor, QPainter, QPen, QBrush, QFont,
    QLinearGradient, QTextCursor,
)
from ui.theme import C, THREAT_PALETTE
from ui.widgets import ThreatBadge, Divider


# ── Mini threat-activity sparkline ───────────────────────────────────────────

class _ThreatSparkline(QWidget):
    """30-sample bar chart of threat events per 10s window."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(48)
        self._samples: deque = deque([0]*30, maxlen=30)
        self._colors:  deque = deque(["#404040"]*30, maxlen=30)
        t = QTimer(self); t.timeout.connect(self._tick); t.start(10_000)
        self._pending = 0; self._pending_col = C["text4"]

    def record(self, level: str):
        self._pending += 1
        self._pending_col = {
            "Critical": C["red"], "Dangerous": C["orange"],
            "Suspicious": C["yellow"],
        }.get(level, C["accent"])

    def _tick(self):
        self._samples.append(self._pending)
        self._colors.append(self._pending_col if self._pending else "#404040")
        self._pending = 0; self._pending_col = C["text4"]
        self.update()

    def paintEvent(self, _):
        p = QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor(C["surface2"]))
        w, h = self.width(), self.height()
        n = len(self._samples)
        if not n: return
        bw = max(w / n - 1, 2)
        mx = max(max(self._samples), 1)
        for i, (val, col) in enumerate(zip(self._samples, self._colors)):
            bh = max((val / mx) * (h - 8), 2) if val else 2
            x  = i * (bw + 1)
            y  = h - bh - 2
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(QColor(col)))
            p.drawRoundedRect(QRectF(x, y, bw, bh), 1, 1)


# ── Confidence meter ─────────────────────────────────────────────────────────

class _ConfidenceMeter(QWidget):
    def __init__(self, value: float, color: str, parent=None):
        super().__init__(parent)
        self.setFixedHeight(6)
        lo = QHBoxLayout(self)
        lo.setContentsMargins(0,0,0,0)
        bar = QProgressBar()
        bar.setRange(0,100); bar.setValue(int(value*100))
        bar.setTextVisible(False); bar.setFixedHeight(6)
        bar.setStyleSheet(f"""
            QProgressBar{{background:{C['border']};border:none;border-radius:3px;}}
            QProgressBar::chunk{{background:{color};border-radius:3px;}}
        """)
        lo.addWidget(bar)


# ── Threat card ───────────────────────────────────────────────────────────────

class _ThreatCard(QFrame):
    def __init__(self, level: str, title: str, body: str,
                 confidence: float = 0.0,
                 mitre: List[str] = None,
                 category: str = "",
                 parent=None):
        super().__init__(parent)
        col = THREAT_PALETTE.get(level, (C["accent"], C["accent_subtle"], C["border"]))[0]
        self.setStyleSheet(
            f"QFrame{{background:{C['surface2']};border:1px solid {C['border']};"
            f"border-left:4px solid {col};border-radius:0 8px 8px 0;}}"
        )
        lo = QVBoxLayout(self); lo.setContentsMargins(16,12,16,12); lo.setSpacing(8)

        # Header row
        hdr = QHBoxLayout(); hdr.setSpacing(8)
        t = QLabel(title)
        t.setStyleSheet(f"color:{C['text']};font-size:13px;font-weight:600;background:transparent;")
        badge = ThreatBadge(level)
        ts = QLabel(datetime.now().strftime("%H:%M:%S"))
        ts.setStyleSheet(f"color:{C['text4']};font-size:11px;background:transparent;")
        hdr.addWidget(t,1); hdr.addWidget(badge); hdr.addWidget(ts)
        lo.addLayout(hdr)

        # Category + confidence row
        if category or confidence > 0:
            sub = QHBoxLayout(); sub.setSpacing(12)
            if category:
                cat_lbl = QLabel(f"Category: {category}")
                cat_lbl.setStyleSheet(
                    f"color:{C['text4']};font-size:11px;background:transparent;"
                )
                sub.addWidget(cat_lbl)
            if confidence > 0:
                conf_lbl = QLabel(f"Confidence: {confidence*100:.0f}%")
                conf_lbl.setStyleSheet(
                    f"color:{col};font-size:11px;font-weight:600;background:transparent;"
                )
                sub.addWidget(conf_lbl)
                sub.addWidget(_ConfidenceMeter(confidence, col), 1)
            else:
                sub.addStretch(1)
            lo.addLayout(sub)

        # Body
        b = QLabel(body); b.setWordWrap(True)
        b.setStyleSheet(f"color:{C['text3']};font-size:12px;background:transparent;")
        lo.addWidget(b)

        # MITRE badges
        if mitre:
            mitre_row = QHBoxLayout(); mitre_row.setSpacing(6)
            for tid in mitre[:4]:
                if not tid: continue
                short = tid.split(" - ")[0]
                m = QLabel(short)
                m.setStyleSheet(
                    f"background:{C['surface3']};color:{C['accent_light']};"
                    f"border:1px solid {C['accent']}40;border-radius:3px;"
                    f"font-size:10px;font-weight:700;padding:2px 6px;"
                )
                mitre_row.addWidget(m)
            mitre_row.addStretch()
            lo.addLayout(mitre_row)

        # Fade-in
        eff = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(eff)
        a = QPropertyAnimation(eff, b"opacity")
        a.setDuration(350); a.setStartValue(0.0); a.setEndValue(1.0)
        a.setEasingCurve(QEasingCurve.Type.OutCubic)
        a.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)


class _SystemCard(QFrame):
    def __init__(self, title: str, body: str, parent=None):
        super().__init__(parent)
        self.setStyleSheet(
            f"QFrame{{background:{C['surface2']};border:1px solid {C['border']};"
            f"border-left:4px solid {C['accent']};border-radius:0 8px 8px 0;}}"
        )
        lo = QVBoxLayout(self); lo.setContentsMargins(16,12,16,12); lo.setSpacing(4)
        hdr = QHBoxLayout()
        t = QLabel(title)
        t.setStyleSheet(f"color:{C['text']};font-size:13px;font-weight:600;background:transparent;")
        ts = QLabel(datetime.now().strftime("%H:%M:%S"))
        ts.setStyleSheet(f"color:{C['text4']};font-size:11px;background:transparent;")
        hdr.addWidget(t,1); hdr.addWidget(ts)
        lo.addLayout(hdr)
        b = QLabel(body); b.setWordWrap(True)
        b.setStyleSheet(f"color:{C['text3']};font-size:12px;background:transparent;")
        lo.addWidget(b)


# ── Main view ─────────────────────────────────────────────────────────────────

class AIAssistantView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._total_threats = 0
        self._build()
        self._welcome()

    def _build(self):
        outer = QVBoxLayout(self); outer.setContentsMargins(0,0,0,0)

        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea{border:none;}")
        page = QWidget(); page.setStyleSheet(f"background:{C['win_base']};")
        lo = QVBoxLayout(page)
        lo.setContentsMargins(28,22,28,28); lo.setSpacing(14)
        scroll.setWidget(page); outer.addWidget(scroll)

        # Heading
        hdr = QHBoxLayout()
        h1 = QLabel("Security advisor")
        h1.setStyleSheet(f"color:{C['text']};font-size:22px;font-weight:700;")
        self._total_lbl = QLabel("0 events")
        self._total_lbl.setStyleSheet(f"color:{C['text3']};font-size:12px;")
        clear_btn = QPushButton("Clear")
        clear_btn.setFixedSize(72,30); clear_btn.clicked.connect(self._clear)
        hdr.addWidget(h1); hdr.addStretch()
        hdr.addWidget(self._total_lbl); hdr.addSpacing(10); hdr.addWidget(clear_btn)
        lo.addLayout(hdr)

        sub = QLabel(
            "All threat events are analyzed with MITRE ATT&CK mapping, "
            "confidence scoring, and behavioral classification."
        )
        sub.setStyleSheet(f"color:{C['text3']};font-size:13px;")
        sub.setWordWrap(True)
        lo.addWidget(sub)
        lo.addWidget(Divider())

        # Threat activity sparkline
        spark_hdr = QHBoxLayout()
        spark_hdr.addWidget(QLabel("Threat activity (10s windows):"))
        spark_hdr.addStretch()
        lo.addLayout(spark_hdr)
        self._spark = _ThreatSparkline()
        lo.addWidget(self._spark)
        lo.addWidget(Divider())

        # Stats row
        stats = QHBoxLayout(); stats.setSpacing(12)
        def _stat(label, attr, color):
            w = QFrame()
            w.setStyleSheet(
                f"QFrame{{background:{C['surface2']};border:1px solid {C['border']};"
                f"border-left:3px solid {color};border-radius:0 6px 6px 0;}}"
            )
            wl = QVBoxLayout(w); wl.setContentsMargins(12,8,12,8); wl.setSpacing(2)
            v = QLabel("0"); v.setStyleSheet(
                f"color:{C['text']};font-size:20px;font-weight:700;"
            )
            l = QLabel(label); l.setStyleSheet(f"color:{C['text3']};font-size:11px;")
            wl.addWidget(v); wl.addWidget(l)
            setattr(self, attr, v)
            return w
        stats.addWidget(_stat("Critical",    "_s_crit",  C["red"]))
        stats.addWidget(_stat("Dangerous",   "_s_dang",  C["orange"]))
        stats.addWidget(_stat("Suspicious",  "_s_susp",  C["yellow"]))
        stats.addWidget(_stat("USB Threats", "_s_usb",   "#C19FFF"))
        stats.addWidget(_stat("Processes",   "_s_proc",  C["accent"]))
        lo.addLayout(stats)
        lo.addWidget(Divider())
        self._counts = {"Critical":0,"Dangerous":0,"Suspicious":0,"USB":0,"Process":0}

        # Feed
        self._feed_scroll = QScrollArea(); self._feed_scroll.setWidgetResizable(True)
        self._feed_scroll.setStyleSheet("QScrollArea{border:none;background:transparent;}")
        self._feed_w = QWidget(); self._feed_w.setStyleSheet("background:transparent;")
        self._feed_lo = QVBoxLayout(self._feed_w)
        self._feed_lo.setContentsMargins(0,0,4,0); self._feed_lo.setSpacing(10)
        self._feed_lo.addStretch()
        self._feed_scroll.setWidget(self._feed_w)
        lo.addWidget(self._feed_scroll, 1)

    def _clear(self):
        while self._feed_lo.count() > 1:
            it = self._feed_lo.takeAt(0)
            if it.widget(): it.widget().deleteLater()
        self._total_threats = 0
        self._counts = {k:0 for k in self._counts}
        self._update_counts()

    def _scroll_bottom(self):
        QTimer.singleShot(40, lambda:
            self._feed_scroll.verticalScrollBar().setValue(
                self._feed_scroll.verticalScrollBar().maximum()))

    def _add(self, card):
        self._feed_lo.insertWidget(self._feed_lo.count()-1, card)
        self._scroll_bottom()

    def _update_counts(self):
        self._s_crit.setText(str(self._counts["Critical"]))
        self._s_dang.setText(str(self._counts["Dangerous"]))
        self._s_susp.setText(str(self._counts["Suspicious"]))
        self._s_usb.setText(str(self._counts["USB"]))
        self._s_proc.setText(str(self._counts["Process"]))
        self._total_threats += 1
        self._total_lbl.setText(f"{self._total_threats} events")

    def _welcome(self):
        self._add(_SystemCard(
            "CyberGuard AI v2 — online",
            "All protection layers active: real-time file monitoring, "
            "behavioral analysis, YARA-like scanning, ML scoring, "
            "process guard, network monitor, and USB detection.\n"
            "Threat events will appear here with MITRE ATT&CK mapping."
        ))

    # ── Public API ────────────────────────────────────────────────────────────

    def report_threat(self, path: str, name: str, level: str,
                      score: int, reasons: list,
                      confidence: float = 0.0,
                      mitre: list = None,
                      category: str = "",
                      yara: list = None,
                      behavior: list = None):
        fname = os.path.basename(path)
        self._spark.record(level)

        body_parts = [
            f"File: {fname}",
            f"Location: {os.path.dirname(path)}",
            f"Threat: {name}  —  {score}/100",
        ]
        if reasons:
            body_parts.append(f"Reason: {reasons[0][:80]}")
        if yara:
            body_parts.append(f"YARA: {', '.join(yara[:3])}")
        if behavior:
            body_parts.append(f"Behavior: {', '.join(behavior[:2])}")

        self._add(_ThreatCard(level, f"Threat — {name}",
                              "\n".join(body_parts),
                              confidence=confidence,
                              mitre=mitre or [],
                              category=category))
        lvl_key = level if level in self._counts else "Suspicious"
        self._counts[lvl_key] = self._counts.get(lvl_key,0) + 1
        self._update_counts()

    def report_usb_threat(self, drive: str, count: int, warnings: list):
        self._spark.record("Critical")
        body = (f"Drive {drive} — {count} threat(s) found.\n"
                + "\n".join(f"• {w}" for w in warnings[:4])
                + "\n\nQuarantine all files before use.")
        self._add(_ThreatCard("Critical", f"USB threat — {drive}", body,
                              mitre=["T1091 - Replication Through Removable Media"]))
        self._counts["USB"] = self._counts.get("USB",0) + count
        self._update_counts()

    def report_process_alert(self, pid: int, name: str,
                              score: int, reasons: list):
        self._spark.record("Dangerous" if score >= 50 else "Suspicious")
        lvl = "Critical" if score>=75 else "Dangerous" if score>=50 else "Suspicious"
        body = (f"Process: {name}  PID {pid}  score {score}/100\n"
                f"Behavior: {'; '.join(reasons[:3])}")
        self._add(_ThreatCard(lvl, f"Process alert — {name}", body,
                              mitre=["T1055 - Process Injection"]))
        self._counts["Process"] = self._counts.get("Process",0) + 1
        self._update_counts()

    def report_network_alert(self, process: str, details: str, alert_type: str):
        body = f"Process: {process}\nType: {alert_type}\n{details}"
        self._add(_ThreatCard("Suspicious", f"Network — {alert_type}", body,
                              mitre=["T1071 - Application Layer Protocol"]))
        self._counts["Suspicious"] = self._counts.get("Suspicious",0) + 1
        self._update_counts()

    def system_message(self, msg: str):
        self._add(_SystemCard("System", msg))
