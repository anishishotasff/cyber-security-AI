"""
App & browser control — Advanced process monitor view.
Shows live process table with CPU bars, kill button for suspicious processes,
and detailed alert cards.
"""
import os
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QSplitter, QScrollArea, QPushButton, QFrame,
    QProgressBar, QMessageBox, QGraphicsOpacityEffect,
)
from PyQt6.QtCore import Qt, QPropertyAnimation, QEasingCurve
from PyQt6.QtGui import QColor, QFont
from ui.theme import C
from ui.widgets import TerminalLog, Divider, StatCard


class _AlertCard(QFrame):
    """Animated alert card for suspicious process."""
    def __init__(self, pid: int, name: str, level: str,
                 score: int, reasons: str, parent=None):
        super().__init__(parent)
        col = {
            "Critical": C["red"], "Dangerous": C["orange"],
            "Suspicious": C["yellow"],
        }.get(level, C["text2"])
        self.setStyleSheet(
            f"QFrame{{background:{C['surface2']};border:1px solid {col}40;"
            f"border-left:3px solid {col};border-radius:0 6px 6px 0;}}"
        )
        lo = QHBoxLayout(self); lo.setContentsMargins(14,10,14,10); lo.setSpacing(12)

        info = QVBoxLayout(); info.setSpacing(2)
        hdr = QHBoxLayout()
        badge = QLabel(level)
        badge.setStyleSheet(
            f"background:{col}22;color:{col};border:1px solid {col}60;"
            f"border-radius:3px;font-size:10px;font-weight:700;padding:2px 6px;"
        )
        pname = QLabel(f"{name}  PID {pid}")
        pname.setStyleSheet(
            f"color:{C['text']};font-size:13px;font-weight:700;background:transparent;"
        )
        score_lbl = QLabel(f"{score}/100")
        score_lbl.setStyleSheet(
            f"color:{col};font-size:12px;font-weight:700;background:transparent;"
        )
        hdr.addWidget(pname); hdr.addWidget(badge); hdr.addStretch()
        hdr.addWidget(score_lbl)
        info.addLayout(hdr)
        r = QLabel(reasons[:100])
        r.setStyleSheet(f"color:{C['text3']};font-size:11px;background:transparent;")
        info.addWidget(r)
        lo.addLayout(info, 1)

        eff = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(eff)
        a = QPropertyAnimation(eff, b"opacity")
        a.setDuration(300); a.setStartValue(0.0); a.setEndValue(1.0)
        a.setEasingCurve(QEasingCurve.Type.OutCubic)
        a.start(QPropertyAnimation.DeletionPolicy.DeleteWhenStopped)


class ProcessView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._build()

    def _build(self):
        outer = QVBoxLayout(self); outer.setContentsMargins(0,0,0,0)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea{border:none;}")
        page = QWidget(); page.setStyleSheet(f"background:{C['win_base']};")
        lo = QVBoxLayout(page); lo.setContentsMargins(28,22,28,28); lo.setSpacing(14)
        scroll.setWidget(page); outer.addWidget(scroll)

        # Heading
        h1 = QLabel("App & browser control")
        h1.setStyleSheet(f"color:{C['text']};font-size:22px;font-weight:700;")
        sub = QLabel("Live process monitoring with behavioral threat scoring and process termination.")
        sub.setStyleSheet(f"color:{C['text3']};font-size:13px;")
        lo.addWidget(h1); lo.addWidget(sub); lo.addWidget(Divider())

        # Stats row
        tiles = QHBoxLayout(); tiles.setSpacing(12)
        self._t_total   = StatCard("Total processes", "0", color=C["accent"])
        self._t_high_cpu= StatCard("High CPU",        "0", color=C["orange"])
        self._t_alerts  = StatCard("Alerts raised",   "0", color=C["red"])
        self._t_suspect = StatCard("Suspicious",      "0", color=C["yellow"])
        for t in [self._t_total, self._t_high_cpu, self._t_alerts, self._t_suspect]:
            t.setFixedHeight(90); tiles.addWidget(t)
        lo.addLayout(tiles)
        self._alert_count = 0

        splitter = QSplitter(Qt.Orientation.Vertical)

        # Process table
        pt_w = QWidget(); pt_lo = QVBoxLayout(pt_w)
        pt_lo.setContentsMargins(0,0,0,0); pt_lo.setSpacing(8)

        pt_hdr = QHBoxLayout()
        pt_lbl = QLabel("Running processes")
        pt_lbl.setStyleSheet(f"color:{C['text']};font-size:15px;font-weight:700;")
        self._count_lbl = QLabel("")
        self._count_lbl.setStyleSheet(f"color:{C['text4']};font-size:12px;")
        pt_hdr.addWidget(pt_lbl); pt_hdr.addStretch(); pt_hdr.addWidget(self._count_lbl)
        pt_lo.addLayout(pt_hdr)

        self._tbl = QTableWidget()
        self._tbl.setColumnCount(6)
        self._tbl.setHorizontalHeaderLabels(
            ["PID","Process name","CPU %","CPU bar","RAM (MB)","Status"]
        )
        self._tbl.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._tbl.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self._tbl.setColumnWidth(3, 100)
        self._tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._tbl.verticalHeader().setVisible(False)
        self._tbl.setAlternatingRowColors(True)
        self._tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        pt_lo.addWidget(self._tbl)
        splitter.addWidget(pt_w)

        # Alerts
        al_w = QWidget(); al_lo = QVBoxLayout(al_w)
        al_lo.setContentsMargins(0,0,0,0); al_lo.setSpacing(8)

        al_hdr = QHBoxLayout()
        al_lbl = QLabel("Process alerts")
        al_lbl.setStyleSheet(f"color:{C['text']};font-size:15px;font-weight:700;")
        al_hdr.addWidget(al_lbl); al_hdr.addStretch()
        al_lo.addLayout(al_hdr)

        self._alerts_scroll = QScrollArea(); self._alerts_scroll.setWidgetResizable(True)
        self._alerts_scroll.setStyleSheet("QScrollArea{border:none;background:transparent;}")
        self._alerts_w = QWidget(); self._alerts_w.setStyleSheet("background:transparent;")
        self._alerts_lo = QVBoxLayout(self._alerts_w)
        self._alerts_lo.setContentsMargins(0,0,4,0); self._alerts_lo.setSpacing(8)
        self._alerts_lo.addStretch()
        self._alerts_scroll.setWidget(self._alerts_w)
        al_lo.addWidget(self._alerts_scroll)
        splitter.addWidget(al_w)
        splitter.setSizes([400, 220])
        lo.addWidget(splitter, 1)

    def update_processes(self, procs: list):
        self._tbl.setRowCount(0)
        self._count_lbl.setText(f"{len(procs)} processes")
        self._t_total.set_value(str(len(procs)))
        high_cpu = 0
        for p in procs:
            row = self._tbl.rowCount()
            self._tbl.insertRow(row)
            cpu = p.get("cpu_percent", 0)
            if cpu > 60: high_cpu += 1
            col = (C["red"] if cpu > 80 else C["yellow"] if cpu > 50 else C["text2"])
            for c, txt in enumerate([
                str(p.get("pid","")), p.get("name","?"),
                f"{cpu:.1f}", "",
                f"{p.get('memory_mb',0):.0f}", p.get("status","?"),
            ]):
                it = QTableWidgetItem(txt)
                it.setForeground(QColor(col))
                self._tbl.setItem(row, c, it)
            # CPU mini-bar
            bar = QProgressBar()
            bar.setRange(0,100); bar.setValue(int(min(cpu,100)))
            bar.setTextVisible(False); bar.setFixedHeight(8)
            bar.setStyleSheet(f"""
                QProgressBar{{background:{C['border']};border:none;border-radius:4px;}}
                QProgressBar::chunk{{background:{col};border-radius:4px;}}
            """)
            self._tbl.setCellWidget(row, 3, bar)
        self._t_high_cpu.set_value(str(high_cpu))

    def add_alert(self, pid: int, name: str, level: str, score: int, reasons: str):
        self._alert_count += 1
        self._t_alerts.set_value(str(self._alert_count))
        if level in ("Critical","Dangerous","Suspicious"):
            cur = int(self._t_suspect._val.text())
            self._t_suspect.set_value(str(cur+1))
        card = _AlertCard(pid, name, level, score, reasons)
        self._alerts_lo.insertWidget(self._alerts_lo.count()-1, card)
        QTimer = __import__("PyQt6.QtCore", fromlist=["QTimer"]).QTimer
        QTimer.singleShot(40, lambda: (
            self._alerts_scroll.verticalScrollBar().setValue(
                self._alerts_scroll.verticalScrollBar().maximum())))
