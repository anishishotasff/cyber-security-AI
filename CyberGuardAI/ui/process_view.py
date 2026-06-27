"""App & browser control — process monitor view."""
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QSplitter, QScrollArea,
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from ui.theme import C
from ui.widgets import TerminalLog, Divider


class ProcessView(QWidget):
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

        h1 = QLabel("App & browser control")
        h1.setStyleSheet(f"color:{C['text']}; font-size:22px; font-weight:700;")
        sub = QLabel(
            "Real-time analysis of running processes. "
            "Alerts are raised when suspicious behavior is detected."
        )
        sub.setStyleSheet(f"color:{C['text3']}; font-size:13px;")
        sub.setWordWrap(True)
        lo.addWidget(h1)
        lo.addWidget(sub)
        lo.addWidget(Divider())

        splitter = QSplitter(Qt.Orientation.Vertical)

        # process table
        pt_w = QWidget()
        pt_lo = QVBoxLayout(pt_w)
        pt_lo.setContentsMargins(0, 0, 0, 0)
        pt_lo.setSpacing(8)
        pt_hdr = QHBoxLayout()
        pt_lbl = QLabel("Running processes")
        pt_lbl.setStyleSheet(f"color:{C['text']}; font-size:15px; font-weight:700;")
        self._count_lbl = QLabel("")
        self._count_lbl.setStyleSheet(f"color:{C['text4']}; font-size:12px;")
        pt_hdr.addWidget(pt_lbl)
        pt_hdr.addStretch()
        pt_hdr.addWidget(self._count_lbl)
        pt_lo.addLayout(pt_hdr)

        self._tbl = QTableWidget()
        self._tbl.setColumnCount(5)
        self._tbl.setHorizontalHeaderLabels(["PID","Process name","CPU %","RAM (MB)","Status"])
        self._tbl.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._tbl.verticalHeader().setVisible(False)
        self._tbl.setAlternatingRowColors(True)
        pt_lo.addWidget(self._tbl)
        splitter.addWidget(pt_w)

        # alerts
        al_w = QWidget()
        al_lo = QVBoxLayout(al_w)
        al_lo.setContentsMargins(0, 0, 0, 0)
        al_lo.setSpacing(8)
        al_lbl = QLabel("Process alerts")
        al_lbl.setStyleSheet(f"color:{C['text']}; font-size:15px; font-weight:700;")
        al_lo.addWidget(al_lbl)
        self.alert_log = TerminalLog()
        al_lo.addWidget(self.alert_log)
        splitter.addWidget(al_w)
        splitter.setSizes([380, 180])

        lo.addWidget(splitter, 1)

    def update_processes(self, procs: list):
        self._tbl.setRowCount(0)
        self._count_lbl.setText(f"{len(procs)} processes")
        for p in procs:
            row = self._tbl.rowCount()
            self._tbl.insertRow(row)
            cpu = p.get("cpu_percent", 0)
            col = (C["red"] if cpu > 80
                   else C["yellow"] if cpu > 50
                   else C["text2"])
            for c, txt in enumerate([
                str(p.get("pid","")),
                p.get("name","?"),
                f"{cpu:.1f}",
                f"{p.get('memory_mb',0):.0f}",
                p.get("status","?"),
            ]):
                it = QTableWidgetItem(txt)
                it.setForeground(QColor(col))
                self._tbl.setItem(row, c, it)

    def add_alert(self, pid: int, name: str, level: str, score: int, reasons: str):
        lv = {"Critical":"CRITICAL","Dangerous":"DANGER","Suspicious":"WARN"}.get(level,"WARN")
        self.alert_log.log(lv, f"PID {pid} | {name} | score {score}/100 | {reasons}")
