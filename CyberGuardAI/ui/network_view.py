"""Firewall & network protection view."""
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QSplitter, QScrollArea,
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from ui.theme import C
from ui.widgets import TerminalLog, Divider


class NetworkView(QWidget):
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

        h1 = QLabel("Firewall & network protection")
        h1.setStyleSheet(f"color:{C['text']}; font-size:22px; font-weight:700;")
        sub = QLabel(
            "Monitoring active connections for suspicious or malicious activity."
        )
        sub.setStyleSheet(f"color:{C['text3']}; font-size:13px;")
        lo.addWidget(h1)
        lo.addWidget(sub)
        lo.addWidget(Divider())

        splitter = QSplitter(Qt.Orientation.Vertical)

        # connections
        cw = QWidget()
        cl = QVBoxLayout(cw)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(8)
        c_hdr = QHBoxLayout()
        c_lbl = QLabel("Active connections")
        c_lbl.setStyleSheet(f"color:{C['text']}; font-size:15px; font-weight:700;")
        self._conn_count = QLabel("")
        self._conn_count.setStyleSheet(f"color:{C['text4']}; font-size:12px;")
        c_hdr.addWidget(c_lbl)
        c_hdr.addStretch()
        c_hdr.addWidget(self._conn_count)
        cl.addLayout(c_hdr)

        self._tbl = QTableWidget()
        self._tbl.setColumnCount(5)
        self._tbl.setHorizontalHeaderLabels(
            ["PID","Process","Local address","Remote address","Flag"]
        )
        self._tbl.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._tbl.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self._tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._tbl.verticalHeader().setVisible(False)
        self._tbl.setAlternatingRowColors(True)
        cl.addWidget(self._tbl)
        splitter.addWidget(cw)

        # alerts
        aw = QWidget()
        al = QVBoxLayout(aw)
        al.setContentsMargins(0, 0, 0, 0)
        al.setSpacing(8)
        al_lbl = QLabel("Network alerts")
        al_lbl.setStyleSheet(f"color:{C['text']}; font-size:15px; font-weight:700;")
        al.addWidget(al_lbl)
        self.alert_log = TerminalLog()
        al.addWidget(self.alert_log)
        splitter.addWidget(aw)
        splitter.setSizes([360, 180])

        lo.addWidget(splitter, 1)

    def update_connections(self, conns: list):
        self._tbl.setRowCount(0)
        self._conn_count.setText(f"{len(conns)} connections")
        for conn in conns:
            row = self._tbl.rowCount()
            self._tbl.insertRow(row)
            susp = conn.get("suspicious", False)
            col = C["red"] if susp else C["text2"]
            flag = "Suspicious" if susp else "—"
            for c, txt in enumerate([
                str(conn.get("pid","")),
                conn.get("process","?"),
                conn.get("local",""),
                conn.get("remote",""),
                flag,
            ]):
                it = QTableWidgetItem(txt)
                it.setForeground(QColor(col))
                self._tbl.setItem(row, c, it)

    def add_alert(self, alert_type: str, details: str, process: str):
        self.alert_log.log("NETWORK", f"[{alert_type}] {process}: {details}")
