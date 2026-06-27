"""Quarantine / Protection history view."""
import os
from typing import Optional
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QMessageBox, QScrollArea,
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor
from ui.theme import C
from ui.widgets import StatCard, Divider, ThreatBadge


class QuarantineView(QWidget):
    restore_requested    = pyqtSignal(int)
    delete_requested     = pyqtSignal(int)
    delete_all_requested = pyqtSignal()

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

        h1 = QLabel("Protection history")
        h1.setStyleSheet(f"color:{C['text']}; font-size:22px; font-weight:700;")
        sub = QLabel("View and manage items that were identified as threats and quarantined.")
        sub.setStyleSheet(f"color:{C['text3']}; font-size:13px;")
        lo.addWidget(h1)
        lo.addWidget(sub)
        lo.addWidget(Divider())

        # tiles
        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self._t_total = StatCard("Total items",   "0", color=C["accent"])
        self._t_crit  = StatCard("Critical",      "0", color=C["red"])
        self._t_dang  = StatCard("Dangerous",     "0", color=C["orange"])
        self._t_size  = StatCard("Vault size",    "0 MB", color=C["text3"])
        for t in [self._t_total, self._t_crit, self._t_dang, self._t_size]:
            t.setFixedHeight(90)
            tiles.addWidget(t)
        lo.addLayout(tiles)

        # actions
        act = QHBoxLayout()
        act.setSpacing(8)
        self._restore_btn = QPushButton("Restore")
        self._restore_btn.setObjectName("PositiveBtn")
        self._restore_btn.setFixedHeight(34)
        self._restore_btn.setEnabled(False)
        self._del_btn = QPushButton("Remove")
        self._del_btn.setObjectName("DestructBtn")
        self._del_btn.setFixedHeight(34)
        self._del_btn.setEnabled(False)
        self._del_all_btn = QPushButton("Remove all")
        self._del_all_btn.setObjectName("DestructBtn")
        self._del_all_btn.setFixedHeight(34)
        self._del_all_btn.setEnabled(False)
        self._refresh_btn = QPushButton("Refresh")
        self._refresh_btn.setFixedHeight(34)
        act.addWidget(self._restore_btn)
        act.addWidget(self._del_btn)
        act.addWidget(self._del_all_btn)
        act.addStretch()
        act.addWidget(self._refresh_btn)
        lo.addLayout(act)

        # table
        self._table = QTableWidget()
        self._table.setColumnCount(7)
        self._table.setHorizontalHeaderLabels(
            ["File name","Threat","Level","Score","Date","Original path","Size"]
        )
        self._table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self._table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)
        self._table.setAlternatingRowColors(True)
        self._table.itemSelectionChanged.connect(self._sel)
        lo.addWidget(self._table, 1)

        self._restore_btn.clicked.connect(self._do_restore)
        self._del_btn.clicked.connect(self._do_delete)
        self._del_all_btn.clicked.connect(self._do_del_all)
        self._refresh_btn.clicked.connect(self.refresh_requested)

    def refresh_requested(self): pass

    def _sel(self):
        has = bool(self._table.selectedItems())
        self._restore_btn.setEnabled(has)
        self._del_btn.setEnabled(has)

    def _get_id(self) -> Optional[int]:
        items = self._table.selectedItems()
        return self._table.item(items[0].row(), 0).data(Qt.ItemDataRole.UserRole) if items else None

    def _do_restore(self):
        if (qid := self._get_id()) is not None:
            self.restore_requested.emit(qid)

    def _do_delete(self):
        if (qid := self._get_id()) is None: return
        if QMessageBox.question(self,"Remove","Permanently remove this file?",
            QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No
        ) == QMessageBox.StandardButton.Yes:
            self.delete_requested.emit(qid)

    def _do_del_all(self):
        if QMessageBox.question(self,"Remove all","Permanently remove all quarantined files?",
            QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No
        ) == QMessageBox.StandardButton.Yes:
            self.delete_all_requested.emit()

    def load_items(self, items: list):
        self._table.setRowCount(0)
        for it in items:
            self._add_row(it)
        self._del_all_btn.setEnabled(bool(items))

    def _add_row(self, item: dict):
        row = self._table.rowCount()
        self._table.insertRow(row)
        lvl = item.get("threat_level","Suspicious")
        col = {
            "Critical": C["red"], "Dangerous": C["orange"], "Suspicious": C["yellow"]
        }.get(lvl, C["text2"])
        date = item.get("date_quarantined","")[:19].replace("T"," ")
        sz = item.get("file_size",0)/1024
        cells = [
            item.get("file_name","?"), item.get("threat_name","Unknown"),
            lvl, f"{item.get('threat_score',0)}/100",
            date, item.get("original_path","?"), f"{sz:.1f} KB"
        ]
        for c, txt in enumerate(cells):
            ci = QTableWidgetItem(txt)
            ci.setForeground(QColor(col))
            ci.setData(Qt.ItemDataRole.UserRole, item.get("id"))
            self._table.setItem(row, c, ci)

    def update_stats(self, s: dict):
        self._t_total.set_value(str(s.get("count",0)))
        self._t_crit.set_value(str(s.get("critical",0)))
        self._t_dang.set_value(str(s.get("dangerous",0)))
        self._t_size.set_value(f"{s.get('total_size_mb',0):.1f} MB")
