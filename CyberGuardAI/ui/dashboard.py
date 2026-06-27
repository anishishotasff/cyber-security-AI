"""
Dashboard — Overview page.
Layout inspired by Windows Security home screen.
"""
import psutil
from datetime import datetime
from typing import Optional

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QScrollArea, QFrame, QPushButton, QGridLayout,
)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor, QFont

from ui.theme import C
from ui.widgets import (
    StatCard, ScoreRing, TerminalLog,
    ScanProgressCard, ProtectionStatusWidget, Divider,
)


class _SectionCard(QFrame):
    """A titled card panel with a content layout inside."""
    def __init__(self, title: str, parent=None):
        super().__init__(parent)
        self.setStyleSheet(
            f"QFrame {{ background:{C['surface2']}; border:1px solid {C['border']};"
            f"border-radius:8px; }}"
        )
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # title bar
        hdr = QWidget()
        hdr.setFixedHeight(38)
        hdr.setStyleSheet(
            f"background:{C['surface']}; border-bottom:1px solid {C['border']};"
            f"border-radius:8px 8px 0 0;"
        )
        hl = QHBoxLayout(hdr)
        hl.setContentsMargins(14, 0, 14, 0)
        lbl = QLabel(title)
        lbl.setStyleSheet(
            f"color:{C['text3']}; font-size:11px; font-weight:700; background:transparent;"
        )
        hl.addWidget(lbl)
        outer.addWidget(hdr)

        self.body = QWidget()
        self.body.setStyleSheet("background:transparent;")
        self.inner = QVBoxLayout(self.body)
        self.inner.setContentsMargins(14, 12, 14, 12)
        self.inner.setSpacing(10)
        outer.addWidget(self.body)


class DashboardView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._build()
        self._start_timers()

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
        lo.setSpacing(18)
        scroll.setWidget(page)
        outer.addWidget(scroll)

        # ── heading row ──────────────────────────────────────────────────
        hdr_row = QHBoxLayout()
        h1 = QLabel("Overview")
        h1.setStyleSheet(f"color:{C['text']}; font-size:22px; font-weight:700;")
        self._last_scan = QLabel("Last scan: never")
        self._last_scan.setStyleSheet(f"color:{C['text4']}; font-size:12px;")
        hdr_row.addWidget(h1)
        hdr_row.addStretch()
        hdr_row.addWidget(self._last_scan)
        lo.addLayout(hdr_row)

        # ── protection banner ─────────────────────────────────────────────
        self._prot = ProtectionStatusWidget()
        lo.addWidget(self._prot)

        # ── scan progress (hidden) ────────────────────────────────────────
        self.scan_progress = ScanProgressCard()
        lo.addWidget(self.scan_progress)

        # ── stat tiles ───────────────────────────────────────────────────
        tile_row = QHBoxLayout()
        tile_row.setSpacing(12)
        self._t_threats = StatCard("Threats detected",  "0",  color=C["red"])
        self._t_quarant = StatCard("Items quarantined", "0",  color=C["orange"])
        self._t_scans   = StatCard("Total scans",       "0",  color=C["accent"])
        self._t_score   = StatCard("Security score",    "100",color=C["green"])
        for t in [self._t_threats, self._t_quarant, self._t_scans, self._t_score]:
            tile_row.addWidget(t)
        lo.addLayout(tile_row)

        # ── mid row: score ring + system info + log ───────────────────────
        mid = QHBoxLayout()
        mid.setSpacing(14)

        # score ring card
        ring_card = _SectionCard("Protection status")
        ring_card.setFixedWidth(220)
        self._ring = ScoreRing()
        self._ring.setMinimumHeight(180)
        ring_card.inner.addWidget(self._ring, alignment=Qt.AlignmentFlag.AlignHCenter)
        mid.addWidget(ring_card)

        # system info card
        sys_card = _SectionCard("System")
        sys_card.setFixedWidth(210)
        self._sys_rows: dict[str, tuple] = {}
        for key, label in [
            ("cpu",  "CPU"),
            ("ram",  "Memory"),
            ("disk", "Disk I/O"),
            ("net",  "Network"),
        ]:
            row = QHBoxLayout()
            row.setSpacing(0)
            name = QLabel(label)
            name.setStyleSheet(f"color:{C['text3']}; font-size:12px;")
            val = QLabel("—")
            val.setStyleSheet(f"color:{C['text']}; font-size:12px; font-weight:600;")
            val.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            row.addWidget(name)
            row.addStretch()
            row.addWidget(val)
            bar = QFrame()
            bar.setFixedHeight(3)
            bar.setStyleSheet(f"background:{C['border2']}; border-radius:1px;")
            item = QVBoxLayout()
            item.setSpacing(4)
            item.addLayout(row)
            item.addWidget(bar)
            sys_card.inner.addLayout(item)
            self._sys_rows[key] = (val, bar)
        sys_card.inner.addStretch()
        mid.addWidget(sys_card)

        # event log card
        log_card = _SectionCard("Event log")
        self.terminal = TerminalLog()
        self.terminal.setMinimumHeight(220)
        log_card.inner.addWidget(self.terminal)
        mid.addWidget(log_card, 1)
        lo.addLayout(mid)

        # ── recent alerts ─────────────────────────────────────────────────
        alert_card = _SectionCard("Recent alerts")
        self._alert_inner = alert_card.inner
        self._alert_items: list = []
        self._no_alerts = QLabel("No alerts detected since last scan.")
        self._no_alerts.setStyleSheet(f"color:{C['text4']}; font-size:12px; padding:4px 0;")
        self._alert_inner.addWidget(self._no_alerts)
        lo.addWidget(alert_card)
        lo.addStretch()

    # ── timers ─────────────────────────────────────────────────────────────
    def _start_timers(self):
        self._net0 = psutil.net_io_counters()
        self._disk0 = psutil.disk_io_counters()
        t = QTimer(self)
        t.timeout.connect(self._refresh_sys)
        t.start(2000)

    def _refresh_sys(self):
        try:
            cpu = psutil.cpu_percent(interval=None)
            mem = psutil.virtual_memory()
            net = psutil.net_io_counters()
            dsk = psutil.disk_io_counters()

            net_kb  = ((net.bytes_recv + net.bytes_sent) -
                       (self._net0.bytes_recv + self._net0.bytes_sent)) / 1024 / 2
            disk_mb = ((dsk.read_bytes + dsk.write_bytes) -
                       (self._disk0.read_bytes + self._disk0.write_bytes)) / 1048576 / 2
            self._net0, self._disk0 = net, dsk

            def bar_style(pct, col):
                p = min(max(pct, 0), 100)
                s = min(p / 100, 0.999)
                return (
                    f"background:qlineargradient(x1:0,y1:0,x2:1,y2:0,"
                    f"stop:0 {col},stop:{s:.3f} {col},"
                    f"stop:{s+0.001:.3f} {C['border']},stop:1 {C['border']});"
                    f"border-radius:1px;"
                )

            cc = C["red"] if cpu > 85 else C["yellow"] if cpu > 65 else C["green"]
            self._sys_rows["cpu"][0].setText(f"{cpu:.0f}%")
            self._sys_rows["cpu"][0].setStyleSheet(f"color:{cc}; font-size:12px; font-weight:600;")
            self._sys_rows["cpu"][1].setStyleSheet(bar_style(cpu, cc))

            rc = C["red"] if mem.percent > 85 else C["yellow"] if mem.percent > 70 else C["green"]
            self._sys_rows["ram"][0].setText(f"{mem.used/1024**3:.1f}/{mem.total/1024**3:.0f} GB")
            self._sys_rows["ram"][0].setStyleSheet(f"color:{rc}; font-size:12px; font-weight:600;")
            self._sys_rows["ram"][1].setStyleSheet(bar_style(mem.percent, rc))

            self._sys_rows["disk"][0].setText(f"{disk_mb:.1f} MB/s")
            self._sys_rows["net"][0].setText(f"{net_kb:.0f} KB/s")
        except Exception:
            pass

    # ── public API ─────────────────────────────────────────────────────────
    def update_stats(self, threats: int, quarantined: int, scans: int, score: int):
        self._t_threats.set_value(str(threats))
        self._t_quarant.set_value(str(quarantined))
        self._t_scans.set_value(str(scans))
        self._t_score.set_value(str(score))
        self._ring.set_score(score)
        self._t_threats.set_color(C["red"] if threats > 0 else C["green"])
        self._t_score.set_color(
            C["green"] if score >= 80 else C["yellow"] if score >= 50 else C["red"]
        )

    def set_protection_active(self, on: bool):
        self._prot.set_active(on)
        self._ring.set_scanning(on)

    def log(self, level: str, message: str):
        self.terminal.log(level, message)
        if level.upper() in ("WARN", "DANGER", "CRITICAL", "USB", "NETWORK"):
            self._add_alert(level, message)

    def set_last_scan(self, ts: str):
        self._last_scan.setText(f"Last scan: {ts}")

    def _add_alert(self, level: str, msg: str):
        if self._no_alerts.isVisible():
            self._no_alerts.hide()

        col = {
            "WARN": C["yellow"], "DANGER": C["orange"],
            "CRITICAL": C["red"], "USB": "#C19FFF", "NETWORK": C["accent_light"],
        }.get(level.upper(), C["text3"])

        row_w = QWidget()
        row_w.setStyleSheet("background:transparent;")
        row = QHBoxLayout(row_w)
        row.setContentsMargins(0, 4, 0, 4)
        row.setSpacing(10)

        dot = QLabel("●")
        dot.setStyleSheet(f"color:{col}; font-size:7px; background:transparent;")
        dot.setFixedWidth(12)

        txt = QLabel(msg[:100])
        txt.setStyleSheet(f"color:{C['text2']}; font-size:12px; background:transparent;")

        ts = QLabel(datetime.now().strftime("%H:%M"))
        ts.setStyleSheet(f"color:{C['text4']}; font-size:11px; background:transparent;")
        ts.setFixedWidth(38)

        row.addWidget(dot)
        row.addWidget(txt, 1)
        row.addWidget(ts)

        self._alert_inner.insertWidget(self._alert_inner.count(), row_w)
        self._alert_items.append(row_w)
        if len(self._alert_items) > 6:
            old = self._alert_items.pop(0)
            old.deleteLater()
