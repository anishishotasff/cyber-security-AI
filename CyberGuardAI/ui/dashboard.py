# -*- coding: utf-8 -*-
"""
Dashboard — Overview page.
Layout inspired by Windows Security home screen.
Enhanced with: ThreatTimeline, NetworkSparkline, SectionCard shadow/hover,
LiveAlertBanner, tile color-flash animations, improved sys metrics.
"""
import psutil
from collections import deque
from datetime import datetime
from typing import Optional, List

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QScrollArea, QFrame, QPushButton, QGridLayout,
    QSizePolicy, QGraphicsDropShadowEffect,
)
from PyQt6.QtCore import (
    Qt, QTimer, QPropertyAnimation, QEasingCurve,
    QByteArray, pyqtProperty,
)
from PyQt6.QtGui import (
    QColor, QFont, QPainter, QPen, QBrush,
    QPainterPath, QLinearGradient,
)

from ui.theme import C
from ui.widgets import (
    StatCard, ScoreRing, TerminalLog,
    ScanProgressCard, ProtectionStatusWidget, Divider,
)


# ── _ThreatTimeline ────────────────────────────────────────────────────────

class _ThreatTimeline(QWidget):
    """
    Scrollable mini bar-chart showing threat activity over the last 60 minutes.
    Each minute = one bar. Height proportional to threat count.
    Color: Critical=red, Dangerous=orange, Suspicious=yellow.
    Bars animate in when data changes via a growing alpha/height effect.
    """

    # Severity ordering for colour choice per bucket
    _LEVEL_PRIORITY = {"critical": 3, "dangerous": 2, "suspicious": 1}
    _LEVEL_COLORS   = {
        3: C["red"],
        2: C["orange"],
        1: C["yellow"],
        0: C["border2"],
    }

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(68)
        self.setMinimumWidth(200)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        # buckets: list of 60 dicts {count, max_priority}
        self._buckets: List[dict] = [{"count": 0, "priority": 0} for _ in range(60)]
        # animation: target alpha per bar (0‥255), current alpha
        self._anim_alpha: List[float] = [255.0] * 60
        self._anim_target: List[float] = [255.0] * 60

        self._anim_timer = QTimer(self)
        self._anim_timer.timeout.connect(self._tick_anim)
        self._anim_timer.start(30)

    # ── public ──────────────────────────────────────────────────────────
    def push_event(self, level: str):
        """Record a threat event at the current minute."""
        minute = datetime.now().minute
        idx = minute % 60
        prio = self._LEVEL_PRIORITY.get(level.lower(), 0)
        self._buckets[idx]["count"] += 1
        self._buckets[idx]["priority"] = max(self._buckets[idx]["priority"], prio)
        # trigger animation: flash that bar from 0 → 255
        self._anim_alpha[idx] = 0.0
        self._anim_target[idx] = 255.0
        self.update()

    def clear_minute(self, minute: int):
        idx = minute % 60
        self._buckets[idx] = {"count": 0, "priority": 0}
        self.update()

    # ── animation tick ───────────────────────────────────────────────────
    def _tick_anim(self):
        changed = False
        for i in range(60):
            if self._anim_alpha[i] < self._anim_target[i]:
                self._anim_alpha[i] = min(self._anim_alpha[i] + 18.0, 255.0)
                changed = True
        if changed:
            self.update()

    # ── paint ────────────────────────────────────────────────────────────
    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        p.fillRect(self.rect(), QColor(C["surface"]))

        n = 60
        bar_w = max(3, (w - 2) / n - 1)
        gap   = max(1, (w - 2) / n - bar_w)
        max_count = max((b["count"] for b in self._buckets), default=1) or 1
        usable_h = h - 6   # 3px top + 3px bottom margin

        for i, bucket in enumerate(self._buckets):
            x = 1 + i * (bar_w + gap)
            count = bucket["count"]
            prio  = bucket["priority"]
            col   = QColor(self._LEVEL_COLORS.get(prio, C["border2"]))
            alpha = int(self._anim_alpha[i])
            col.setAlpha(alpha)

            bar_h = max(2, int(usable_h * (count / max_count))) if count else 2
            y = h - 3 - bar_h

            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(col))
            p.drawRoundedRect(int(x), int(y), int(bar_w), int(bar_h), 1, 1)

        p.end()


# ── _NetworkSparkline ──────────────────────────────────────────────────────

class _NetworkSparkline(QWidget):
    """
    Tiny 100×36 px line graph showing network KB/s over the last 30 samples.
    Updated every 2 seconds by the dashboard's sys-refresh timer.
    """
    _W, _H = 100, 36

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(self._W, self._H)
        self._samples: deque = deque([0.0] * 30, maxlen=30)

    def push(self, kb_per_sec: float):
        self._samples.append(max(0.0, kb_per_sec))
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self._W, self._H
        p.fillRect(self.rect(), QColor(C["surface"]))

        samples = list(self._samples)
        n = len(samples)
        peak = max(samples) if max(samples) > 0 else 1.0

        # build path
        path = QPainterPath()
        step = w / max(n - 1, 1)
        for i, val in enumerate(samples):
            x = i * step
            y = h - 2 - (val / peak) * (h - 4)
            if i == 0:
                path.moveTo(x, y)
            else:
                path.lineTo(x, y)

        # fill under line
        fill = QPainterPath(path)
        fill.lineTo(w, h)
        fill.lineTo(0, h)
        fill.closeSubpath()
        grad = QLinearGradient(0, 0, 0, h)
        col_top = QColor(C["accent_light"])
        col_top.setAlpha(90)
        col_bot = QColor(C["accent_light"])
        col_bot.setAlpha(0)
        grad.setColorAt(0, col_top)
        grad.setColorAt(1, col_bot)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(grad))
        p.drawPath(fill)

        # line itself
        pen = QPen(QColor(C["accent_light"]), 1.4, Qt.PenStyle.SolidLine,
                   Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawPath(path)

        p.end()


# ── _SectionCard ──────────────────────────────────────────────────────────

class _SectionCard(QFrame):
    """
    A titled card panel with a content layout inside.
    Upgraded: drop-shadow effect + hover highlight on the header bar.
    """
    def __init__(self, title: str, parent=None):
        super().__init__(parent)
        self._base_ss = (
            f"QFrame#SectionCard {{ background:{C['surface2']};"
            f"border:1px solid {C['border']}; border-radius:8px; }}"
        )
        self._hover_ss = (
            f"QFrame#SectionCard {{ background:{C['surface2']};"
            f"border:1px solid {C['border2']}; border-radius:8px; }}"
        )
        self.setObjectName("SectionCard")
        self.setStyleSheet(self._base_ss)

        # drop shadow
        shadow = QGraphicsDropShadowEffect(self)
        shadow.setBlurRadius(18)
        shadow.setOffset(0, 3)
        shadow.setColor(QColor(0, 0, 0, 80))
        self.setGraphicsEffect(shadow)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # title bar
        self._hdr = QWidget()
        self._hdr.setFixedHeight(38)
        self._hdr_base = (
            f"background:{C['surface']}; border-bottom:1px solid {C['border']};"
            f"border-radius:8px 8px 0 0;"
        )
        self._hdr_hover = (
            f"background:{C['surface3']}; border-bottom:1px solid {C['border2']};"
            f"border-radius:8px 8px 0 0;"
        )
        self._hdr.setStyleSheet(self._hdr_base)
        hl = QHBoxLayout(self._hdr)
        hl.setContentsMargins(14, 0, 14, 0)
        lbl = QLabel(title)
        lbl.setStyleSheet(
            f"color:{C['text3']}; font-size:11px; font-weight:700; background:transparent;"
        )
        hl.addWidget(lbl)
        outer.addWidget(self._hdr)

        self.body = QWidget()
        self.body.setStyleSheet("background:transparent;")
        self.inner = QVBoxLayout(self.body)
        self.inner.setContentsMargins(14, 12, 14, 12)
        self.inner.setSpacing(10)
        outer.addWidget(self.body)

    def enterEvent(self, event):
        self.setStyleSheet(self._hover_ss)
        self._hdr.setStyleSheet(self._hdr_hover)
        super().enterEvent(event)

    def leaveEvent(self, event):
        self.setStyleSheet(self._base_ss)
        self._hdr.setStyleSheet(self._hdr_base)
        super().leaveEvent(event)


# ── _LiveAlertBanner ──────────────────────────────────────────────────────

class _LiveAlertBanner(QWidget):
    """
    Slides down from the top of the dashboard when a Critical threat arrives.
    Visible for 6 seconds with a pulsing red border, then slides back up.
    Uses QPropertyAnimation on maximumHeight.
    """
    _FULL_H = 52

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMaximumHeight(0)          # start collapsed
        self.setStyleSheet(
            f"background:{C['red_bg']}; border-bottom:2px solid {C['red']};"
        )

        lo = QHBoxLayout(self)
        lo.setContentsMargins(16, 0, 16, 0)
        lo.setSpacing(10)

        self._icon = QLabel("⚠")
        self._icon.setStyleSheet(f"color:{C['red']}; font-size:16px; background:transparent;")
        self._msg = QLabel("")
        self._msg.setStyleSheet(
            f"color:{C['text']}; font-size:13px; font-weight:600; background:transparent;"
        )
        self._msg.setWordWrap(False)
        lo.addWidget(self._icon)
        lo.addWidget(self._msg, 1)

        # slide-in animation
        self._anim_in = QPropertyAnimation(self, QByteArray(b"maximumHeight"))
        self._anim_in.setDuration(250)
        self._anim_in.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim_in.setStartValue(0)
        self._anim_in.setEndValue(self._FULL_H)

        # slide-out animation
        self._anim_out = QPropertyAnimation(self, QByteArray(b"maximumHeight"))
        self._anim_out.setDuration(250)
        self._anim_out.setEasingCurve(QEasingCurve.Type.InCubic)
        self._anim_out.setStartValue(self._FULL_H)
        self._anim_out.setEndValue(0)

        # pulse timer (border color alternation)
        self._pulse_state = True
        self._pulse_timer = QTimer(self)
        self._pulse_timer.timeout.connect(self._pulse)

        # auto-hide timer
        self._hide_timer = QTimer(self)
        self._hide_timer.setSingleShot(True)
        self._hide_timer.timeout.connect(self._slide_out)

    # ── public ──────────────────────────────────────────────────────────
    def show_alert(self, message: str):
        self._msg.setText(f"CRITICAL  {message[:90]}")
        self._anim_out.stop()
        self._anim_in.start()
        self._pulse_timer.start(400)
        self._hide_timer.start(6000)

    # ── private ─────────────────────────────────────────────────────────
    def _slide_out(self):
        self._pulse_timer.stop()
        self._anim_in.stop()
        self._anim_out.start()
        self.setStyleSheet(
            f"background:{C['red_bg']}; border-bottom:2px solid {C['red']};"
        )

    def _pulse(self):
        self._pulse_state = not self._pulse_state
        border_col = C["red"] if self._pulse_state else C["orange"]
        self.setStyleSheet(
            f"background:{C['red_bg']}; border-bottom:2px solid {border_col};"
        )


# ── DashboardView ─────────────────────────────────────────────────────────

class DashboardView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._build()
        self._start_timers()

    # ── build ────────────────────────────────────────────────────────────
    def _build(self):
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Live alert banner sits above the scroll area
        self._banner = _LiveAlertBanner(self)
        outer.addWidget(self._banner)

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
        self._t_threats = StatCard("Threats detected",  "0", color=C["red"])
        self._t_quarant = StatCard("Items quarantined", "0", color=C["orange"])
        self._t_scans   = StatCard("Total scans",       "0", color=C["accent"])
        self._t_score   = StatCard("Security score",    "100", color=C["green"])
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

        # system info card  (upgraded)
        self._build_sys_card(mid)

        # event log card
        log_card = _SectionCard("Event log")
        self.terminal = TerminalLog()
        self.terminal.setMinimumHeight(220)
        log_card.inner.addWidget(self.terminal)
        mid.addWidget(log_card, 1)
        lo.addLayout(mid)

        # ── threat timeline ───────────────────────────────────────────────
        tl_card = _SectionCard("Threat activity — last 60 min")
        self._timeline = _ThreatTimeline()
        tl_card.inner.addWidget(self._timeline)
        lo.addWidget(tl_card)

        # ── recent alerts ─────────────────────────────────────────────────
        alert_card = _SectionCard("Recent alerts")
        self._alert_inner = alert_card.inner
        self._alert_items: list = []
        self._no_alerts = QLabel("No alerts detected since last scan.")
        self._no_alerts.setStyleSheet(f"color:{C['text4']}; font-size:12px; padding:4px 0;")
        self._alert_inner.addWidget(self._no_alerts)
        lo.addWidget(alert_card)
        lo.addStretch()

    # ── system card builder (extracted for clarity) ───────────────────────
    def _build_sys_card(self, parent_layout: QHBoxLayout):
        sys_card = _SectionCard("System")
        sys_card.setFixedWidth(230)
        self._sys_rows: dict = {}

        rows = [
            ("cpu",       "CPU"),
            ("ram",       "Memory"),
            ("disk_r",    "Disk Read"),
            ("disk_w",    "Disk Write"),
            ("net",       "Network"),
            ("temp",      "CPU Temp"),
        ]
        for key, label in rows:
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

        # network sparkline at the bottom of the sys card
        spark_row = QHBoxLayout()
        spark_lbl = QLabel("Net KB/s")
        spark_lbl.setStyleSheet(f"color:{C['text4']}; font-size:10px;")
        self._sparkline = _NetworkSparkline()
        spark_row.addWidget(spark_lbl)
        spark_row.addStretch()
        spark_row.addWidget(self._sparkline)
        sys_card.inner.addLayout(spark_row)
        sys_card.inner.addStretch()
        parent_layout.addWidget(sys_card)

    # ── timers ────────────────────────────────────────────────────────────
    def _start_timers(self):
        self._net0  = psutil.net_io_counters()
        self._disk0 = psutil.disk_io_counters()
        t = QTimer(self)
        t.timeout.connect(self._refresh_sys)
        t.start(2000)

    # ── _refresh_sys (upgraded) ──────────────────────────────────────────
    def _refresh_sys(self):
        try:
            cpu = psutil.cpu_percent(interval=None)
            mem = psutil.virtual_memory()
            net = psutil.net_io_counters()
            dsk = psutil.disk_io_counters()

            # ── network ──────────────────────────────────────────────────
            net_kb = ((net.bytes_recv + net.bytes_sent) -
                      (self._net0.bytes_recv + self._net0.bytes_sent)) / 1024 / 2
            self._net0 = net
            self._sparkline.push(net_kb)

            # ── disk read / write separately ─────────────────────────────
            delta_r = (dsk.read_bytes  - self._disk0.read_bytes)  / 1048576 / 2
            delta_w = (dsk.write_bytes - self._disk0.write_bytes) / 1048576 / 2
            self._disk0 = dsk

            def bar_style(pct, col):
                p = min(max(pct, 0), 100)
                s = min(p / 100, 0.999)
                return (
                    f"background:qlineargradient(x1:0,y1:0,x2:1,y2:0,"
                    f"stop:0 {col},stop:{s:.3f} {col},"
                    f"stop:{s+0.001:.3f} {C['border']},stop:1 {C['border']});"
                    f"border-radius:1px;"
                )

            # CPU
            cc = C["red"] if cpu > 85 else C["yellow"] if cpu > 65 else C["green"]
            self._sys_rows["cpu"][0].setText(f"{cpu:.0f}%")
            self._sys_rows["cpu"][0].setStyleSheet(
                f"color:{cc}; font-size:12px; font-weight:600;")
            self._sys_rows["cpu"][1].setStyleSheet(bar_style(cpu, cc))

            # RAM
            rc = C["red"] if mem.percent > 85 else C["yellow"] if mem.percent > 70 else C["green"]
            self._sys_rows["ram"][0].setText(
                f"{mem.used/1024**3:.1f}/{mem.total/1024**3:.0f} GB")
            self._sys_rows["ram"][0].setStyleSheet(
                f"color:{rc}; font-size:12px; font-weight:600;")
            self._sys_rows["ram"][1].setStyleSheet(bar_style(mem.percent, rc))

            # Disk read
            dr_col = C["yellow"] if delta_r > 50 else C["accent_light"]
            self._sys_rows["disk_r"][0].setText(f"{delta_r:.1f} MB/s")
            self._sys_rows["disk_r"][0].setStyleSheet(
                f"color:{dr_col}; font-size:12px; font-weight:600;")
            self._sys_rows["disk_r"][1].setStyleSheet(
                bar_style(min(delta_r * 2, 100), dr_col))

            # Disk write
            dw_col = C["orange"] if delta_w > 50 else C["accent_light"]
            self._sys_rows["disk_w"][0].setText(f"{delta_w:.1f} MB/s")
            self._sys_rows["disk_w"][0].setStyleSheet(
                f"color:{dw_col}; font-size:12px; font-weight:600;")
            self._sys_rows["disk_w"][1].setStyleSheet(
                bar_style(min(delta_w * 2, 100), dw_col))

            # Network
            nk_col = C["yellow"] if net_kb > 5000 else C["accent_light"]
            self._sys_rows["net"][0].setText(f"{net_kb:.0f} KB/s")
            self._sys_rows["net"][0].setStyleSheet(
                f"color:{nk_col}; font-size:12px; font-weight:600;")
            self._sys_rows["net"][1].setStyleSheet(
                bar_style(min(net_kb / 100, 100), nk_col))

            # Temperature (psutil.sensors_temperatures, Windows may return {})
            try:
                temps = psutil.sensors_temperatures()
                best = None
                for entries in temps.values():
                    for e in entries:
                        if e.current and (best is None or e.current > best):
                            best = e.current
                if best is not None:
                    tc = C["red"] if best > 85 else C["yellow"] if best > 70 else C["green"]
                    self._sys_rows["temp"][0].setText(f"{best:.0f} °C")
                    self._sys_rows["temp"][0].setStyleSheet(
                        f"color:{tc}; font-size:12px; font-weight:600;")
                    self._sys_rows["temp"][1].setStyleSheet(
                        bar_style(min(best, 100), tc))
                else:
                    self._sys_rows["temp"][0].setText("N/A")
                    self._sys_rows["temp"][0].setStyleSheet(
                        f"color:{C['text4']}; font-size:12px; font-weight:600;")
                    self._sys_rows["temp"][1].setStyleSheet(
                        f"background:{C['border']}; border-radius:1px;")
            except (AttributeError, NotImplementedError):
                self._sys_rows["temp"][0].setText("N/A")
                self._sys_rows["temp"][0].setStyleSheet(
                    f"color:{C['text4']}; font-size:12px; font-weight:600;")

        except Exception:
            pass

    # ── tile flash animation ──────────────────────────────────────────────
    def _animate_tile_change(self, tile: StatCard, color: str):
        """
        Flash the tile's value label with `color` for ~400 ms, then revert.
        Uses two QTimers to keep things simple and dependency-free.
        """
        val_lbl = tile._val
        orig_ss = val_lbl.styleSheet()
        flash_ss = (
            f"color:{color}; font-size:24px; font-weight:600;"
            f"font-family:'Segoe UI Variable Display','Segoe UI',sans-serif;"
        )
        val_lbl.setStyleSheet(flash_ss)
        QTimer.singleShot(400, lambda: val_lbl.setStyleSheet(orig_ss))

    # ── public API ────────────────────────────────────────────────────────
    def update_stats(self, threats: int, quarantined: int, scans: int, score: int):
        """Update the four stat tiles, ring, and fire color-flash animations."""
        prev_threats = int(self._t_threats._val.text() or 0)
        prev_score   = int(self._t_score._val.text()   or 0)

        self._t_threats.set_value(str(threats))
        self._t_quarant.set_value(str(quarantined))
        self._t_scans.set_value(str(scans))
        self._t_score.set_value(str(score))
        self._ring.set_score(score)

        self._t_threats.set_color(C["red"] if threats > 0 else C["green"])
        self._t_score.set_color(
            C["green"] if score >= 80 else C["yellow"] if score >= 50 else C["red"]
        )

        # animate changes
        if threats > prev_threats:
            self._animate_tile_change(self._t_threats, C["red"])
        if score > prev_score:
            self._animate_tile_change(self._t_score, C["green"])
        elif score < prev_score:
            self._animate_tile_change(self._t_score, C["red"])

    def set_protection_active(self, on: bool):
        self._prot.set_active(on)
        self._ring.set_scanning(on)

    def log(self, level: str, message: str):
        self.terminal.log(level, message)
        if level.upper() in ("WARN", "DANGER", "CRITICAL", "USB", "NETWORK"):
            self._add_alert(level, message)
        if level.upper() == "CRITICAL":
            self._banner.show_alert(message)
            self.record_threat_event("critical")
        elif level.upper() == "DANGER":
            self.record_threat_event("dangerous")
        elif level.upper() == "WARN":
            self.record_threat_event("suspicious")

    def set_last_scan(self, ts: str):
        self._last_scan.setText(f"Last scan: {ts}")

    def record_threat_event(self, level: str):
        """
        Record a threat event for the timeline chart.
        level: 'critical' | 'dangerous' | 'suspicious'  (case-insensitive)
        """
        self._timeline.push_event(level)

    # ── alert panel ───────────────────────────────────────────────────────
    def _add_alert(self, level: str, msg: str):
        if self._no_alerts.isVisible():
            self._no_alerts.hide()

        col = {
            "WARN":    C["yellow"],
            "DANGER":  C["orange"],
            "CRITICAL":C["red"],
            "USB":     "#C19FFF",
            "NETWORK": C["accent_light"],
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
