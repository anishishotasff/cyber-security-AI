"""Settings view."""
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QCheckBox, QPushButton, QComboBox, QGroupBox,
    QFormLayout, QScrollArea,
)
from PyQt6.QtCore import Qt, pyqtSignal
from ui.theme import C
from ui.widgets import Divider


class SettingsView(QWidget):
    settings_changed = pyqtSignal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._build()

    def _grp(self, title: str) -> QGroupBox:
        g = QGroupBox(title)
        g.setStyleSheet(
            f"QGroupBox{{background:{C['surface2']};"
            f"border:1px solid {C['border']};border-radius:8px;"
            f"margin-top:14px;padding:16px 14px 14px 14px;"
            f"font-size:11px;font-weight:700;color:{C['text3']};}}"
            f"QGroupBox::title{{subcontrol-origin:margin;left:14px;"
            f"padding:0 6px;background:{C['win_base']};}}"
        )
        return g

    def _cb(self, text: str, checked: bool, lo) -> QCheckBox:
        c = QCheckBox(text)
        c.setChecked(checked)
        lo.addWidget(c)
        return c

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

        h1 = QLabel("Settings")
        h1.setStyleSheet(f"color:{C['text']}; font-size:22px; font-weight:700;")
        sub = QLabel("Configure protection, notifications, and scan behavior.")
        sub.setStyleSheet(f"color:{C['text3']}; font-size:13px;")
        lo.addWidget(h1)
        lo.addWidget(sub)
        lo.addWidget(Divider())

        # real-time protection
        g1 = self._grp("REAL-TIME PROTECTION")
        gl1 = QVBoxLayout(g1)
        gl1.setSpacing(10)
        self._rt    = self._cb("Monitor file system changes (Downloads, Desktop, Temp)", True, gl1)
        self._usb   = self._cb("Auto-scan USB drives on insertion", True, gl1)
        self._proc  = self._cb("Monitor running processes", True, gl1)
        self._net   = self._cb("Monitor network connections", True, gl1)
        self._start = self._cb("Scan startup applications", True, gl1)
        lo.addWidget(g1)

        # notifications
        g2 = self._grp("NOTIFICATIONS")
        gl2 = QVBoxLayout(g2)
        gl2.setSpacing(10)
        self._toast  = self._cb("Desktop notifications for threats", True, gl2)
        self._sound  = self._cb("Sound alerts for critical events", True, gl2)
        self._popup  = self._cb("Warning popup for high-risk threats", True, gl2)
        lo.addWidget(g2)

        # scan settings
        g3 = self._grp("SCAN SETTINGS")
        fl = QFormLayout(g3)
        fl.setSpacing(12)
        fl.setLabelAlignment(Qt.AlignmentFlag.AlignRight)

        self._threshold = QComboBox()
        self._threshold.addItems([
            "Score ≥ 25  (report all suspicious)",
            "Score ≥ 40",
            "Score ≥ 50  (moderate)",
            "Score ≥ 75  (high risk only)",
        ])

        self._priority = QComboBox()
        self._priority.addItems([
            "Executables first",
            "All files equally",
        ])

        fl.addRow(QLabel("Alert threshold:"), self._threshold)
        fl.addRow(QLabel("Scan priority:"),   self._priority)
        lo.addWidget(g3)

        # quarantine
        g4 = self._grp("QUARANTINE")
        gl4 = QVBoxLayout(g4)
        self._auto_q = self._cb(
            "Automatically quarantine Critical and Dangerous threats", True, gl4
        )
        lo.addWidget(g4)
        lo.addStretch()

        # buttons
        btns = QHBoxLayout()
        save = QPushButton("Save settings")
        save.setObjectName("AccentBtn")
        save.setFixedHeight(36)
        save.setFixedWidth(140)
        save.clicked.connect(self._save)
        reset = QPushButton("Reset to defaults")
        reset.setFixedHeight(36)
        reset.setFixedWidth(150)
        reset.clicked.connect(self._reset)
        btns.addWidget(save)
        btns.addWidget(reset)
        btns.addStretch()
        lo.addLayout(btns)

    def _save(self):
        self.settings_changed.emit(self.get_settings())

    def _reset(self):
        for cb in [self._rt, self._usb, self._proc, self._net, self._start,
                   self._toast, self._sound, self._popup, self._auto_q]:
            cb.setChecked(True)
        self._threshold.setCurrentIndex(0)
        self._priority.setCurrentIndex(0)

    def get_settings(self) -> dict:
        return {
            "realtime_enabled":    self._rt.isChecked(),
            "usb_enabled":         self._usb.isChecked(),
            "process_enabled":     self._proc.isChecked(),
            "network_enabled":     self._net.isChecked(),
            "startup_scan":        self._start.isChecked(),
            "toast_notifications": self._toast.isChecked(),
            "sound_alerts":        self._sound.isChecked(),
            "popup_warnings":      self._popup.isChecked(),
            "auto_quarantine":     self._auto_q.isChecked(),
            "threat_threshold":    self._threshold.currentIndex() * 15 + 25,
        }

    def load_settings(self, s: dict):
        self._rt.setChecked(s.get("realtime_enabled", True))
        self._usb.setChecked(s.get("usb_enabled", True))
        self._proc.setChecked(s.get("process_enabled", True))
        self._net.setChecked(s.get("network_enabled", True))
        self._start.setChecked(s.get("startup_scan", True))
        self._toast.setChecked(s.get("toast_notifications", True))
        self._sound.setChecked(s.get("sound_alerts", True))
        self._popup.setChecked(s.get("popup_warnings", True))
        self._auto_q.setChecked(s.get("auto_quarantine", True))
