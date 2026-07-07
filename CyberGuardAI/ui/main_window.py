"""
CyberGuard AI — Main Window
Windows 11-style shell: left nav + content area + status bar.
"""

from typing import Optional, Callable
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QHBoxLayout, QVBoxLayout,
    QLabel, QPushButton, QStackedWidget, QStatusBar, QFrame,
)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont

from ui.theme import C, STYLESHEET
from ui.dashboard import DashboardView
from ui.scan_view import ScanView
from ui.quarantine_view import QuarantineView
from ui.usb_view import USBView
from ui.process_view import ProcessView
from ui.network_view import NetworkView
from ui.ai_assistant_view import AIAssistantView
from ui.settings_view import SettingsView


# Nav definition: (page_id, display_name, svg-style icon char)
_NAV: list[tuple] = [
    ("dashboard",  "Overview",          "\u2302"),   # ⌂
    ("scan",       "Virus & threat protection", "\U0001F6E1"),  # 🛡
    ("quarantine", "Protection history", "\U0001F4CB"),  # 📋
    ("usb",        "Device security",    "\U0001F4BE"),  # 💾
    ("processes",  "App & browser control", "\u2699"),  # ⚙
    ("network",    "Firewall & network", "\U0001F4F6"),  # 📶
    ("assistant",  "Security advisor",   "\U0001F916"),  # 🤖
    ("settings",   "Settings",           "\u2699"),  # ⚙
]

_SECTIONS = {
    "Protection": ["dashboard", "scan"],
    "Security":   ["quarantine", "usb", "processes", "network"],
    "Tools":      ["assistant", "settings"],
}
_SEC_OF = {pid: sec for sec, pids in _SECTIONS.items() for pid in pids}


class NavButton(QPushButton):
    def __init__(self, label: str, icon: str, pid: str, parent=None):
        super().__init__(parent)
        self.pid = pid
        self.setObjectName("NavBtn")
        self.setProperty("active", False)
        self.setFixedHeight(38)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFont(QFont("Segoe UI Variable Text", 10))
        # icon + space + label
        self.setText(f" {icon}   {label}")

    def set_active(self, on: bool) -> None:
        self.setProperty("active", on)
        self.style().unpolish(self)
        self.style().polish(self)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Windows Security")          # mimic real OS app feel
        self.setMinimumSize(1100, 720)
        self.resize(1360, 840)
        self.setStyleSheet(STYLESHEET)
        self._build()
        self._navigate("dashboard")

    # ── build ──────────────────────────────────────────────────────────────
    def _build(self) -> None:
        root_w = QWidget()
        root_w.setStyleSheet(f"background:{C['win_base']};")
        self.setCentralWidget(root_w)
        root = QHBoxLayout(root_w)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ── sidebar ────────────────────────────────────────────────────────
        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(260)
        sb = QVBoxLayout(sidebar)
        sb.setContentsMargins(0, 0, 0, 0)
        sb.setSpacing(0)

        # App title in sidebar (like Windows Security)
        hdr = QWidget()
        hdr.setFixedHeight(56)
        hdr.setStyleSheet(
            f"background:{C['surface']}; border-bottom:1px solid {C['border']};"
        )
        hl = QHBoxLayout(hdr)
        hl.setContentsMargins(18, 0, 18, 0)
        hl.setSpacing(10)
        shield = QLabel("🛡")
        shield.setFont(QFont("Segoe UI Emoji", 18))
        shield.setStyleSheet("background:transparent;")
        title = QLabel("CyberGuard AI")
        title.setStyleSheet(
            f"color:{C['text']}; font-size:15px; font-weight:700; background:transparent;"
        )
        hl.addWidget(shield)
        hl.addWidget(title)
        hl.addStretch()
        sb.addWidget(hdr)

        # nav items
        nav_body = QWidget()
        nav_body.setStyleSheet(f"background:{C['surface']};")
        nb = QVBoxLayout(nav_body)
        nb.setContentsMargins(0, 8, 0, 8)
        nb.setSpacing(0)

        self._nav: dict[str, NavButton] = {}
        self._pages: dict[str, QWidget] = {}
        cur_sec = None

        for pid, label, icon in _NAV:
            sec = _SEC_OF.get(pid, "")
            if sec != cur_sec:
                cur_sec = sec
                sep_lbl = QLabel(sec)
                sep_lbl.setStyleSheet(
                    f"color:{C['text4']}; font-size:10px; font-weight:700;"
                    f"padding:10px 20px 4px 20px; background:transparent;"
                )
                nb.addWidget(sep_lbl)

            btn = NavButton(label, icon, pid)
            btn.clicked.connect(lambda _, p=pid: self._navigate(p))
            nb.addWidget(btn)
            self._nav[pid] = btn

        nb.addStretch()
        sb.addWidget(nav_body, 1)

        # bottom: protection toggle
        bot = QWidget()
        bot.setFixedHeight(64)
        bot.setStyleSheet(
            f"background:{C['win_base']}; border-top:1px solid {C['border']};"
        )
        bl = QVBoxLayout(bot)
        bl.setContentsMargins(12, 10, 12, 10)
        self._prot_btn = QPushButton("Turn off protection")
        self._prot_btn.setObjectName("DestructBtn")
        self._prot_btn.setFixedHeight(36)
        self._prot_btn.clicked.connect(self._toggle_protection)
        self._prot_on = True
        bl.addWidget(self._prot_btn)
        sb.addWidget(bot)

        # ── content area ───────────────────────────────────────────────────
        content = QWidget()
        content.setStyleSheet(f"background:{C['win_base']};")
        cl = QVBoxLayout(content)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(0)

        # top breadcrumb bar (like Windows Settings)
        self._topbar = QWidget()
        self._topbar.setFixedHeight(44)
        self._topbar.setStyleSheet(
            f"background:{C['surface']}; border-bottom:1px solid {C['border']};"
        )
        tbl = QHBoxLayout(self._topbar)
        tbl.setContentsMargins(24, 0, 20, 0)
        tbl.setSpacing(8)
        self._breadcrumb = QLabel("Overview")
        self._breadcrumb.setStyleSheet(
            f"color:{C['text']}; font-size:13px; font-weight:600; background:transparent;"
        )
        self._topbar_right = QLabel("All systems protected")
        self._topbar_right.setStyleSheet(
            f"color:{C['green']}; font-size:12px; background:transparent;"
        )
        tbl.addWidget(self._breadcrumb)
        tbl.addStretch()
        tbl.addWidget(self._topbar_right)
        cl.addWidget(self._topbar)

        # stacked pages
        self._stack = QStackedWidget()
        page_classes = {
            "dashboard": DashboardView, "scan": ScanView,
            "quarantine": QuarantineView, "usb": USBView,
            "processes": ProcessView, "network": NetworkView,
            "assistant": AIAssistantView, "settings": SettingsView,
        }
        for pid, _, _ in _NAV:
            pg = page_classes[pid]()
            self._stack.addWidget(pg)
            self._pages[pid] = pg
        cl.addWidget(self._stack)

        root.addWidget(sidebar)
        # thin separator line
        sep = QFrame()
        sep.setFixedWidth(1)
        sep.setStyleSheet(f"background:{C['border']};")
        root.addWidget(sep)
        root.addWidget(content, 1)

        # status bar
        sb2 = QStatusBar()
        sb2.setFixedHeight(22)
        self.setStatusBar(sb2)
        self._sb_prot = QLabel("● Protection Active")
        self._sb_prot.setStyleSheet(
            f"color:{C['green']}; font-size:11px; padding-right:12px;"
        )
        sb2.addPermanentWidget(self._sb_prot)
        self._sbar = sb2

        # system stats timer
        self._stat_t = QTimer(self)
        self._stat_t.timeout.connect(self._tick_status)
        self._stat_t.start(3000)

    # ── navigation ─────────────────────────────────────────────────────────
    def _navigate(self, pid: str) -> None:
        for p, btn in self._nav.items():
            btn.set_active(p == pid)
        if pg := self._pages.get(pid):
            self._stack.setCurrentWidget(pg)
        label = next((x[1] for x in _NAV if x[0] == pid), pid)
        self._breadcrumb.setText(label)

    def navigate_to(self, pid: str) -> None:
        self._navigate(pid)

    # ── protection toggle ──────────────────────────────────────────────────
    def _toggle_protection(self) -> None:
        self._prot_on = not self._prot_on
        if self._prot_on:
            self._prot_btn.setText("Turn off protection")
            self._prot_btn.setObjectName("DestructBtn")
            self._topbar_right.setText("All systems protected")
            self._topbar_right.setStyleSheet(
                f"color:{C['green']}; font-size:12px; background:transparent;"
            )
            self._sb_prot.setText("● Protection Active")
            self._sb_prot.setStyleSheet(
                f"color:{C['green']}; font-size:11px; padding-right:12px;"
            )
        else:
            self._prot_btn.setText("Turn on protection")
            self._prot_btn.setObjectName("PositiveBtn")
            self._topbar_right.setText("Protection is off")
            self._topbar_right.setStyleSheet(
                f"color:{C['red']}; font-size:12px; background:transparent;"
            )
            self._sb_prot.setText("○ Protection Disabled")
            self._sb_prot.setStyleSheet(
                f"color:{C['red']}; font-size:11px; padding-right:12px;"
            )
        self._prot_btn.style().unpolish(self._prot_btn)
        self._prot_btn.style().polish(self._prot_btn)
        self.dashboard.set_protection_active(self._prot_on)
        if cb := getattr(self, "_prot_cb", None):
            cb(self._prot_on)

    def set_protection_callback(self, cb: Callable) -> None:
        self._prot_cb = cb

    def _tick_status(self) -> None:
        try:
            import psutil
            cpu = psutil.cpu_percent(interval=None)
            ram = psutil.virtual_memory().percent
            usb_status = getattr(self, "_usb_status_text", "")
            extra = f"   {usb_status}" if usb_status else ""
            self._sbar.showMessage(
                f"CPU: {cpu:.0f}%   RAM: {ram:.0f}%   "
                f"CyberGuard AI  ·  Running{extra}"
            )
        except Exception:
            pass

    def set_usb_scanning(self, drive: str, scanning: bool) -> None:
        """Show/hide USB scanning indicator in status bar."""
        if scanning:
            self._usb_status_text = f"🔍 Scanning USB {drive}…"
            self._sb_prot.setText(f"● Protection Active  |  🔍 Scanning {drive}")
        else:
            self._usb_status_text = ""
            if self._prot_on:
                self._sb_prot.setText("● Protection Active")

    # ── page accessors ─────────────────────────────────────────────────────
    @property
    def dashboard(self) -> DashboardView:         return self._pages["dashboard"]      # type:ignore
    @property
    def scan_view(self) -> ScanView:              return self._pages["scan"]           # type:ignore
    @property
    def quarantine_view(self) -> QuarantineView:  return self._pages["quarantine"]     # type:ignore
    @property
    def usb_view(self) -> USBView:                return self._pages["usb"]            # type:ignore
    @property
    def process_view(self) -> ProcessView:        return self._pages["processes"]      # type:ignore
    @property
    def network_view(self) -> NetworkView:        return self._pages["network"]        # type:ignore
    @property
    def ai_assistant(self) -> AIAssistantView:    return self._pages["assistant"]      # type:ignore
    @property
    def settings_view(self) -> SettingsView:      return self._pages["settings"]       # type:ignore
