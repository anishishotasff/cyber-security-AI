"""
CyberGuard AI — Theme
Inspired by Windows Security / Malwarebytes / modern Windows 11 apps.
Warm dark grey tones, no pure blacks, real typography.
"""

# ── Colour palette ─────────────────────────────────────────────────────────
C = {
    # surfaces — warm-grey dark, not cold navy
    "win_base":      "#202020",   # window background
    "surface":       "#2D2D2D",   # panels / sidebar
    "surface2":      "#363636",   # cards / inputs
    "surface3":      "#404040",   # hover / elevated
    "surface4":      "#4A4A4A",   # active/pressed

    # borders — very subtle
    "border":        "#3A3A3A",
    "border2":       "#484848",
    "border_focus":  "#60CDFF",   # Windows 11 focus blue

    # accent — Windows 11 blue family
    "accent":        "#0078D4",   # primary Windows blue
    "accent_light":  "#60CDFF",   # light accent
    "accent_hover":  "#1084D9",
    "accent_pressed":"#006CBE",
    "accent_subtle": "#0078D414",

    # semantic
    "green":         "#6CCB5F",
    "green_bg":      "#6CCB5F14",
    "green_border":  "#6CCB5F40",
    "yellow":        "#FCE100",
    "yellow_bg":     "#FCE10014",
    "yellow_border": "#FCE10040",
    "orange":        "#FC7B1E",
    "orange_bg":     "#FC7B1E14",
    "orange_border": "#FC7B1E40",
    "red":           "#FC3E3E",
    "red_bg":        "#FC3E3E14",
    "red_border":    "#FC3E3E40",

    # text — warm whites / greys
    "text":          "#FFFFFF",
    "text2":         "#C8C8C8",
    "text3":         "#8A8A8A",
    "text4":         "#555555",

    # misc
    "scrollbar":     "#505050",
    "scrollbar_h":   "#686868",
}

THREAT_PALETTE = {
    "Safe":       (C["green"],  C["green_bg"],  C["green_border"]),
    "Suspicious": (C["yellow"], C["yellow_bg"], C["yellow_border"]),
    "Dangerous":  (C["orange"], C["orange_bg"], C["orange_border"]),
    "Critical":   (C["red"],    C["red_bg"],    C["red_border"]),
}

# ── Global stylesheet ──────────────────────────────────────────────────────
STYLESHEET = f"""
* {{ outline: none; }}

QMainWindow, QDialog {{
    background: {C["win_base"]};
    color: {C["text"]};
    font-family: "Segoe UI Variable Text", "Segoe UI", sans-serif;
    font-size: 13px;
}}
QWidget {{
    background: transparent;
    color: {C["text"]};
    font-family: "Segoe UI Variable Text", "Segoe UI", sans-serif;
    font-size: 13px;
}}

/* ── scrollbars ── */
QScrollBar:vertical {{
    background: transparent;
    width: 8px; margin: 2px 2px 2px 0;
}}
QScrollBar::handle:vertical {{
    background: {C["scrollbar"]};
    border-radius: 4px;
    min-height: 24px;
}}
QScrollBar::handle:vertical:hover {{ background: {C["scrollbar_h"]}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar:horizontal {{
    background: transparent;
    height: 8px; margin: 0 2px 2px 2px;
}}
QScrollBar::handle:horizontal {{
    background: {C["scrollbar"]};
    border-radius: 4px;
    min-width: 24px;
}}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; }}

/* ── sidebar ── */
#Sidebar {{
    background: {C["surface"]};
    border-right: 1px solid {C["border"]};
}}

/* ── nav buttons ── */
#NavBtn {{
    background: transparent;
    color: {C["text2"]};
    border: none;
    border-radius: 6px;
    text-align: left;
    padding: 9px 12px;
    font-size: 13px;
    font-weight: 400;
    margin: 1px 8px;
}}
#NavBtn:hover {{
    background: {C["surface3"]};
    color: {C["text"]};
}}
#NavBtn[active="true"] {{
    background: {C["surface4"]};
    color: {C["text"]};
    font-weight: 600;
}}

/* ── buttons ── */
QPushButton {{
    background: {C["surface3"]};
    color: {C["text"]};
    border: 1px solid {C["border2"]};
    border-radius: 6px;
    padding: 7px 16px;
    font-size: 13px;
    font-weight: 400;
    min-width: 80px;
}}
QPushButton:hover {{
    background: {C["surface4"]};
    border-color: {C["scrollbar_h"]};
}}
QPushButton:pressed {{ background: {C["surface"]}; }}
QPushButton:disabled {{
    color: {C["text4"]};
    background: {C["surface2"]};
    border-color: {C["border"]};
}}
QPushButton#AccentBtn {{
    background: {C["accent"]};
    color: #FFFFFF;
    border: none;
    font-weight: 600;
}}
QPushButton#AccentBtn:hover {{ background: {C["accent_hover"]}; }}
QPushButton#AccentBtn:pressed {{ background: {C["accent_pressed"]}; }}
QPushButton#AccentBtn:disabled {{ background: {C["surface3"]}; color: {C["text4"]}; }}

QPushButton#DestructBtn {{
    background: transparent;
    color: {C["red"]};
    border: 1px solid {C["red_border"]};
}}
QPushButton#DestructBtn:hover {{
    background: {C["red_bg"]};
    border-color: {C["red"]};
}}
QPushButton#DestructBtn:disabled {{ color: {C["text4"]}; border-color: {C["border"]}; }}

QPushButton#PositiveBtn {{
    background: transparent;
    color: {C["green"]};
    border: 1px solid {C["green_border"]};
}}
QPushButton#PositiveBtn:hover {{
    background: {C["green_bg"]};
    border-color: {C["green"]};
}}
QPushButton#PositiveBtn:disabled {{ color: {C["text4"]}; border-color: {C["border"]}; }}

/* ── inputs ── */
QLineEdit, QComboBox {{
    background: {C["surface2"]};
    border: 1px solid {C["border2"]};
    border-radius: 6px;
    color: {C["text"]};
    padding: 7px 10px;
    font-size: 13px;
    selection-background-color: {C["accent"]};
}}
QLineEdit:focus, QComboBox:focus, QComboBox:on {{
    border-color: {C["border_focus"]};
    border-width: 1px;
}}
QComboBox::drop-down {{ border: none; width: 24px; }}
QComboBox QAbstractItemView {{
    background: {C["surface2"]};
    border: 1px solid {C["border2"]};
    color: {C["text"]};
    selection-background-color: {C["surface4"]};
    outline: none;
}}

/* ── checkbox ── */
QCheckBox {{ color: {C["text"]}; spacing: 10px; font-size: 13px; }}
QCheckBox::indicator {{
    width: 18px; height: 18px;
    border: 1px solid {C["border2"]};
    border-radius: 4px;
    background: {C["surface2"]};
}}
QCheckBox::indicator:checked {{
    background: {C["accent"]};
    border-color: {C["accent"]};
    image: none;
}}
QCheckBox::indicator:hover {{ border-color: {C["border_focus"]}; }}

/* ── tables ── */
QTableWidget {{
    background: {C["surface"]};
    alternate-background-color: {C["win_base"]};
    border: 1px solid {C["border"]};
    border-radius: 6px;
    gridline-color: {C["border"]};
    color: {C["text2"]};
    font-size: 12px;
    selection-background-color: {C["surface4"]};
    selection-color: {C["text"]};
}}
QTableWidget::item {{ padding: 7px 10px; border: none; }}
QTableWidget::item:hover {{ background: {C["surface3"]}; color: {C["text"]}; }}
QTableWidget::item:selected {{ background: {C["surface4"]}; color: {C["text"]}; }}
QHeaderView::section {{
    background: {C["win_base"]};
    color: {C["text3"]};
    border: none;
    border-bottom: 1px solid {C["border"]};
    border-right: 1px solid {C["border"]};
    padding: 8px 10px;
    font-size: 11px;
    font-weight: 600;
}}
QHeaderView::section:last {{ border-right: none; }}

/* ── text edit (log) ── */
QTextEdit#LogView {{
    background: {C["win_base"]};
    border: 1px solid {C["border"]};
    border-radius: 6px;
    color: {C["text2"]};
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 12px;
    padding: 8px;
    selection-background-color: {C["accent"]};
}}

/* ── progress ── */
QProgressBar {{
    background: {C["border"]};
    border: none;
    border-radius: 3px;
    height: 4px;
    text-align: center;
    color: transparent;
}}
QProgressBar::chunk {{
    background: {C["accent"]};
    border-radius: 3px;
}}

/* ── group box ── */
QGroupBox {{
    border: 1px solid {C["border"]};
    border-radius: 8px;
    margin-top: 12px;
    padding: 16px 14px 14px 14px;
    font-size: 12px;
    font-weight: 600;
    color: {C["text3"]};
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    left: 14px;
    padding: 0 6px;
    background: {C["win_base"]};
}}

/* ── splitter ── */
QSplitter::handle {{ background: {C["border"]}; }}

/* ── scroll area ── */
QScrollArea {{ border: none; background: transparent; }}

/* ── status bar ── */
QStatusBar {{
    background: {C["surface"]};
    color: {C["text3"]};
    border-top: 1px solid {C["border"]};
    font-size: 11px;
}}
QStatusBar::item {{ border: none; }}

/* ── tooltips ── */
QToolTip {{
    background: {C["surface2"]};
    color: {C["text"]};
    border: 1px solid {C["border2"]};
    padding: 5px 9px;
    border-radius: 5px;
    font-size: 12px;
}}

/* ── message box ── */
QMessageBox {{
    background: {C["surface"]};
}}
QMessageBox QLabel {{ color: {C["text"]}; font-size: 13px; }}
QMessageBox QPushButton {{
    min-width: 80px;
    padding: 7px 18px;
    background: {C["surface3"]};
    border: 1px solid {C["border2"]};
    border-radius: 6px;
    color: {C["text"]};
    font-size: 13px;
}}
QMessageBox QPushButton:hover {{ background: {C["surface4"]}; }}

/* ── tab bar ── */
QTabWidget::pane {{
    background: {C["surface"]};
    border: 1px solid {C["border"]};
    border-radius: 0 6px 6px 6px;
}}
QTabBar::tab {{
    background: transparent;
    color: {C["text3"]};
    border: none;
    border-bottom: 2px solid transparent;
    padding: 8px 18px;
    font-size: 13px;
}}
QTabBar::tab:selected {{
    color: {C["text"]};
    border-bottom: 2px solid {C["accent"]};
    font-weight: 600;
}}
QTabBar::tab:hover {{ color: {C["text2"]}; background: {C["surface3"]}; }}
"""

# keep old alias
COLORS = {
    "bg_dark":       C["win_base"],
    "bg_panel":      C["surface"],
    "bg_card":       C["surface2"],
    "bg_elevated":   C["surface3"],
    "bg_hover":      C["surface3"],
    "bg_selected":   C["surface4"],
    "border_subtle": C["border"],
    "border":        C["border"],
    "border_bright": C["border2"],
    "border_accent": C["border_focus"],
    "accent":        C["accent"],
    "accent_hover":  C["accent_hover"],
    "accent_dim":    C["accent_subtle"],
    "safe":          C["green"],
    "safe_dim":      C["green_bg"],
    "warning":       C["yellow"],
    "warning_dim":   C["yellow_bg"],
    "danger":        C["orange"],
    "danger_dim":    C["orange_bg"],
    "critical":      C["red"],
    "critical_dim":  C["red_bg"],
    "info":          C["accent_light"],
    "info_dim":      C["accent_subtle"],
    "purple":        "#C19FFF",
    "purple_dim":    "#C19FFF14",
    "text_primary":  C["text"],
    "text_secondary":C["text2"],
    "text_muted":    C["text3"],
    "text_disabled": C["text4"],
    "sidebar_bg":    C["surface"],
}
THREAT_COLORS = {k: v[0] for k, v in THREAT_PALETTE.items()}
