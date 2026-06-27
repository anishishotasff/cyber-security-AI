"""
CyberGuard AI — Main entry point.
Initializes the database, builds the UI, starts all protection services.
"""

import sys
import os
import logging

# ── Ensure the project root is on sys.path ──
ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# ── Logging setup ──
LOG_FILE = os.path.join(ROOT, "cyberguard.log")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
    ],
)
logger = logging.getLogger("CyberGuardAI")

# ── PyQt6 DPI / platform settings ──
os.environ.setdefault("QT_AUTO_SCREEN_SCALE_FACTOR", "1")

from PyQt6.QtWidgets import QApplication, QSplashScreen, QLabel
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont, QPixmap, QColor, QPainter

from database.db_manager import initialize_database
from ui.main_window import MainWindow
from app_controller import AppController


def build_splash(app: QApplication) -> QSplashScreen:
    """Splash screen — clean Windows-app style."""
    from PyQt6.QtGui import QPen, QPainterPath
    from PyQt6.QtCore import QRectF
    W, H = 480, 260
    px = QPixmap(W, H)
    px.fill(QColor("#202020"))

    p = QPainter(px)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)

    # rounded border
    p.setPen(QPen(QColor("#3A3A3A"), 1))
    p.setBrush(QColor("#202020"))
    path = QPainterPath()
    path.addRoundedRect(QRectF(0.5, 0.5, W - 1, H - 1), 10, 10)
    p.drawPath(path)

    # shield emoji centred
    p.setPen(QColor("#FFFFFF"))
    p.setFont(QFont("Segoe UI Emoji", 36))
    p.drawText(QRectF(0, 50, W, 60), Qt.AlignmentFlag.AlignCenter, "🛡")

    # app name
    p.setFont(QFont("Segoe UI Variable Display", 20, QFont.Weight.Bold))
    p.setPen(QColor("#FFFFFF"))
    p.drawText(QRectF(0, 118, W, 34), Qt.AlignmentFlag.AlignCenter, "CyberGuard AI")

    # sub
    p.setFont(QFont("Segoe UI", 11))
    p.setPen(QColor("#8A8A8A"))
    p.drawText(QRectF(0, 154, W, 24), Qt.AlignmentFlag.AlignCenter,
               "AI-Powered Security Assistant")

    # bottom strip
    p.fillRect(0, H - 48, W, 48, QColor("#181818"))
    p.setPen(QPen(QColor("#3A3A3A"), 1))
    p.drawLine(0, H - 48, W, H - 48)
    p.setFont(QFont("Segoe UI", 10))
    p.setPen(QColor("#555555"))
    p.drawText(QRectF(0, H - 32, W, 22), Qt.AlignmentFlag.AlignCenter,
               "Starting protection modules…")
    p.end()

    splash = QSplashScreen(px, Qt.WindowType.WindowStaysOnTopHint)
    splash.show()
    app.processEvents()
    return splash


def main() -> None:
    logger.info("=" * 60)
    logger.info("CyberGuard AI starting up...")
    logger.info("=" * 60)

    app = QApplication(sys.argv)
    app.setApplicationName("CyberGuard AI")
    app.setOrganizationName("CyberGuard")
    app.setFont(QFont("Segoe UI", 10))

    # Splash
    splash = build_splash(app)

    # Database
    try:
        initialize_database()
        logger.info("Database ready.")
    except Exception as e:
        logger.error(f"Database init failed: {e}")

    # Main window
    window = MainWindow()

    # Controller
    controller = AppController(window)

    # Close splash and show main window
    QTimer.singleShot(1800, lambda: (
        splash.close(),
        window.show(),
        controller.start_all(),
    ))

    # Clean shutdown
    app.aboutToQuit.connect(controller.stop_all)

    logger.info("UI ready. Entering event loop.")
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
