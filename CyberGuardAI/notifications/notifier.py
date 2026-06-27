"""
Notification System - Windows toast notifications and sound alerts.
"""

import logging
import os
import threading
from typing import Optional

logger = logging.getLogger(__name__)


class Notifier:
    """
    Cross-layer notification system.
    Delivers toast notifications and plays alert sounds.
    """

    SOUND_ENABLED = True

    def _play_sound(self, critical: bool = False) -> None:
        """Play a system beep/sound in a background thread."""
        if not self.SOUND_ENABLED:
            return
        try:
            import winsound  # type: ignore
            if critical:
                # Urgent beep pattern
                for _ in range(3):
                    winsound.Beep(1000, 200)
            else:
                winsound.Beep(800, 300)
        except Exception:
            pass

    def notify(self, title: str, message: str,
               critical: bool = False, icon: str = "warning") -> None:
        """Show a Windows toast notification."""
        threading.Thread(
            target=self._send_toast, args=(title, message, icon),
            daemon=True
        ).start()
        if critical:
            threading.Thread(
                target=self._play_sound, args=(True,), daemon=True
            ).start()

    def _send_toast(self, title: str, message: str, icon: str) -> None:
        try:
            from plyer import notification  # type: ignore
            notification.notify(
                title=title,
                message=message,
                app_name="CyberGuard AI",
                app_icon=None,
                timeout=8,
            )
        except Exception:
            # Fallback: try win10toast
            try:
                from win10toast import ToastNotifier  # type: ignore
                toaster = ToastNotifier()
                toaster.show_toast(title, message, duration=6, threaded=True)
            except Exception:
                logger.debug(f"Toast fallback: {title} — {message}")

    def critical_alert(self, title: str, message: str) -> None:
        self.notify(title, message, critical=True, icon="error")

    def threat_detected(self, file_path: str, threat_name: str,
                        threat_level: str, score: int) -> None:
        title = f"⚠ {threat_level} Threat Detected"
        msg = (
            f"File: {os.path.basename(file_path)}\n"
            f"Threat: {threat_name}\n"
            f"Risk Score: {score}/100"
        )
        self.notify(title, msg, critical=(threat_level in ("Critical", "Dangerous")))

    def usb_inserted(self, drive: str, label: str) -> None:
        self.notify(
            "USB Drive Detected",
            f"Scanning {label} ({drive}) for threats...",
            critical=False,
        )

    def usb_threat(self, drive: str, count: int) -> None:
        self.critical_alert(
            "⚠ USB Threat Detected",
            f"{count} threat(s) found on {drive}. Access blocked pending review.",
        )

    def protection_status(self, enabled: bool) -> None:
        status = "ENABLED" if enabled else "DISABLED"
        self.notify(
            "CyberGuard AI",
            f"Real-time protection {status}.",
            critical=not enabled,
        )


# Singleton
notifier = Notifier()
