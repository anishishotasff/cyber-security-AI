"""
USB Detector - Detects USB device insertion/removal on Windows.
Uses WMI polling as the primary method with win32api fallback.
"""

import os
import logging
import time
from typing import Callable, Dict, List, Optional, Set
from threading import Thread, Event

logger = logging.getLogger(__name__)

POLL_INTERVAL = 2.0


def _get_removable_drives() -> Dict[str, str]:
    """Return a dict of {drive_letter: volume_label} for removable drives."""
    drives: Dict[str, str] = {}
    try:
        import win32api  # type: ignore
        import win32con  # type: ignore

        drive_bits = win32api.GetLogicalDrives()
        for i in range(26):
            if drive_bits & (1 << i):
                letter = chr(65 + i) + ":\\"
                try:
                    drive_type = win32api.GetDriveType(letter)
                    if drive_type == win32con.DRIVE_REMOVABLE:
                        try:
                            vol_info = win32api.GetVolumeInformation(letter)
                            label = vol_info[0] or "USB Drive"
                        except Exception:
                            label = "USB Drive"
                        drives[letter] = label
                except Exception:
                    pass
    except ImportError:
        # Fallback: use psutil
        try:
            import psutil  # type: ignore
            for part in psutil.disk_partitions():
                if "removable" in part.opts.lower() or "cdrom" in part.opts.lower():
                    drives[part.device] = "USB Drive"
        except Exception:
            pass
    return drives


class USBDetector:
    """
    Polls for USB drive insertion/removal.
    Fires callbacks with drive letter when events occur.
    """

    def __init__(self) -> None:
        self._stop_event = Event()
        self._thread: Optional[Thread] = None
        self._is_running = False
        self._current_drives: Set[str] = set()

        self.on_inserted: Optional[Callable[[str, str], None]] = None   # (drive, label)
        self.on_removed: Optional[Callable[[str], None]] = None          # (drive,)
        logger.info("USBDetector initialized.")

    @property
    def is_running(self) -> bool:
        return self._is_running

    def start(self) -> None:
        if self._is_running:
            return
        # Seed with currently connected drives
        self._current_drives = set(_get_removable_drives().keys())
        self._stop_event.clear()
        self._thread = Thread(target=self._poll_loop, daemon=True, name="USBDetector")
        self._thread.start()
        self._is_running = True
        logger.info(f"USB detector started. Current drives: {self._current_drives}")

    def stop(self) -> None:
        if not self._is_running:
            return
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=5)
        self._is_running = False
        logger.info("USB detector stopped.")

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._check_drives()
            except Exception as e:
                logger.error(f"USB poll error: {e}")
            self._stop_event.wait(POLL_INTERVAL)

    def _check_drives(self) -> None:
        current = _get_removable_drives()
        current_set = set(current.keys())

        # New drives
        for drive in current_set - self._current_drives:
            label = current[drive]
            logger.info(f"USB inserted: {drive} ({label})")
            if self.on_inserted:
                self.on_inserted(drive, label)

        # Removed drives
        for drive in self._current_drives - current_set:
            logger.info(f"USB removed: {drive}")
            if self.on_removed:
                self.on_removed(drive)

        self._current_drives = current_set
