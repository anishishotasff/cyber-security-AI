"""
Real-Time File Monitor - Uses watchdog to monitor filesystem events.
Automatically scans new/modified files for threats.
"""

import os
import logging
import time
from typing import Callable, Optional, List
from threading import Thread, Lock

from watchdog.observers import Observer  # type: ignore
from watchdog.events import (  # type: ignore
    FileSystemEventHandler, FileCreatedEvent,
    FileModifiedEvent, FileMovedEvent
)

from ai_engine.threat_analyzer import ThreatAnalyzer, ThreatResult, ThreatLevel
from database import db_manager

logger = logging.getLogger(__name__)

MONITOR_PATHS = [
    os.path.expanduser("~/Downloads"),
    os.path.expanduser("~/Desktop"),
    os.path.join(os.environ.get("TEMP", "C:\\Temp"), ""),
]

SCAN_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".vbs", ".ps1", ".js",
    ".hta", ".scr", ".com", ".msi", ".lnk", ".reg", ".jar",
}

# Debounce: don't re-scan the same file within this window
DEBOUNCE_SECONDS = 3.0


class _CyberGuardEventHandler(FileSystemEventHandler):
    """Watchdog event handler that triggers file scans on creation/modification."""

    def __init__(self, analyzer: ThreatAnalyzer,
                 on_threat: Optional[Callable[[ThreatResult], None]],
                 on_event: Optional[Callable[[str, str], None]]) -> None:
        super().__init__()
        self._analyzer = analyzer
        self._on_threat = on_threat
        self._on_event = on_event
        self._scan_lock = Lock()
        self._recently_scanned: dict[str, float] = {}

    def _should_scan(self, file_path: str) -> bool:
        _, ext = os.path.splitext(file_path.lower())
        if ext not in SCAN_EXTENSIONS:
            return False
        now = time.time()
        last = self._recently_scanned.get(file_path, 0)
        if now - last < DEBOUNCE_SECONDS:
            return False
        return True

    def _scan_file(self, file_path: str, event_type: str) -> None:
        if not os.path.isfile(file_path):
            return
        with self._scan_lock:
            self._recently_scanned[file_path] = time.time()

        logger.debug(f"Real-time scan: {file_path} [{event_type}]")
        if self._on_event:
            self._on_event(event_type, file_path)

        result = self._analyzer.analyze_file(file_path)
        if result.threat_level != ThreatLevel.SAFE:
            db_manager.insert_scan_log(
                scan_type="Real-Time",
                file_path=file_path,
                threat_name=result.threat_name,
                threat_level=result.threat_level.value,
                threat_score=result.threat_score,
                action_taken="Flagged",
                detection_method="Real-Time Monitor",
                details=result.details,
            )
            if self._on_threat:
                self._on_threat(result)
            logger.warning(
                f"[RT] {result.threat_level.value} detected: {file_path} score={result.threat_score}"
            )

    def on_created(self, event: FileCreatedEvent) -> None:
        if event.is_directory:
            return
        if self._should_scan(event.src_path):
            Thread(target=self._scan_file, args=(event.src_path, "Created"),
                   daemon=True).start()

    def on_modified(self, event: FileModifiedEvent) -> None:
        if event.is_directory:
            return
        if self._should_scan(event.src_path):
            Thread(target=self._scan_file, args=(event.src_path, "Modified"),
                   daemon=True).start()

    def on_moved(self, event: FileMovedEvent) -> None:
        if event.is_directory:
            return
        if self._should_scan(event.dest_path):
            Thread(target=self._scan_file, args=(event.dest_path, "Moved"),
                   daemon=True).start()


class RealTimeMonitor:
    """
    Manages watchdog observers for real-time filesystem protection.
    Can watch multiple paths simultaneously.
    """

    def __init__(self) -> None:
        self._analyzer = ThreatAnalyzer()
        self._observer: Optional[Observer] = None
        self._is_running = False
        self.on_threat: Optional[Callable[[ThreatResult], None]] = None
        self.on_event: Optional[Callable[[str, str], None]] = None
        self._watched_paths: List[str] = list(MONITOR_PATHS)
        logger.info("RealTimeMonitor initialized.")

    @property
    def is_running(self) -> bool:
        return self._is_running

    def start(self, extra_paths: Optional[List[str]] = None) -> None:
        if self._is_running:
            return
        handler = _CyberGuardEventHandler(self._analyzer, self.on_threat, self.on_event)
        self._observer = Observer()

        paths_to_watch = list(self._watched_paths)
        if extra_paths:
            paths_to_watch.extend(extra_paths)

        watched_count = 0
        for path in paths_to_watch:
            if os.path.isdir(path):
                try:
                    self._observer.schedule(handler, path, recursive=True)
                    watched_count += 1
                    logger.info(f"Watching: {path}")
                except (PermissionError, OSError) as e:
                    logger.warning(f"Cannot watch {path}: {e}")

        if watched_count == 0:
            logger.warning("No valid paths to watch.")
            return

        self._observer.start()
        self._is_running = True
        logger.info(f"Real-time monitor started ({watched_count} paths).")

    def stop(self) -> None:
        if not self._is_running or self._observer is None:
            return
        self._observer.stop()
        self._observer.join(timeout=5)
        self._is_running = False
        logger.info("Real-time monitor stopped.")

    def add_path(self, path: str) -> None:
        """Add a new path to monitor (takes effect on next start)."""
        if path not in self._watched_paths:
            self._watched_paths.append(path)
