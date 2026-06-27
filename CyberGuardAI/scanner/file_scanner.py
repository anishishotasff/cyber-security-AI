"""
File Scanner - Scans files and directories for threats.
Supports Quick, Full, Folder, and Custom scan modes.
"""

import os
import logging
import time
from typing import List, Callable, Optional, Generator
from dataclasses import dataclass, field
from threading import Event

from ai_engine.threat_analyzer import ThreatAnalyzer, ThreatResult, ThreatLevel
from database import db_manager

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# Scan Configuration
# ──────────────────────────────────────────────

QUICK_SCAN_PATHS = [
    os.path.expanduser("~/Downloads"),
    os.path.expanduser("~/Desktop"),
    os.path.join(os.environ.get("TEMP", ""), ""),
    os.path.join(os.environ.get("APPDATA", ""), ""),
    "C:\\Windows\\Temp",
]

FULL_SCAN_PATHS = ["C:\\"]

MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024  # 100 MB — skip larger files for speed

SKIP_EXTENSIONS = {
    ".log", ".txt", ".ini", ".cfg", ".xml", ".json",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico",
    ".mp3", ".mp4", ".avi", ".mkv", ".mov",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
}

PRIORITY_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".bat", ".cmd", ".vbs", ".ps1",
    ".scr", ".com", ".hta", ".lnk", ".msi", ".jar",
}


@dataclass
class ScanProgress:
    scan_type: str
    files_scanned: int = 0
    threats_found: int = 0
    current_file: str = ""
    is_running: bool = False
    is_complete: bool = False
    elapsed_seconds: float = 0.0
    total_files_estimate: int = 0


@dataclass
class ScanResult:
    scan_type: str
    files_scanned: int
    threats_found: int
    threat_results: List[ThreatResult] = field(default_factory=list)
    duration_seconds: float = 0.0
    scan_id: int = 0


# ──────────────────────────────────────────────
# File Iterator
# ──────────────────────────────────────────────

def iter_files(root_paths: List[str],
               priority_first: bool = True,
               cancel_event: Optional[Event] = None) -> Generator[str, None, None]:
    """
    Walk directories and yield file paths.
    Optionally yields executables before other files.
    """
    priority_files: List[str] = []
    other_files: List[str] = []

    for root_path in root_paths:
        if not os.path.exists(root_path):
            continue
        if os.path.isfile(root_path):
            yield root_path
            continue
        try:
            for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
                # Skip system/protected directories
                dirnames[:] = [
                    d for d in dirnames
                    if not d.startswith("$") and d.lower() not in
                    {"windows\\winsxs", "system volume information"}
                ]
                if cancel_event and cancel_event.is_set():
                    return

                for fname in filenames:
                    fp = os.path.join(dirpath, fname)
                    _, ext = os.path.splitext(fname.lower())
                    if priority_first:
                        if ext in PRIORITY_EXTENSIONS:
                            priority_files.append(fp)
                        elif ext not in SKIP_EXTENSIONS:
                            other_files.append(fp)
                    else:
                        yield fp
        except (PermissionError, OSError):
            continue

    if priority_first:
        for fp in priority_files:
            if cancel_event and cancel_event.is_set():
                return
            yield fp
        for fp in other_files:
            if cancel_event and cancel_event.is_set():
                return
            yield fp


# ──────────────────────────────────────────────
# File Scanner
# ──────────────────────────────────────────────

class FileScanner:
    """
    Orchestrates file scanning across different scan modes.
    Thread-safe with cancel support.
    """

    def __init__(self) -> None:
        self.analyzer = ThreatAnalyzer()
        self._cancel_event = Event()
        self.on_progress: Optional[Callable[[ScanProgress], None]] = None
        self.on_threat_found: Optional[Callable[[ThreatResult], None]] = None
        self.on_complete: Optional[Callable[[ScanResult], None]] = None
        logger.info("FileScanner initialized.")

    def cancel(self) -> None:
        """Signal the running scan to stop."""
        self._cancel_event.set()
        logger.info("Scan cancellation requested.")

    def _reset(self) -> None:
        self._cancel_event.clear()

    def quick_scan(self) -> ScanResult:
        self._reset()
        return self._run_scan("Quick Scan", QUICK_SCAN_PATHS)

    def full_scan(self) -> ScanResult:
        self._reset()
        return self._run_scan("Full Scan", FULL_SCAN_PATHS)

    def folder_scan(self, folder_path: str) -> ScanResult:
        self._reset()
        return self._run_scan("Folder Scan", [folder_path])

    def usb_scan(self, drive_letter: str) -> ScanResult:
        self._reset()
        path = f"{drive_letter}:\\" if not drive_letter.endswith("\\") else drive_letter
        return self._run_scan("USB Scan", [path])

    def custom_scan(self, paths: List[str]) -> ScanResult:
        self._reset()
        return self._run_scan("Custom Scan", paths)

    def scan_single_file(self, file_path: str) -> ThreatResult:
        """Scan a single file and return the result immediately."""
        return self.analyzer.analyze_file(file_path)

    # ──────────────────────────────────────────
    # Internal scan runner
    # ──────────────────────────────────────────

    def _run_scan(self, scan_type: str, paths: List[str]) -> ScanResult:
        logger.info(f"Starting {scan_type} on paths: {paths}")
        scan_id = db_manager.start_scan_record(scan_type)
        start_time = time.time()

        progress = ScanProgress(scan_type=scan_type, is_running=True)
        threat_results: List[ThreatResult] = []
        files_scanned = 0
        threats_found = 0

        try:
            for file_path in iter_files(paths, cancel_event=self._cancel_event):
                if self._cancel_event.is_set():
                    logger.info("Scan cancelled by user.")
                    break

                # Skip oversized files
                try:
                    if os.path.getsize(file_path) > MAX_FILE_SIZE_BYTES:
                        continue
                except OSError:
                    continue

                progress.current_file = file_path
                progress.files_scanned = files_scanned
                progress.elapsed_seconds = time.time() - start_time

                if self.on_progress:
                    self.on_progress(progress)

                result = self.analyzer.analyze_file(file_path)
                files_scanned += 1

                if result.threat_level != ThreatLevel.SAFE:
                    threats_found += 1
                    threat_results.append(result)
                    db_manager.insert_scan_log(
                        scan_type=scan_type,
                        file_path=file_path,
                        threat_name=result.threat_name,
                        threat_level=result.threat_level.value,
                        threat_score=result.threat_score,
                        action_taken="Flagged",
                        detection_method="Heuristic+AI",
                        details=result.details,
                    )
                    if self.on_threat_found:
                        self.on_threat_found(result)
                    logger.warning(
                        f"[{result.threat_level.value}] {file_path} — score={result.threat_score}"
                    )
        except Exception as e:
            logger.error(f"Scan error: {e}", exc_info=True)

        elapsed = time.time() - start_time
        db_manager.finish_scan_record(scan_id, files_scanned, threats_found)

        scan_result = ScanResult(
            scan_type=scan_type,
            files_scanned=files_scanned,
            threats_found=threats_found,
            threat_results=threat_results,
            duration_seconds=elapsed,
            scan_id=scan_id,
        )
        progress.is_running = False
        progress.is_complete = True
        progress.files_scanned = files_scanned

        if self.on_complete:
            self.on_complete(scan_result)

        logger.info(
            f"{scan_type} complete — {files_scanned} files, {threats_found} threats, {elapsed:.1f}s"
        )
        return scan_result
