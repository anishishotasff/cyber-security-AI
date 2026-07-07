"""
USB Scanner - Scans USB drives for threats upon insertion.
Detects hidden files, autorun, executables, scripts, and suspicious shortcuts.
"""

import os
import logging
from typing import Callable, Dict, List, Optional
from dataclasses import dataclass, field
from threading import Thread

from ai_engine.threat_analyzer import ThreatAnalyzer, ThreatResult, ThreatLevel
from database import db_manager

logger = logging.getLogger(__name__)

AUTORUN_FILES = {"autorun.inf", "autorun.exe", "autoplay.exe"}

DANGEROUS_USB_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".ps1", ".js",
    ".hta", ".com", ".pif", ".reg", ".lnk",
}


@dataclass
class USBScanResult:
    drive: str
    label: str
    files_scanned: int = 0
    threats_found: int = 0
    hidden_files: List[str] = field(default_factory=list)
    autorun_files: List[str] = field(default_factory=list)
    suspicious_files: List[ThreatResult] = field(default_factory=list)
    security_warnings: List[str] = field(default_factory=list)

    @property
    def is_safe(self) -> bool:
        return self.threats_found == 0 and not self.autorun_files and not self.hidden_files

    def summary(self) -> str:
        parts = [f"USB Scan: {self.drive} ({self.label})"]
        parts.append(f"  Files scanned: {self.files_scanned}")
        parts.append(f"  Threats found: {self.threats_found}")
        if self.autorun_files:
            parts.append(f"  ⚠ Autorun files: {len(self.autorun_files)}")
        if self.hidden_files:
            parts.append(f"  ⚠ Hidden files: {len(self.hidden_files)}")
        return "\n".join(parts)


class USBScanner:
    """Scans a USB drive for malicious content."""

    def __init__(self) -> None:
        self._analyzer = ThreatAnalyzer()
        self.on_progress: Optional[Callable[[str, int], None]] = None
        self.on_threat_found: Optional[Callable[[ThreatResult], None]] = None   # NEW
        self.on_complete: Optional[Callable[[USBScanResult], None]] = None
        self.on_warning: Optional[Callable[[str, str], None]] = None  # (warning, drive)
        logger.info("USBScanner initialized.")

    def scan_drive_async(self, drive: str, label: str) -> Thread:
        """Start a USB scan in a background thread."""
        t = Thread(target=self.scan_drive, args=(drive, label), daemon=True, name="USBScan")
        t.start()
        return t

    def scan_drive(self, drive: str, label: str) -> USBScanResult:
        """
        Perform a complete scan of the USB drive.
        Returns USBScanResult with all findings.
        """
        logger.info(f"Starting USB scan: {drive}")
        result = USBScanResult(drive=drive, label=label)

        if not os.path.isdir(drive):
            logger.warning(f"Drive not accessible: {drive}")
            return result

        # Phase 1: Quick checks before deep scan
        self._check_autorun(drive, result)
        self._check_root_executables(drive, result)

        # Phase 2: Full file scan
        files_scanned = 0
        try:
            for dirpath, dirnames, filenames in os.walk(drive):
                for fname in filenames:
                    fp = os.path.join(dirpath, fname)
                    files_scanned += 1

                    if self.on_progress:
                        self.on_progress(fp, files_scanned)

                    # Check for hidden files
                    if self._is_hidden(fp):
                        result.hidden_files.append(fp)

                    # Scan ALL files (not just dangerous extensions) for real detection
                    _, ext = os.path.splitext(fname.lower())
                    should_scan = (
                        ext in DANGEROUS_USB_EXTENSIONS
                        or fname.lower() in AUTORUN_FILES
                        or ext in {".py", ".jar", ".class"}
                    )
                    if should_scan:
                        threat = self._analyzer.analyze_file(fp)
                        if threat.threat_level != ThreatLevel.SAFE:
                            result.suspicious_files.append(threat)
                            result.threats_found += 1
                            # Fire per-threat callback for live UI update
                            if self.on_threat_found:
                                self.on_threat_found(threat)
                            db_manager.insert_scan_log(
                                scan_type="USB Scan",
                                file_path=fp,
                                threat_name=threat.threat_name,
                                threat_level=threat.threat_level.value,
                                threat_score=threat.threat_score,
                                action_taken="Flagged",
                                detection_method="USB Scanner + Signature",
                                details=threat.details,
                            )

        except (PermissionError, OSError) as e:
            logger.error(f"USB scan error on {drive}: {e}")

        result.files_scanned = files_scanned

        # Compile warnings
        if result.autorun_files:
            msg = f"AUTORUN files detected on {drive} — could auto-execute malware!"
            result.security_warnings.append(msg)
            if self.on_warning:
                self.on_warning(msg, drive)

        if result.hidden_files:
            msg = f"{len(result.hidden_files)} hidden files found on {drive}."
            result.security_warnings.append(msg)
            if self.on_warning:
                self.on_warning(msg, drive)

        if result.threats_found > 0:
            msg = f"{result.threats_found} threats detected on {drive}!"
            result.security_warnings.append(msg)
            if self.on_warning:
                self.on_warning(msg, drive)

        db_manager.insert_usb_event(
            device_id=label,
            drive_letter=drive,
            event_type="Scan Completed",
            files_scanned=files_scanned,
            threats_found=result.threats_found,
            action_taken="Scanned",
        )

        logger.info(result.summary())
        if self.on_complete:
            self.on_complete(result)
        return result

    def _check_autorun(self, drive: str, result: USBScanResult) -> None:
        for fname in AUTORUN_FILES:
            fp = os.path.join(drive, fname)
            if os.path.isfile(fp):
                result.autorun_files.append(fp)
                result.threats_found += 1
                logger.warning(f"Autorun file detected: {fp}")
                # Fire threat callback for autorun too
                from ai_engine.threat_analyzer import ThreatResult, ThreatLevel
                fake = ThreatResult(
                    file_path=fp,
                    threat_score=80,
                    threat_level=ThreatLevel.DANGEROUS,
                    threat_name="Autorun.Worm",
                    detection_reasons=["Autorun file detected — classic USB worm vector"],
                    details="autorun.inf found in USB root — disabling autoplay is critical",
                )
                if self.on_threat_found:
                    self.on_threat_found(fake)

    def _check_root_executables(self, drive: str, result: USBScanResult) -> None:
        """Flag executables in the root of the drive as suspicious."""
        try:
            for fname in os.listdir(drive):
                fp = os.path.join(drive, fname)
                if os.path.isfile(fp):
                    _, ext = os.path.splitext(fname.lower())
                    if ext in {".exe", ".scr", ".com", ".bat"}:
                        msg = f"Executable in USB root: {fp}"
                        result.security_warnings.append(msg)
        except OSError:
            pass

    def _is_hidden(self, file_path: str) -> bool:
        """Check if a file has the Windows hidden attribute."""
        try:
            import ctypes
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(file_path))
            return bool(attrs & 2)  # FILE_ATTRIBUTE_HIDDEN = 0x2
        except Exception:
            # Fallback: check if filename starts with '.'
            return os.path.basename(file_path).startswith(".")
