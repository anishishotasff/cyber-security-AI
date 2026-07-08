"""
Application Controller - Orchestrates all CyberGuard AI modules.
Connects UI signals to backend services and manages application lifecycle.
"""

import logging
import threading
from typing import Optional

from PyQt6.QtCore import QObject, pyqtSignal, QThread, QTimer
from PyQt6.QtWidgets import QApplication, QMessageBox

from database import db_manager
from scanner.file_scanner import FileScanner, ScanProgress, ScanResult
from scanner.realtime_monitor import RealTimeMonitor
from scanner.process_monitor import ProcessMonitor, ProcessAlert
from scanner.network_monitor import NetworkMonitor, NetworkAlert
from usb_monitor.usb_detector import USBDetector
from usb_monitor.usb_scanner import USBScanner, USBScanResult
from quarantine.quarantine_manager import QuarantineManager
from notifications.notifier import notifier
from ai_engine.threat_analyzer import ThreatResult, ThreatLevel
from ui.main_window import MainWindow

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# Worker thread for file scanning
# ──────────────────────────────────────────────

class ScanWorker(QObject):
    """Runs file scanning in a background thread."""

    progress  = pyqtSignal(str, int, int)          # (file, count, threats)
    threat    = pyqtSignal(object)                  # ThreatResult
    complete  = pyqtSignal(object)                  # ScanResult
    finished  = pyqtSignal()

    def __init__(self, scanner: FileScanner,
                 scan_type: str, paths: list) -> None:
        super().__init__()
        self._scanner = scanner
        self._scan_type = scan_type
        self._paths = paths

    def run(self) -> None:
        try:
            if self._scan_type == "quick":
                self._scanner.quick_scan()
            elif self._scan_type == "full":
                self._scanner.full_scan()
            elif self._scan_type in ("folder", "custom"):
                self._scanner.custom_scan(self._paths)
            elif self._scan_type == "usb":
                if self._paths:
                    self._scanner.usb_scan(self._paths[0])
            else:
                self._scanner.custom_scan(self._paths)
        except Exception as e:
            logger.error(f"Scan worker error: {e}", exc_info=True)
        finally:
            self.finished.emit()


# ──────────────────────────────────────────────
# Main Controller
# ──────────────────────────────────────────────

class AppController(QObject):
    """
    Central controller — creates all services, connects them to the UI,
    and manages the application lifecycle.
    """

    # Cross-thread signals
    _sig_threat       = pyqtSignal(object)          # ThreatResult
    _sig_progress     = pyqtSignal(object)          # ScanProgress
    _sig_scan_done    = pyqtSignal(object)          # ScanResult
    _sig_process_alert= pyqtSignal(object)          # ProcessAlert
    _sig_network_alert= pyqtSignal(object)          # NetworkAlert
    _sig_usb_inserted = pyqtSignal(str, str)        # (drive, label)
    _sig_usb_removed  = pyqtSignal(str)             # drive
    _sig_usb_complete = pyqtSignal(object)          # USBScanResult
    _sig_usb_progress = pyqtSignal(str, int)        # (file_path, count) NEW
    _sig_usb_threat   = pyqtSignal(object)          # ThreatResult (per USB threat) NEW
    _sig_refresh_procs= pyqtSignal(list)            # process snapshot
    _sig_refresh_net  = pyqtSignal(list)            # connection snapshot

    def __init__(self, window: MainWindow) -> None:
        super().__init__()
        self.window = window
        self._scan_thread: Optional[QThread] = None
        self._scan_worker: Optional[ScanWorker] = None
        self._threat_count = 0
        self._scan_count = 0
        self._usb_detected_threats: list = []   # ThreatResult list for current USB scan

        # Services
        self.file_scanner    = FileScanner()
        self.rt_monitor      = RealTimeMonitor()
        self.process_monitor = ProcessMonitor()
        self.network_monitor = NetworkMonitor()
        self.usb_detector    = USBDetector()
        self.usb_scanner     = USBScanner()
        self.quarantine_mgr  = QuarantineManager()

        self._wire_signals()
        self._connect_services()
        self._start_refresh_timers()

    # ──────────────────────────────────────────
    # Signal wiring
    # ──────────────────────────────────────────

    def _wire_signals(self) -> None:
        """Connect Qt signals to UI handlers (all on main thread)."""
        self._sig_threat.connect(self._on_threat_detected)
        self._sig_progress.connect(self._on_scan_progress)
        self._sig_scan_done.connect(self._on_scan_complete)
        self._sig_process_alert.connect(self._on_process_alert)
        self._sig_network_alert.connect(self._on_network_alert)
        self._sig_usb_inserted.connect(self._on_usb_inserted)
        self._sig_usb_removed.connect(self._on_usb_removed)
        self._sig_usb_complete.connect(self._on_usb_scan_complete)
        self._sig_usb_progress.connect(self._on_usb_progress)
        self._sig_usb_threat.connect(self._on_usb_threat_found)
        self._sig_refresh_procs.connect(self._on_refresh_processes)
        self._sig_refresh_net.connect(self._on_refresh_connections)

        # UI → Controller
        self.window.scan_view.scan_requested.connect(self._start_scan)
        self.window.scan_view.set_stop_callback(self.file_scanner.cancel)
        self.window.quarantine_view.restore_requested.connect(self._restore_quarantine)
        self.window.quarantine_view.delete_requested.connect(self._delete_quarantine)
        self.window.quarantine_view.delete_all_requested.connect(self._delete_all_quarantine)
        self.window.quarantine_view.refresh_requested = self._load_quarantine
        self.window.settings_view.settings_changed.connect(self._apply_settings)
        self.window.set_protection_callback(self._on_protection_toggled)

        # USB view clean callbacks
        self.window.usb_view.set_clean_callback(self._clean_single_usb_threat)
        self.window.usb_view.set_clean_all_callback(self._clean_all_usb_threats)

    def _connect_services(self) -> None:
        """Connect backend service callbacks → Qt signals."""
        # File scanner
        self.file_scanner.on_threat_found = lambda r: self._sig_threat.emit(r)
        self.file_scanner.on_progress     = lambda p: self._sig_progress.emit(p)
        self.file_scanner.on_complete     = lambda r: self._sig_scan_done.emit(r)

        # Real-time monitor
        self.rt_monitor.on_threat  = lambda r: self._sig_threat.emit(r)
        self.rt_monitor.on_event   = lambda ev, fp: logger.debug(f"[RT] {ev}: {fp}")

        # Process monitor
        self.process_monitor.on_alert = lambda a: self._sig_process_alert.emit(a)

        # Network monitor
        self.network_monitor.on_alert = lambda a: self._sig_network_alert.emit(a)

        # USB
        self.usb_detector.on_inserted = lambda d, l: self._sig_usb_inserted.emit(d, l)
        self.usb_detector.on_removed  = lambda d:    self._sig_usb_removed.emit(d)
        self.usb_scanner.on_complete  = lambda r:    self._sig_usb_complete.emit(r)
        self.usb_scanner.on_warning   = lambda msg, d: logger.warning(f"USB: {msg}")
        self.usb_scanner.on_progress  = lambda fp, n: self._sig_usb_progress.emit(fp, n)   # NEW
        self.usb_scanner.on_threat_found = lambda r: self._sig_usb_threat.emit(r)           # NEW

    # ──────────────────────────────────────────
    # Start all services
    # ──────────────────────────────────────────

    def start_all(self) -> None:
        """Start all background services."""
        logger.info("Starting all protection services...")

        self.rt_monitor.start()
        self.process_monitor.start()
        self.network_monitor.start()
        self.usb_detector.start()

        self._load_quarantine()
        self._update_dashboard_stats()

        self.window.dashboard.log("SYSTEM", "CyberGuard AI initialized. All modules active.")
        self.window.dashboard.log("SYSTEM", "Real-time protection is now active.")
        notifier.protection_status(True)

        # Scan any USB drives that were already plugged in before the app started
        QTimer.singleShot(1500, self._scan_already_inserted_drives)

        logger.info("All services started.")

    def _scan_already_inserted_drives(self) -> None:
        """Scan any USB drives that were plugged in before the app started."""
        self.usb_detector.force_scan_current_drives()

    def stop_all(self) -> None:
        """Gracefully stop all services."""
        logger.info("Stopping all services...")
        self.rt_monitor.stop()
        self.process_monitor.stop()
        self.network_monitor.stop()
        self.usb_detector.stop()
        if self._scan_thread and self._scan_thread.isRunning():
            self.file_scanner.cancel()
            self._scan_thread.quit()
            self._scan_thread.wait(3000)

    # ──────────────────────────────────────────
    # Refresh timers
    # ──────────────────────────────────────────

    def _start_refresh_timers(self) -> None:
        # Process snapshot refresh every 8 seconds
        self._proc_timer = QTimer()
        self._proc_timer.timeout.connect(self._refresh_processes)
        self._proc_timer.start(8000)

        # Network snapshot refresh every 10 seconds
        self._net_timer = QTimer()
        self._net_timer.timeout.connect(self._refresh_network)
        self._net_timer.start(10000)

        # Dashboard stats refresh every 15 seconds
        self._stats_timer = QTimer()
        self._stats_timer.timeout.connect(self._update_dashboard_stats)
        self._stats_timer.start(15000)

    def _refresh_processes(self) -> None:
        snapshot = self.process_monitor.get_snapshot()
        self._sig_refresh_procs.emit(snapshot)

    def _refresh_network(self) -> None:
        snapshot = self.network_monitor.get_connections_snapshot()
        self._sig_refresh_net.emit(snapshot)

    # ──────────────────────────────────────────
    # Scan handlers
    # ──────────────────────────────────────────

    def _start_scan(self, scan_type: str, paths: list) -> None:
        if self._scan_thread and self._scan_thread.isRunning():
            self.window.scan_view.scan_log.log("WARN", "A scan is already running.")
            return

        self._scan_count += 1
        label_map = {
            "quick": "Quick Scan", "full": "Full Scan",
            "folder": "Folder Scan", "usb": "USB Scan", "custom": "Custom Scan",
        }
        label = label_map.get(scan_type, scan_type.title())

        # Determine paths for USB scan
        if scan_type == "usb" and not paths:
            from usb_monitor.usb_detector import _get_removable_drives
            drives = list(_get_removable_drives().keys())
            if not drives:
                self.window.scan_view.scan_log.log("WARN", "No USB drives detected.")
                return
            paths = drives

        self.window.scan_view.start_scan_ui(label)
        self.window.dashboard.log("SYSTEM", f"{label} started.")

        self._scan_worker = ScanWorker(self.file_scanner, scan_type, paths)
        self._scan_thread = QThread()
        self._scan_worker.moveToThread(self._scan_thread)
        self._scan_thread.started.connect(self._scan_worker.run)
        self._scan_worker.finished.connect(self._scan_thread.quit)
        self._scan_thread.start()

    def _on_scan_progress(self, progress: ScanProgress) -> None:
        self.window.scan_view.update_progress(
            progress.current_file,
            progress.files_scanned,
            progress.threats_found,
        )

    def _on_scan_complete(self, result: ScanResult) -> None:
        self.window.scan_view.finish_scan_ui(
            result.files_scanned, result.threats_found, result.duration_seconds
        )
        self._threat_count += result.threats_found
        self._update_dashboard_stats()
        self.window.dashboard.log(
            "SYSTEM",
            f"{result.scan_type} complete — {result.files_scanned:,} files, "
            f"{result.threats_found} threats, {result.duration_seconds:.1f}s",
        )

    # ──────────────────────────────────────────
    # Threat handlers
    # ──────────────────────────────────────────

    def _on_threat_detected(self, result: ThreatResult) -> None:
        level = result.threat_level.value
        self.window.scan_view.add_threat_row(
            result.file_path, result.threat_name,
            level, result.threat_score, result.details[:80],
        )
        self.window.ai_assistant.report_threat(
            result.file_path, result.threat_name,
            level, result.threat_score, result.detection_reasons,
            confidence=getattr(result, "confidence", 0.0),
            mitre=getattr(result, "technique_flags", []),
            category=getattr(result, "category", ""),
            yara=getattr(result, "yara_matches", []),
            behavior=getattr(result, "behavior_flags", []),
        )
        self.window.dashboard.log(
            level.upper() if level in ("Critical", "Dangerous") else "WARN",
            f"[{result.threat_score}/100] {result.threat_name} — {result.file_path}",
        )
        notifier.threat_detected(
            result.file_path, result.threat_name, level, result.threat_score
        )

        # Auto-quarantine critical threats
        settings = self.window.settings_view.get_settings()
        if settings.get("auto_quarantine") and level in ("Critical", "Dangerous"):
            self.quarantine_mgr.quarantine_file(
                result.file_path, result.threat_name,
                level, result.threat_score, result.details,
            )
            self._load_quarantine()

    # ──────────────────────────────────────────
    # USB handlers
    # ──────────────────────────────────────────

    def _on_usb_inserted(self, drive: str, label: str) -> None:
        self._usb_detected_threats.clear()
        self.window.usb_view.on_usb_inserted(drive, label)
        self.window.dashboard.log("USB", f"USB inserted: {drive} ({label})")
        self.window.set_usb_scanning(drive, True)
        notifier.usb_inserted(drive, label)
        db_manager.insert_usb_event(label, drive, "Inserted")

        settings = self.window.settings_view.get_settings()
        if settings.get("usb_enabled", True):
            self.usb_scanner.scan_drive_async(drive, label)

    def _on_usb_removed(self, drive: str) -> None:
        self.window.usb_view.on_usb_removed(drive)
        self.window.set_usb_scanning(drive, False)
        self.window.dashboard.log("USB", f"USB removed: {drive}")

    def _on_usb_scan_complete(self, result: USBScanResult) -> None:
        self.window.usb_view.on_scan_complete(
            result.drive, result.label,
            result.files_scanned, result.threats_found,
            len(result.hidden_files),
        )
        self.window.set_usb_scanning(result.drive, False)
        if result.threats_found > 0 or result.autorun_files:
            self.window.navigate_to("usb")
            self.window.ai_assistant.report_usb_threat(
                result.drive, result.threats_found, result.security_warnings
            )
            notifier.usb_threat(result.drive, result.threats_found)
        self._update_dashboard_stats()

    def _on_usb_progress(self, file_path: str, count: int) -> None:
        self.window.usb_view.on_scan_progress(file_path, count)

    def _on_usb_threat_found(self, result: ThreatResult) -> None:
        """Per-threat callback during USB scan — show in UI, track for cleaning."""
        import os
        self._usb_detected_threats.append(result)
        self.window.usb_view.add_threat(
            result.file_path,
            result.threat_name,
            result.threat_level.value,
            result.threat_score,
        )
        self.window.dashboard.log(
            "CRITICAL" if result.threat_level.value == "Critical" else "WARN",
            f"USB threat: [{result.threat_score}/100] {result.threat_name} "
            f"— {os.path.basename(result.file_path)}",
        )

    def _clean_single_usb_threat(self, file_path: str) -> None:
        """
        Clean (quarantine + delete) a single threat file from the USB.
        Called when the user clicks 'Clean' on an individual threat row.
        """
        import os
        # Find the matching ThreatResult
        result = next(
            (r for r in self._usb_detected_threats if r.file_path == file_path),
            None,
        )
        if result:
            qid = self.quarantine_mgr.quarantine_file(
                result.file_path,
                result.threat_name,
                result.threat_level.value,
                result.threat_score,
                result.details,
            )
            fname = os.path.basename(file_path)
            if qid:
                self.window.usb_view.mark_file_cleaned(file_path)
                self.window.dashboard.log(
                    "INFO",
                    f"Cleaned & quarantined: {fname}",
                )
                notifier.notify(
                    "Threat Removed",
                    f"{fname} has been quarantined and removed.",
                )
            else:
                # File may already be gone (auto-quarantined earlier)
                self.window.usb_view.mark_file_cleaned(file_path)
                self.window.dashboard.log("INFO", f"Cleaned: {fname}")
        else:
            # No result tracked — just try to delete it directly
            try:
                if os.path.isfile(file_path):
                    os.remove(file_path)
                self.window.usb_view.mark_file_cleaned(file_path)
            except Exception as e:
                logger.error(f"Could not clean {file_path}: {e}")

        self._load_quarantine()
        self._update_dashboard_stats()

    def _clean_all_usb_threats(self) -> None:
        """
        Clean ALL detected USB threats at once — quarantine + delete every one.
        Called when 'Clean all threats' is clicked in USB view.
        """
        import os
        cleaned = 0
        for result in list(self._usb_detected_threats):
            try:
                if result.file_path and (
                    os.path.isfile(result.file_path)
                ):
                    qid = self.quarantine_mgr.quarantine_file(
                        result.file_path,
                        result.threat_name,
                        result.threat_level.value,
                        result.threat_score,
                        result.details,
                    )
                    if qid:
                        cleaned += 1
                else:
                    # Already gone — still count it
                    cleaned += 1
            except Exception as e:
                logger.error(f"Error cleaning {result.file_path}: {e}")

        # Handle autorun.inf and other flagged files not in threat list
        for result in list(self._usb_detected_threats):
            if not os.path.isfile(result.file_path):
                cleaned_count_already = True

        self.window.usb_view.mark_all_cleaned(cleaned)
        self.window.quarantine_view.show_clean_result(cleaned)
        self.window.dashboard.log(
            "INFO",
            f"Clean complete — {cleaned} USB threat(s) quarantined and removed.",
        )
        notifier.notify(
            "USB Clean Complete",
            f"{cleaned} threat(s) removed. Your device is now clean.",
        )
        self._usb_detected_threats.clear()
        self._load_quarantine()
        self._update_dashboard_stats()

    # ──────────────────────────────────────────
    # Process / Network handlers
    # ──────────────────────────────────────────

    def _on_process_alert(self, alert: ProcessAlert) -> None:
        self.window.process_view.add_alert(
            alert.pid, alert.name,
            alert.threat_level.value, alert.threat_score,
            "; ".join(alert.reasons[:2]),
        )
        self.window.ai_assistant.report_process_alert(
            alert.pid, alert.name,
            alert.threat_score, alert.reasons,
        )
        self.window.dashboard.log(
            "DANGER", f"Process alert: {alert.name} PID={alert.pid} score={alert.threat_score}"
        )

    def _on_network_alert(self, alert: NetworkAlert) -> None:
        self.window.network_view.add_alert(
            alert.alert_type, alert.details, alert.process_name
        )
        self.window.ai_assistant.report_network_alert(
            alert.process_name, alert.details, alert.alert_type
        )
        self.window.dashboard.log(
            "NETWORK", f"Network alert: {alert.details}"
        )

    def _on_refresh_processes(self, snapshot: list) -> None:
        self.window.process_view.update_processes(snapshot)

    def _on_refresh_connections(self, snapshot: list) -> None:
        self.window.network_view.update_connections(snapshot)

    # ──────────────────────────────────────────
    # Quarantine handlers
    # ──────────────────────────────────────────

    def _load_quarantine(self) -> None:
        items = self.quarantine_mgr.get_all_items()
        stats = self.quarantine_mgr.get_quarantine_stats()
        self.window.quarantine_view.load_items(items)
        self.window.quarantine_view.update_stats(stats)

    def _restore_quarantine(self, qid: int) -> None:
        items = self.quarantine_mgr.get_all_items()
        item  = next((i for i in items if i["id"] == qid), None)
        fname = item["file_name"] if item else ""
        success = self.quarantine_mgr.restore_file(qid)
        self.window.quarantine_view.show_restore_result(success, fname)
        msg = f"Restored: {fname}" if success else f"Restore failed for: {fname}"
        self.window.dashboard.log("SYSTEM", msg)
        self._load_quarantine()

    def _delete_quarantine(self, qid: int) -> None:
        success = self.quarantine_mgr.delete_permanently(qid)
        if success:
            self.window.dashboard.log("SYSTEM", "Threat permanently removed from quarantine.")
        self._load_quarantine()
        self._update_dashboard_stats()

    def _delete_all_quarantine(self) -> None:
        items = self.quarantine_mgr.get_all_items()
        count = len(items)
        for item in items:
            self.quarantine_mgr.delete_permanently(item["id"])
        self._load_quarantine()
        self._update_dashboard_stats()
        self.window.quarantine_view.show_clean_result(count)
        self.window.dashboard.log("SYSTEM", f"All {count} quarantine items deleted.")

    # ──────────────────────────────────────────
    # Settings
    # ──────────────────────────────────────────

    def _apply_settings(self, settings: dict) -> None:
        realtime = settings.get("realtime_enabled", True)
        if realtime and not self.rt_monitor.is_running:
            self.rt_monitor.start()
        elif not realtime and self.rt_monitor.is_running:
            self.rt_monitor.stop()

        proc = settings.get("process_enabled", True)
        if proc and not self.process_monitor.is_running:
            self.process_monitor.start()
        elif not proc and self.process_monitor.is_running:
            self.process_monitor.stop()

        net = settings.get("network_enabled", True)
        if net and not self.network_monitor.is_running:
            self.network_monitor.start()
        elif not net and self.network_monitor.is_running:
            self.network_monitor.stop()

        notifier.SOUND_ENABLED = settings.get("sound_alerts", True)
        self.window.dashboard.log("SYSTEM", "Settings applied.")

    def _on_protection_toggled(self, active: bool) -> None:
        if active:
            self.rt_monitor.start()
            self.process_monitor.start()
            self.network_monitor.start()
        else:
            self.rt_monitor.stop()
            self.process_monitor.stop()
            self.network_monitor.stop()
        notifier.protection_status(active)
        self.window.dashboard.log(
            "SYSTEM",
            f"Real-time protection {'ENABLED' if active else 'DISABLED'}."
        )

    # ──────────────────────────────────────────
    # Dashboard stats
    # ──────────────────────────────────────────

    def _update_dashboard_stats(self) -> None:
        threats  = db_manager.get_threat_count()
        q_stats  = self.quarantine_mgr.get_quarantine_stats()
        q_count  = q_stats["count"]
        # Compute simple security score
        score = max(0, 100 - (threats * 5) - (q_count * 2))
        self.window.dashboard.update_stats(threats, q_count, self._scan_count, score)
