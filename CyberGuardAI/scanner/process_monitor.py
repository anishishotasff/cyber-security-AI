"""
Process Monitor - Monitors running processes for suspicious behavior.
Detects ransomware-like patterns, injection attempts, and abnormal resource usage.
"""

import os
import logging
import time
from typing import Callable, Dict, List, Optional, Set, Tuple
from threading import Thread, Event
from dataclasses import dataclass

import psutil  # type: ignore

from ai_engine.threat_analyzer import ProcessThreatAnalyzer, ThreatLevel
from database import db_manager

logger = logging.getLogger(__name__)

SCAN_INTERVAL_SECONDS = 5.0
HIGH_CPU_THRESHOLD = 85.0
HIGH_MEMORY_MB = 400.0
MAX_CONNECTIONS = 30

# Known legitimate high-CPU processes to skip alerting
WHITELIST_PROCESSES = {
    "system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
    "lsass.exe", "svchost.exe", "dwm.exe", "explorer.exe",
    "searchindexer.exe", "msiexec.exe", "trustedinstaller.exe",
    "antimalware service executable", "msmpeng.exe",
}


@dataclass
class ProcessAlert:
    pid: int
    name: str
    exe_path: str
    threat_score: int
    reasons: List[str]
    cpu_percent: float
    memory_mb: float
    connections: int

    @property
    def threat_level(self) -> ThreatLevel:
        return ThreatLevel.from_score(self.threat_score)


class ProcessMonitor:
    """
    Periodically scans running processes and raises alerts
    for suspicious behavior patterns.
    """

    def __init__(self) -> None:
        self._analyzer = ProcessThreatAnalyzer()
        self._stop_event = Event()
        self._thread: Optional[Thread] = None
        self._is_running = False
        self._alerted_pids: Set[int] = set()   # avoid repeat alerts
        self._process_history: Dict[int, List[float]] = {}  # pid → cpu history

        self.on_alert: Optional[Callable[[ProcessAlert], None]] = None
        logger.info("ProcessMonitor initialized.")

    @property
    def is_running(self) -> bool:
        return self._is_running

    def start(self) -> None:
        if self._is_running:
            return
        self._stop_event.clear()
        self._thread = Thread(target=self._monitor_loop, daemon=True, name="ProcessMonitor")
        self._thread.start()
        self._is_running = True
        logger.info("Process monitor started.")

    def stop(self) -> None:
        if not self._is_running:
            return
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=10)
        self._is_running = False
        logger.info("Process monitor stopped.")

    def get_snapshot(self) -> List[Dict]:
        """Return a snapshot of current processes for the dashboard."""
        processes = []
        for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info", "status"]):
            try:
                info = proc.info
                mem_mb = (info["memory_info"].rss / 1_048_576) if info.get("memory_info") else 0
                processes.append({
                    "pid": info["pid"],
                    "name": info["name"] or "Unknown",
                    "cpu_percent": info.get("cpu_percent", 0.0),
                    "memory_mb": round(mem_mb, 1),
                    "status": info.get("status", "unknown"),
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return sorted(processes, key=lambda x: x["cpu_percent"], reverse=True)[:50]

    # ──────────────────────────────────────────
    # Internal loop
    # ──────────────────────────────────────────

    def _monitor_loop(self) -> None:
        # First pass: prime cpu_percent (always returns 0.0 on first call)
        for proc in psutil.process_iter(["pid", "cpu_percent"]):
            pass
        time.sleep(1)

        while not self._stop_event.is_set():
            try:
                self._scan_processes()
            except Exception as e:
                logger.error(f"Process monitor error: {e}", exc_info=True)
            self._stop_event.wait(SCAN_INTERVAL_SECONDS)

    def _scan_processes(self) -> None:
        active_pids: Set[int] = set()

        for proc in psutil.process_iter([
            "pid", "name", "exe", "cpu_percent",
            "memory_info", "status"
        ]):
            try:
                info = proc.info
                pid: int = info["pid"]
                name: str = (info["name"] or "unknown").lower()
                exe: str = info.get("exe") or ""
                cpu: float = info.get("cpu_percent") or 0.0
                mem_bytes = info.get("memory_info")
                mem_mb = (mem_bytes.rss / 1_048_576) if mem_bytes else 0.0
                try:
                    conns = len(proc.net_connections())
                except (psutil.AccessDenied, psutil.NoSuchProcess, AttributeError):
                    conns = 0

                active_pids.add(pid)

                if name in WHITELIST_PROCESSES:
                    continue

                score, reasons = self._analyzer.analyze_process(
                    pid, name, exe, cpu, mem_mb, conns
                )

                if score >= 40 and pid not in self._alerted_pids:
                    self._alerted_pids.add(pid)
                    alert = ProcessAlert(
                        pid=pid, name=name, exe_path=exe,
                        threat_score=score, reasons=reasons,
                        cpu_percent=cpu, memory_mb=mem_mb, connections=conns,
                    )
                    self._handle_alert(alert)

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # Clean up alerts for dead processes
        self._alerted_pids &= active_pids

    def _handle_alert(self, alert: ProcessAlert) -> None:
        logger.warning(
            f"Process alert [{alert.threat_level.value}]: "
            f"PID={alert.pid} {alert.name} score={alert.threat_score}"
        )
        db_manager.insert_process_alert(
            pid=alert.pid,
            process_name=alert.name,
            process_path=alert.exe_path,
            alert_type=alert.threat_level.value,
            threat_score=alert.threat_score,
            details="; ".join(alert.reasons),
        )
        if self.on_alert:
            self.on_alert(alert)
