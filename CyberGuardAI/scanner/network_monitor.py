"""
Network Monitor - Detects suspicious network connections and activity.
"""

import logging
import time
from typing import Callable, Dict, List, Optional, Set
from threading import Thread, Event
from dataclasses import dataclass

import psutil  # type: ignore

from database import db_manager

logger = logging.getLogger(__name__)

SCAN_INTERVAL = 8.0

# Ports commonly associated with C2, RATs, or malicious activity
SUSPICIOUS_PORTS: Set[int] = {
    4444, 4445, 5555, 1337, 31337, 8888, 9001, 9002,
    6667, 6668, 6669,  # IRC
    1080,               # SOCKS proxy
    3128, 8080,         # proxy
}

# Known malicious IP ranges (example — would expand with threat intel)
SUSPICIOUS_IP_PREFIXES = ["185.220.", "194.165.", "45.142.", "93.184."]


@dataclass
class NetworkAlert:
    pid: int
    process_name: str
    local_address: str
    remote_address: str
    remote_port: int
    alert_type: str
    details: str


class NetworkMonitor:
    """Monitors active network connections for suspicious activity."""

    def __init__(self) -> None:
        self._stop_event = Event()
        self._thread: Optional[Thread] = None
        self._is_running = False
        self._seen_connections: Set[str] = set()
        self.on_alert: Optional[Callable[[NetworkAlert], None]] = None
        logger.info("NetworkMonitor initialized.")

    @property
    def is_running(self) -> bool:
        return self._is_running

    def start(self) -> None:
        if self._is_running:
            return
        self._stop_event.clear()
        self._thread = Thread(target=self._monitor_loop, daemon=True, name="NetworkMonitor")
        self._thread.start()
        self._is_running = True
        logger.info("Network monitor started.")

    def stop(self) -> None:
        if not self._is_running:
            return
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=5)
        self._is_running = False
        logger.info("Network monitor stopped.")

    def get_connections_snapshot(self) -> List[Dict]:
        """Return current active connections for the dashboard."""
        result = []
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status == "ESTABLISHED" and conn.raddr:
                    proc_name = "Unknown"
                    try:
                        proc_name = psutil.Process(conn.pid).name() if conn.pid else "Unknown"
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
                    result.append({
                        "pid": conn.pid,
                        "process": proc_name,
                        "local": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "",
                        "remote": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "",
                        "status": conn.status,
                        "suspicious": conn.raddr.port in SUSPICIOUS_PORTS if conn.raddr else False,
                    })
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass
        return result

    def _monitor_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._scan_connections()
            except Exception as e:
                logger.error(f"Network monitor error: {e}", exc_info=True)
            self._stop_event.wait(SCAN_INTERVAL)

    def _scan_connections(self) -> None:
        try:
            connections = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            return

        for conn in connections:
            if conn.status != "ESTABLISHED" or not conn.raddr:
                continue

            remote_ip = conn.raddr.ip
            remote_port = conn.raddr.port
            conn_key = f"{conn.pid}:{remote_ip}:{remote_port}"

            if conn_key in self._seen_connections:
                continue

            alert_type = ""
            details = ""

            if remote_port in SUSPICIOUS_PORTS:
                alert_type = "Suspicious Port"
                details = f"Connection to suspicious port {remote_port} ({remote_ip})"

            if not alert_type:
                for prefix in SUSPICIOUS_IP_PREFIXES:
                    if remote_ip.startswith(prefix):
                        alert_type = "Suspicious IP"
                        details = f"Connection to suspicious IP: {remote_ip}:{remote_port}"
                        break

            if alert_type:
                self._seen_connections.add(conn_key)
                proc_name = "Unknown"
                try:
                    if conn.pid:
                        proc_name = psutil.Process(conn.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

                local = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else ""
                alert = NetworkAlert(
                    pid=conn.pid or 0,
                    process_name=proc_name,
                    local_address=local,
                    remote_address=remote_ip,
                    remote_port=remote_port,
                    alert_type=alert_type,
                    details=details,
                )
                self._handle_alert(alert)

    def _handle_alert(self, alert: NetworkAlert) -> None:
        logger.warning(f"Network alert: {alert.details}")
        db_manager.insert_network_alert(
            pid=alert.pid,
            process_name=alert.process_name,
            local_address=alert.local_address,
            remote_address=alert.remote_address,
            remote_port=alert.remote_port,
            alert_type=alert.alert_type,
            details=alert.details,
        )
        if self.on_alert:
            self.on_alert(alert)
