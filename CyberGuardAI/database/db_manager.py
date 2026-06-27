"""
Database Manager - SQLite database for CyberGuard AI
Handles all persistent storage: logs, quarantine, scan history, settings.
"""

import sqlite3
import logging
import os
from datetime import datetime
from typing import Optional, List, Dict, Any
from contextlib import contextmanager

logger = logging.getLogger(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cyberguard.db")


@contextmanager
def get_connection():
    """Thread-safe database connection context manager."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception as e:
        conn.rollback()
        logger.error(f"Database error: {e}")
        raise
    finally:
        conn.close()


def initialize_database() -> None:
    """Create all tables if they don't exist."""
    with get_connection() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                file_path TEXT,
                threat_name TEXT,
                threat_level TEXT,
                threat_score INTEGER DEFAULT 0,
                action_taken TEXT,
                detection_method TEXT,
                details TEXT
            );

            CREATE TABLE IF NOT EXISTS quarantine (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                file_name TEXT NOT NULL,
                threat_name TEXT,
                threat_level TEXT NOT NULL,
                threat_score INTEGER DEFAULT 0,
                detection_reason TEXT,
                date_quarantined TEXT NOT NULL,
                file_size INTEGER DEFAULT 0,
                file_hash TEXT,
                status TEXT DEFAULT 'quarantined'
            );

            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                start_time TEXT NOT NULL,
                end_time TEXT,
                files_scanned INTEGER DEFAULT 0,
                threats_found INTEGER DEFAULT 0,
                status TEXT DEFAULT 'running'
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS usb_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                device_id TEXT,
                drive_letter TEXT,
                event_type TEXT NOT NULL,
                files_scanned INTEGER DEFAULT 0,
                threats_found INTEGER DEFAULT 0,
                action_taken TEXT
            );

            CREATE TABLE IF NOT EXISTS process_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                pid INTEGER,
                process_name TEXT,
                process_path TEXT,
                alert_type TEXT,
                threat_score INTEGER DEFAULT 0,
                details TEXT,
                action_taken TEXT
            );

            CREATE TABLE IF NOT EXISTS network_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                pid INTEGER,
                process_name TEXT,
                local_address TEXT,
                remote_address TEXT,
                remote_port INTEGER,
                alert_type TEXT,
                details TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_scan_logs_timestamp ON scan_logs(timestamp);
            CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine(status);
            CREATE INDEX IF NOT EXISTS idx_scan_history_type ON scan_history(scan_type);
        """)
    logger.info("Database initialized successfully.")


# ──────────────────────────────────────────────
# Scan Logs
# ──────────────────────────────────────────────

def insert_scan_log(scan_type: str, file_path: str = "", threat_name: str = "",
                    threat_level: str = "Safe", threat_score: int = 0,
                    action_taken: str = "", detection_method: str = "",
                    details: str = "") -> int:
    with get_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO scan_logs
               (timestamp, scan_type, file_path, threat_name, threat_level,
                threat_score, action_taken, detection_method, details)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (datetime.now().isoformat(), scan_type, file_path, threat_name,
             threat_level, threat_score, action_taken, detection_method, details)
        )
        return cursor.lastrowid


def get_recent_logs(limit: int = 100) -> List[Dict]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM scan_logs ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]


def get_threat_count() -> int:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM scan_logs WHERE threat_level != 'Safe'"
        ).fetchone()
        return row[0] if row else 0


# ──────────────────────────────────────────────
# Quarantine
# ──────────────────────────────────────────────

def insert_quarantine_entry(original_path: str, quarantine_path: str,
                            file_name: str, threat_name: str, threat_level: str,
                            threat_score: int, detection_reason: str,
                            file_size: int = 0, file_hash: str = "") -> int:
    with get_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO quarantine
               (original_path, quarantine_path, file_name, threat_name,
                threat_level, threat_score, detection_reason,
                date_quarantined, file_size, file_hash, status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'quarantined')""",
            (original_path, quarantine_path, file_name, threat_name,
             threat_level, threat_score, detection_reason,
             datetime.now().isoformat(), file_size, file_hash)
        )
        return cursor.lastrowid


def get_quarantine_items(status: str = "quarantined") -> List[Dict]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM quarantine WHERE status = ? ORDER BY date_quarantined DESC",
            (status,)
        ).fetchall()
        return [dict(row) for row in rows]


def update_quarantine_status(item_id: int, status: str) -> None:
    with get_connection() as conn:
        conn.execute(
            "UPDATE quarantine SET status = ? WHERE id = ?", (status, item_id)
        )


# ──────────────────────────────────────────────
# Scan History
# ──────────────────────────────────────────────

def start_scan_record(scan_type: str) -> int:
    with get_connection() as conn:
        cursor = conn.execute(
            "INSERT INTO scan_history (scan_type, start_time, status) VALUES (?, ?, 'running')",
            (scan_type, datetime.now().isoformat())
        )
        return cursor.lastrowid


def finish_scan_record(record_id: int, files_scanned: int, threats_found: int) -> None:
    with get_connection() as conn:
        conn.execute(
            """UPDATE scan_history
               SET end_time = ?, files_scanned = ?, threats_found = ?, status = 'completed'
               WHERE id = ?""",
            (datetime.now().isoformat(), files_scanned, threats_found, record_id)
        )


def get_last_scan_time() -> Optional[str]:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT end_time FROM scan_history WHERE status = 'completed' ORDER BY end_time DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else None


# ──────────────────────────────────────────────
# Settings
# ──────────────────────────────────────────────

def get_setting(key: str, default: str = "") -> str:
    with get_connection() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row[0] if row else default


def set_setting(key: str, value: str) -> None:
    with get_connection() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
            (key, value, datetime.now().isoformat())
        )


# ──────────────────────────────────────────────
# USB Events
# ──────────────────────────────────────────────

def insert_usb_event(device_id: str, drive_letter: str, event_type: str,
                     files_scanned: int = 0, threats_found: int = 0,
                     action_taken: str = "") -> None:
    with get_connection() as conn:
        conn.execute(
            """INSERT INTO usb_events
               (timestamp, device_id, drive_letter, event_type,
                files_scanned, threats_found, action_taken)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (datetime.now().isoformat(), device_id, drive_letter, event_type,
             files_scanned, threats_found, action_taken)
        )


# ──────────────────────────────────────────────
# Process & Network Alerts
# ──────────────────────────────────────────────

def insert_process_alert(pid: int, process_name: str, process_path: str,
                         alert_type: str, threat_score: int, details: str,
                         action_taken: str = "") -> None:
    with get_connection() as conn:
        conn.execute(
            """INSERT INTO process_alerts
               (timestamp, pid, process_name, process_path, alert_type,
                threat_score, details, action_taken)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (datetime.now().isoformat(), pid, process_name, process_path,
             alert_type, threat_score, details, action_taken)
        )


def insert_network_alert(pid: int, process_name: str, local_address: str,
                         remote_address: str, remote_port: int,
                         alert_type: str, details: str) -> None:
    with get_connection() as conn:
        conn.execute(
            """INSERT INTO network_alerts
               (timestamp, pid, process_name, local_address, remote_address,
                remote_port, alert_type, details)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (datetime.now().isoformat(), pid, process_name, local_address,
             remote_address, remote_port, alert_type, details)
        )
