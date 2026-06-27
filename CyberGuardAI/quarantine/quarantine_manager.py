"""
Quarantine Manager - Moves infected files to encrypted quarantine storage.
Uses symmetric encryption (Fernet) to isolate threats safely.
"""

import os
import logging
import shutil
import hashlib
from typing import Dict, List, Optional
from pathlib import Path
from datetime import datetime

from database import db_manager

logger = logging.getLogger(__name__)

QUARANTINE_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "quarantine_vault"
)
KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".quarantine.key")


def _get_or_create_key() -> bytes:
    """Load or generate the Fernet encryption key."""
    try:
        from cryptography.fernet import Fernet  # type: ignore
        if os.path.isfile(KEY_FILE):
            with open(KEY_FILE, "rb") as f:
                return f.read()
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as f:
            f.write(key)
        # Hide the key file
        try:
            import ctypes
            ctypes.windll.kernel32.SetFileAttributesW(KEY_FILE, 2)
        except Exception:
            pass
        return key
    except ImportError:
        # No cryptography library — use simple XOR obfuscation as fallback
        return b""


def _encrypt_file(data: bytes, key: bytes) -> bytes:
    """Encrypt file data using Fernet or XOR fallback."""
    try:
        if key:
            from cryptography.fernet import Fernet  # type: ignore
            return Fernet(key).encrypt(data)
    except ImportError:
        pass
    # Simple XOR obfuscation fallback (not cryptographically secure)
    xor_key = b"CyberGuardAI_Q"
    return bytes(b ^ xor_key[i % len(xor_key)] for i, b in enumerate(data))


def _decrypt_file(data: bytes, key: bytes) -> bytes:
    """Decrypt file data."""
    try:
        if key:
            from cryptography.fernet import Fernet  # type: ignore
            return Fernet(key).decrypt(data)
    except ImportError:
        pass
    xor_key = b"CyberGuardAI_Q"
    return bytes(b ^ xor_key[i % len(xor_key)] for i, b in enumerate(data))


class QuarantineManager:
    """
    Manages the quarantine vault: move, restore, delete, and list quarantined files.
    """

    def __init__(self) -> None:
        os.makedirs(QUARANTINE_DIR, exist_ok=True)
        self._key = _get_or_create_key()
        logger.info(f"Quarantine vault at: {QUARANTINE_DIR}")

    def quarantine_file(self, file_path: str, threat_name: str,
                        threat_level: str, threat_score: int,
                        detection_reason: str) -> Optional[int]:
        """
        Move a file to the quarantine vault (encrypted).
        Returns the quarantine record ID, or None on failure.
        """
        if not os.path.isfile(file_path):
            logger.error(f"Quarantine failed — file not found: {file_path}")
            return None

        try:
            file_name = os.path.basename(file_path)
            file_size = os.path.getsize(file_path)
            file_hash = self._hash_file(file_path)

            # Create unique quarantine filename
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            q_filename = f"{timestamp}_{file_hash[:8]}_{file_name}.quarantine"
            q_path = os.path.join(QUARANTINE_DIR, q_filename)

            # Read, encrypt, and write
            with open(file_path, "rb") as f:
                data = f.read()
            encrypted = _encrypt_file(data, self._key)
            with open(q_path, "wb") as f:
                f.write(encrypted)

            # Remove original
            try:
                os.remove(file_path)
            except PermissionError:
                # Try to at least rename to disable it
                try:
                    os.rename(file_path, file_path + ".disabled")
                except Exception:
                    pass

            record_id = db_manager.insert_quarantine_entry(
                original_path=file_path,
                quarantine_path=q_path,
                file_name=file_name,
                threat_name=threat_name,
                threat_level=threat_level,
                threat_score=threat_score,
                detection_reason=detection_reason,
                file_size=file_size,
                file_hash=file_hash,
            )
            logger.info(f"Quarantined: {file_path} → {q_path}")
            return record_id

        except Exception as e:
            logger.error(f"Failed to quarantine {file_path}: {e}", exc_info=True)
            return None

    def restore_file(self, quarantine_id: int) -> bool:
        """
        Decrypt and restore a quarantined file to its original location.
        Returns True on success.
        """
        items = db_manager.get_quarantine_items()
        item = next((i for i in items if i["id"] == quarantine_id), None)
        if not item:
            logger.error(f"Quarantine item not found: {quarantine_id}")
            return False

        q_path = item["quarantine_path"]
        original_path = item["original_path"]

        if not os.path.isfile(q_path):
            logger.error(f"Quarantined file missing: {q_path}")
            return False

        try:
            with open(q_path, "rb") as f:
                encrypted = f.read()
            data = _decrypt_file(encrypted, self._key)

            # Ensure target directory exists
            os.makedirs(os.path.dirname(original_path), exist_ok=True)
            with open(original_path, "wb") as f:
                f.write(data)

            # Remove quarantine copy
            os.remove(q_path)
            db_manager.update_quarantine_status(quarantine_id, "restored")
            logger.info(f"Restored: {q_path} → {original_path}")
            return True

        except Exception as e:
            logger.error(f"Restore failed for {q_path}: {e}", exc_info=True)
            return False

    def delete_permanently(self, quarantine_id: int) -> bool:
        """
        Permanently delete a quarantined file.
        Returns True on success.
        """
        items = db_manager.get_quarantine_items()
        item = next((i for i in items if i["id"] == quarantine_id), None)
        if not item:
            return False

        q_path = item["quarantine_path"]
        try:
            if os.path.isfile(q_path):
                os.remove(q_path)
            db_manager.update_quarantine_status(quarantine_id, "deleted")
            logger.info(f"Permanently deleted quarantine item {quarantine_id}: {q_path}")
            return True
        except Exception as e:
            logger.error(f"Delete failed for {q_path}: {e}", exc_info=True)
            return False

    def get_all_items(self) -> List[Dict]:
        return db_manager.get_quarantine_items("quarantined")

    def get_quarantine_stats(self) -> Dict:
        items = self.get_all_items()
        total_size = sum(i.get("file_size", 0) for i in items)
        return {
            "count": len(items),
            "total_size_mb": round(total_size / 1_048_576, 2),
            "critical": sum(1 for i in items if i["threat_level"] == "Critical"),
            "dangerous": sum(1 for i in items if i["threat_level"] == "Dangerous"),
            "suspicious": sum(1 for i in items if i["threat_level"] == "Suspicious"),
        }

    @staticmethod
    def _hash_file(file_path: str) -> str:
        h = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
        except OSError:
            pass
        return h.hexdigest()
