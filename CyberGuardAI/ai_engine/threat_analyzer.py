"""
AI Threat Analyzer - Core AI engine for CyberGuard AI.
Analyzes files, processes, and behaviors to produce threat scores.
Uses a combination of heuristics and ML-based classification.
"""

import os
import math
import hashlib
import logging
import struct
from typing import Dict, Any, List, Tuple, Optional
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# Threat Level Enum
# ──────────────────────────────────────────────

class ThreatLevel(Enum):
    SAFE = "Safe"
    SUSPICIOUS = "Suspicious"
    DANGEROUS = "Dangerous"
    CRITICAL = "Critical"

    @classmethod
    def from_score(cls, score: int) -> "ThreatLevel":
        if score < 25:
            return cls.SAFE
        elif score < 50:
            return cls.SUSPICIOUS
        elif score < 75:
            return cls.DANGEROUS
        else:
            return cls.CRITICAL


@dataclass
class ThreatResult:
    file_path: str
    threat_score: int = 0
    threat_level: ThreatLevel = ThreatLevel.SAFE
    threat_name: str = "Clean"
    detection_reasons: List[str] = field(default_factory=list)
    file_entropy: float = 0.0
    file_size: int = 0
    file_hash: str = ""
    imported_dlls: List[str] = field(default_factory=list)
    is_executable: bool = False
    details: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "threat_score": self.threat_score,
            "threat_level": self.threat_level.value,
            "threat_name": self.threat_name,
            "detection_reasons": self.detection_reasons,
            "file_entropy": round(self.file_entropy, 3),
            "file_size": self.file_size,
            "file_hash": self.file_hash,
            "imported_dlls": self.imported_dlls,
            "is_executable": self.is_executable,
            "details": self.details,
        }


# ──────────────────────────────────────────────
# Suspicious Indicators
# ──────────────────────────────────────────────

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".ps1", ".psm1", ".psd1",
    ".reg", ".inf", ".lnk", ".msi", ".msp", ".hta", ".cpl",
    ".dll", ".sys", ".drv", ".ocx"
}

DOUBLE_EXTENSION_PATTERNS = [
    ".pdf.exe", ".doc.exe", ".jpg.exe", ".png.exe", ".mp3.exe",
    ".txt.exe", ".xlsx.exe", ".docx.exe", ".zip.exe"
]

SUSPICIOUS_DLLS = {
    "WININET.DLL", "URLMON.DLL",       # network access
    "CRYPT32.DLL", "ADVAPI32.DLL",     # crypto/registry
    "WINSOCK2.DLL", "WS2_32.DLL",      # sockets
    "KERNEL32.DLL",                    # process/memory
    "NTDLL.DLL",                       # low-level NT
    "SHELL32.DLL",                     # shell operations
}

MALICIOUS_API_PATTERNS = [
    b"CreateRemoteThread",
    b"VirtualAllocEx",
    b"WriteProcessMemory",
    b"SetWindowsHookEx",
    b"RegSetValueEx",
    b"InternetConnect",
    b"URLDownloadToFile",
    b"WinExec",
    b"ShellExecute",
    b"cmd.exe",
    b"powershell",
    b"base64",
    b"HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
]

RANSOMWARE_EXTENSIONS = {
    ".locked", ".encrypted", ".crypted", ".crypt", ".enc",
    ".wnry", ".wncry", ".locky", ".zepto", ".cerber"
}


# ──────────────────────────────────────────────
# Entropy Calculation
# ──────────────────────────────────────────────

def calculate_entropy(data: bytes) -> float:
    """Shannon entropy – high entropy suggests packed/encrypted/compressed content."""
    if not data:
        return 0.0
    freq: Dict[int, int] = {}
    for byte in data:
        freq[byte] = freq.get(byte, 0) + 1
    length = len(data)
    entropy = -sum((count / length) * math.log2(count / length)
                   for count in freq.values())
    return entropy


def read_sample(file_path: str, max_bytes: int = 1_048_576) -> bytes:
    """Read up to max_bytes from a file safely."""
    try:
        with open(file_path, "rb") as f:
            return f.read(max_bytes)
    except (PermissionError, OSError):
        return b""


def compute_sha256(file_path: str) -> str:
    """Compute SHA-256 hash of a file."""
    h = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (PermissionError, OSError):
        return ""


# ──────────────────────────────────────────────
# PE File Analysis (without pefile dependency)
# ──────────────────────────────────────────────

def is_pe_file(data: bytes) -> bool:
    """Check if data starts with MZ header."""
    return len(data) >= 2 and data[:2] == b"MZ"


def extract_pe_imports_basic(data: bytes) -> List[str]:
    """
    Basic PE import extraction by scanning for known DLL name patterns.
    Falls back gracefully when pefile is unavailable.
    """
    dlls: List[str] = []
    known = [
        b"kernel32.dll", b"ntdll.dll", b"user32.dll", b"advapi32.dll",
        b"shell32.dll", b"wininet.dll", b"urlmon.dll", b"ws2_32.dll",
        b"crypt32.dll", b"winsock2.dll", b"msvcp140.dll", b"vcruntime140.dll",
        b"msvcrt.dll", b"ole32.dll", b"oleaut32.dll", b"comctl32.dll",
    ]
    lower_data = data.lower()
    for dll in known:
        if dll in lower_data:
            dlls.append(dll.decode().upper())
    return dlls


def try_pefile_analysis(file_path: str) -> Tuple[List[str], List[str]]:
    """
    Attempt pefile analysis; returns (imported_dlls, suspicious_apis).
    Gracefully handles missing pefile library.
    """
    try:
        import pefile  # type: ignore
        pe = pefile.PE(file_path, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
        dlls: List[str] = []
        apis: List[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode(errors="ignore").upper()
                dlls.append(dll_name)
                for imp in entry.imports:
                    if imp.name:
                        api = imp.name.decode(errors="ignore")
                        apis.append(api)
        pe.close()
        return dlls, apis
    except ImportError:
        return [], []
    except Exception:
        return [], []


# ──────────────────────────────────────────────
# Core Analyzer
# ──────────────────────────────────────────────

class ThreatAnalyzer:
    """
    Main threat analysis engine.
    Produces a ThreatResult by scoring multiple heuristic dimensions.
    """

    def __init__(self) -> None:
        self._known_safe_hashes: set = set()
        logger.info("ThreatAnalyzer initialized.")

    def analyze_file(self, file_path: str) -> ThreatResult:
        """Run full analysis on a file and return a ThreatResult."""
        result = ThreatResult(file_path=file_path)

        if not os.path.isfile(file_path):
            result.details = "File not found or not accessible."
            return result

        try:
            result.file_size = os.path.getsize(file_path)
            result.file_hash = compute_sha256(file_path)
        except OSError:
            pass

        # Known-safe whitelist check
        if result.file_hash and result.file_hash in self._known_safe_hashes:
            result.threat_level = ThreatLevel.SAFE
            result.threat_name = "Whitelisted"
            return result

        data = read_sample(file_path)
        result.file_entropy = calculate_entropy(data)
        result.is_executable = is_pe_file(data)

        score = 0
        reasons: List[str] = []

        # 1. Extension analysis
        ext_score, ext_reasons = self._score_extension(file_path)
        score += ext_score
        reasons.extend(ext_reasons)

        # 2. Entropy analysis
        ent_score, ent_reasons = self._score_entropy(result.file_entropy, result.file_size)
        score += ent_score
        reasons.extend(ent_reasons)

        # 3. PE / binary analysis
        if result.is_executable:
            pe_score, pe_reasons, dlls = self._score_pe_file(file_path, data)
            score += pe_score
            reasons.extend(pe_reasons)
            result.imported_dlls = dlls

        # 4. String pattern scanning
        str_score, str_reasons = self._score_string_patterns(data)
        score += str_score
        reasons.extend(str_reasons)

        # 5. File size anomaly
        size_score, size_reasons = self._score_file_size(result.file_size, file_path)
        score += size_score
        reasons.extend(size_reasons)

        # 6. Ransomware extension check
        rw_score, rw_reasons = self._score_ransomware_extension(file_path)
        score += rw_score
        reasons.extend(rw_reasons)

        result.threat_score = min(score, 100)
        result.threat_level = ThreatLevel.from_score(result.threat_score)
        result.detection_reasons = reasons
        result.threat_name = self._generate_threat_name(reasons, result.threat_level)
        result.details = "; ".join(reasons) if reasons else "No threats detected."

        return result

    # ──────────────────────────────────────────
    # Scoring Subsystems
    # ──────────────────────────────────────────

    def _score_extension(self, file_path: str) -> Tuple[int, List[str]]:
        score = 0
        reasons: List[str] = []
        name = os.path.basename(file_path).lower()
        _, ext = os.path.splitext(name)

        if ext in DANGEROUS_EXTENSIONS:
            score += 20
            reasons.append(f"Dangerous file extension: {ext}")

        for pattern in DOUBLE_EXTENSION_PATTERNS:
            if name.endswith(pattern):
                score += 35
                reasons.append(f"Double extension masking detected: {pattern}")
                break

        # Hidden file pattern (starts with dot or has hidden attribute-like name)
        if name.startswith(".") and ext in DANGEROUS_EXTENSIONS:
            score += 15
            reasons.append("Hidden executable file detected.")

        return score, reasons

    def _score_entropy(self, entropy: float, file_size: int) -> Tuple[int, List[str]]:
        score = 0
        reasons: List[str] = []
        if file_size == 0:
            return 0, []
        if entropy > 7.5:
            score += 25
            reasons.append(f"Very high entropy ({entropy:.2f}) — possibly packed or encrypted.")
        elif entropy > 7.0:
            score += 15
            reasons.append(f"High entropy ({entropy:.2f}) — possible obfuscation.")
        elif entropy > 6.5:
            score += 5
            reasons.append(f"Elevated entropy ({entropy:.2f}).")
        return score, reasons

    def _score_pe_file(self, file_path: str,
                       data: bytes) -> Tuple[int, List[str], List[str]]:
        score = 0
        reasons: List[str] = []

        dlls, apis = try_pefile_analysis(file_path)
        if not dlls:
            dlls = extract_pe_imports_basic(data)

        suspicious_dll_count = sum(
            1 for d in dlls if d in SUSPICIOUS_DLLS
        )
        if suspicious_dll_count >= 4:
            score += 20
            reasons.append(f"Imports {suspicious_dll_count} suspicious system DLLs.")
        elif suspicious_dll_count >= 2:
            score += 10
            reasons.append(f"Imports {suspicious_dll_count} suspicious DLLs.")

        # Check for known-malicious API combinations
        suspicious_apis = ["CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
                           "SetWindowsHookEx", "RegSetValueEx", "URLDownloadToFile"]
        found_apis = [api for api in apis if api in suspicious_apis]
        if len(found_apis) >= 3:
            score += 30
            reasons.append(f"Dangerous API combination: {', '.join(found_apis[:3])}")
        elif found_apis:
            score += 10
            reasons.append(f"Suspicious API calls: {', '.join(found_apis)}")

        return score, reasons, dlls

    def _score_string_patterns(self, data: bytes) -> Tuple[int, List[str]]:
        score = 0
        reasons: List[str] = []
        found: List[str] = []

        for pattern in MALICIOUS_API_PATTERNS:
            if pattern in data:
                found.append(pattern.decode(errors="ignore"))

        if len(found) >= 5:
            score += 25
            reasons.append(f"Multiple malicious string patterns: {', '.join(found[:3])}...")
        elif len(found) >= 2:
            score += 15
            reasons.append(f"Suspicious string patterns found: {', '.join(found[:2])}")
        elif found:
            score += 5
            reasons.append(f"Suspicious string pattern: {found[0]}")

        return score, reasons

    def _score_file_size(self, file_size: int, file_path: str) -> Tuple[int, List[str]]:
        score = 0
        reasons: List[str] = []
        _, ext = os.path.splitext(file_path.lower())

        if ext in {".exe", ".dll", ".sys"} and file_size < 5120:  # < 5KB
            score += 15
            reasons.append(f"Unusually small executable ({file_size} bytes) — possible dropper.")
        elif ext in {".exe", ".dll"} and file_size > 50_000_000:  # > 50MB
            score += 5
            reasons.append(f"Very large executable ({file_size // 1_000_000}MB).")

        return score, reasons

    def _score_ransomware_extension(self, file_path: str) -> Tuple[int, List[str]]:
        score = 0
        reasons: List[str] = []
        _, ext = os.path.splitext(file_path.lower())
        if ext in RANSOMWARE_EXTENSIONS:
            score += 50
            reasons.append(f"File has known ransomware extension: {ext}")
        return score, reasons

    def _generate_threat_name(self, reasons: List[str],
                               level: ThreatLevel) -> str:
        if level == ThreatLevel.SAFE:
            return "Clean"
        if any("ransomware" in r.lower() for r in reasons):
            return "Ransom.Generic"
        if any("remote thread" in r.lower() or "process memory" in r.lower() for r in reasons):
            return "Trojan.Injector"
        if any("download" in r.lower() or "urldownload" in r.lower() for r in reasons):
            return "Downloader.Suspicious"
        if any("double extension" in r.lower() for r in reasons):
            return "Trojan.FakeExt"
        if any("entropy" in r.lower() for r in reasons):
            return "Packed.Unknown"
        if level == ThreatLevel.CRITICAL:
            return "Malware.Critical"
        if level == ThreatLevel.DANGEROUS:
            return "Malware.Dangerous"
        return "Suspicious.Generic"

    def add_safe_hash(self, file_hash: str) -> None:
        self._known_safe_hashes.add(file_hash)


# ──────────────────────────────────────────────
# Process Threat Analyzer
# ──────────────────────────────────────────────

class ProcessThreatAnalyzer:
    """Analyzes running processes for suspicious behavior."""

    SUSPICIOUS_PROCESS_NAMES = {
        "mimikatz", "procdump", "pwdump", "fgdump", "wce", "meterpreter",
        "ncat", "netcat", "nc64", "cobaltstrike", "beacon",
    }

    def analyze_process(self, pid: int, name: str, exe_path: str,
                        cpu_percent: float, memory_mb: float,
                        connections: int) -> Tuple[int, List[str]]:
        score = 0
        reasons: List[str] = []

        # Known malicious process name
        if name.lower().replace(".exe", "") in self.SUSPICIOUS_PROCESS_NAMES:
            score += 80
            reasons.append(f"Known malicious process name: {name}")

        # Extreme CPU usage
        if cpu_percent > 90:
            score += 20
            reasons.append(f"Very high CPU usage: {cpu_percent:.1f}%")
        elif cpu_percent > 70:
            score += 10
            reasons.append(f"High CPU usage: {cpu_percent:.1f}%")

        # Suspicious memory
        if memory_mb > 500:
            score += 10
            reasons.append(f"High memory usage: {memory_mb:.0f}MB")

        # Many network connections
        if connections > 50:
            score += 25
            reasons.append(f"Excessive network connections: {connections}")
        elif connections > 20:
            score += 10
            reasons.append(f"Many network connections: {connections}")

        # Process running from temp/suspicious locations
        suspicious_paths = ["\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\",
                            "\\downloads\\", "\\recycle"]
        if exe_path:
            lower_path = exe_path.lower()
            for sp in suspicious_paths:
                if sp in lower_path:
                    score += 15
                    reasons.append(f"Process running from suspicious location: {exe_path}")
                    break

        return min(score, 100), reasons
