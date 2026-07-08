"""
CyberGuard AI — Advanced Threat Analyzer (v2)
Multi-layer engine: signatures + heuristics + behavior + YARA-like rules
+ ML-style scoring + MITRE ATT&CK mapping.
"""

import os, re, math, hashlib, logging, struct
from datetime import datetime
from typing import Dict, Any, List, Tuple, Optional
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)

# ── Threat Level ──────────────────────────────────────────────────────────────

class ThreatLevel(Enum):
    SAFE      = "Safe"
    SUSPICIOUS= "Suspicious"
    DANGEROUS = "Dangerous"
    CRITICAL  = "Critical"

    @classmethod
    def from_score(cls, score: int) -> "ThreatLevel":
        if score < 25:  return cls.SAFE
        if score < 50:  return cls.SUSPICIOUS
        if score < 75:  return cls.DANGEROUS
        return cls.CRITICAL

# ── ThreatResult ──────────────────────────────────────────────────────────────

@dataclass
class ThreatResult:
    file_path:         str
    threat_score:      int              = 0
    threat_level:      ThreatLevel      = ThreatLevel.SAFE
    threat_name:       str              = "Clean"
    detection_reasons: List[str]        = field(default_factory=list)
    file_entropy:      float            = 0.0
    file_size:         int              = 0
    file_hash:         str              = ""
    imported_dlls:     List[str]        = field(default_factory=list)
    is_executable:     bool             = False
    details:           str              = ""
    # Advanced fields (backward-compatible)
    confidence:        float            = 0.0
    technique_flags:   List[str]        = field(default_factory=list)
    category:          str              = "Clean"
    ml_score:          int              = 0
    behavior_flags:    List[str]        = field(default_factory=list)
    yara_matches:      List[str]        = field(default_factory=list)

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
            "confidence": round(self.confidence, 3),
            "technique_flags": self.technique_flags,
            "category": self.category,
            "ml_score": self.ml_score,
            "behavior_flags": self.behavior_flags,
            "yara_matches": self.yara_matches,
        }

    def to_report(self) -> str:
        sep  = "=" * 64
        thin = "-" * 64
        lines = [
            sep,
            "  CyberGuard AI  —  Threat Analysis Report",
            f"  Generated : {datetime.now().strftime('%Y-%m-%d  %H:%M:%S')}",
            sep,
            f"  File      : {self.file_path}",
            f"  Size      : {self.file_size:,} bytes",
            f"  SHA-256   : {self.file_hash or 'N/A'}",
            thin,
            f"  Result    : {self.threat_level.value.upper()}",
            f"  Threat    : {self.threat_name}",
            f"  Score     : {self.threat_score}/100  (ML:{self.ml_score})  "
            f"Confidence:{self.confidence*100:.0f}%",
            f"  Category  : {self.category}",
            thin,
        ]
        if self.technique_flags:
            lines.append("  MITRE ATT&CK Techniques:")
            for t in self.technique_flags:
                lines.append(f"    • {t}")
            lines.append(thin)
        if self.yara_matches:
            lines.append(f"  YARA Rules matched: {', '.join(self.yara_matches)}")
            lines.append(thin)
        if self.behavior_flags:
            lines.append("  Behavior Indicators:")
            for b in self.behavior_flags:
                lines.append(f"    [B] {b}")
            lines.append(thin)
        if self.detection_reasons:
            lines.append("  Detection Reasons:")
            for r in self.detection_reasons:
                lines.append(f"    [!] {r}")
            lines.append(thin)
        if self.imported_dlls:
            lines.append(f"  Imported DLLs : {', '.join(self.imported_dlls[:8])}")
        lines.append(f"  Entropy       : {self.file_entropy:.3f}")
        lines.append(f"  Executable    : {'Yes' if self.is_executable else 'No'}")
        lines.append(sep)
        return "\n".join(lines)


# ── Constants ─────────────────────────────────────────────────────────────────

DANGEROUS_EXTENSIONS = {
    ".exe",".scr",".pif",".com",".bat",".cmd",".vbs",".vbe",
    ".js",".jse",".wsf",".wsh",".ps1",".psm1",".psd1",
    ".reg",".inf",".lnk",".msi",".msp",".hta",".cpl",
    ".dll",".sys",".drv",".ocx",
}
DOUBLE_EXT_PATTERNS = [
    ".pdf.exe",".doc.exe",".jpg.exe",".png.exe",".mp3.exe",
    ".txt.exe",".xlsx.exe",".docx.exe",".zip.exe",".iso.exe",
]
SUSPICIOUS_DLLS = {
    "WININET.DLL","URLMON.DLL","CRYPT32.DLL","ADVAPI32.DLL",
    "WINSOCK2.DLL","WS2_32.DLL","KERNEL32.DLL","NTDLL.DLL","SHELL32.DLL",
}
MALICIOUS_API_PATTERNS = [
    b"CreateRemoteThread",b"VirtualAllocEx",b"WriteProcessMemory",
    b"SetWindowsHookEx",b"RegSetValueEx",b"InternetConnect",
    b"URLDownloadToFile",b"WinExec",b"ShellExecute",b"cmd.exe",
    b"powershell",b"base64",
    b"HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
]
RANSOMWARE_EXTENSIONS = {
    ".locked",".encrypted",".crypted",".crypt",".enc",
    ".wnry",".wncry",".locky",".zepto",".cerber",
    ".ryuk",".maze",".sodinokibi",".revil",
}
EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

BYTE_SIGNATURES: List[Tuple[bytes, str, int]] = [
    (b"WANACRY!",               "Ransom.WannaCry",        90),
    (b"WNcry@2ol7",             "Ransom.WannaCry",        90),
    (b"WANNACRY_TEST_FILE_SAFE","Ransom.WannaCry.Test",   75),
    (b"/bin/busybox MIRAI",     "Trojan.Mirai",           85),
    (b"MIRAI.BOTNET",           "Trojan.Mirai",           85),
    (b"emotet",                 "Trojan.Emotet",          90),
    (b"EMOTET_BOT",             "Trojan.Emotet",          90),
    (b"cobaltstrike",           "Backdoor.CobaltStrike",  95),
    (b"ReflectiveDll",          "Backdoor.ReflectiveDLL", 85),
    (b"meterpreter",            "Backdoor.Meterpreter",   95),
    (b"METERPRETER_TRANSPORT_TCP","Backdoor.Meterpreter", 95),
    (b"GetAsyncKeyState",       "Spyware.Keylogger",      65),
    (b"SetWindowsHookExA\x00GetMessageA","Spyware.Keylogger",70),
    (b"stratum+tcp://",         "Trojan.CoinMiner",       80),
    (b"xmrig",                  "Trojan.CoinMiner",       80),
    (b"NtQuerySystemInformation","Trojan.PWSteal",        45),
    (b"lsass.exe",              "Trojan.PWSteal",         40),
]
KNOWN_MALICIOUS_HASHES: Dict[str, str] = {
    "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267": "EICAR.TestFile",
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR.TestFile",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "EmptyFile.Suspicious",
}
POWERSHELL_MALICIOUS = [
    b"-EncodedCommand",b"-enc ",b"IEX(",b"Invoke-Expression",
    b"DownloadString",b"DownloadFile",b"Net.WebClient",b"FromBase64String",
    b"-ExecutionPolicy Bypass",b"-WindowStyle Hidden",b"Invoke-Mimikatz",
    b"Invoke-Shellcode",b"Add-MpPreference -ExclusionPath",
    b"Set-MpPreference -DisableRealtimeMonitoring",
]
SCRIPT_MALICIOUS = [
    b"CreateObject(\"WScript.Shell\")",b"CreateObject(\"ADODB.Stream\")",
    b"shell.run",b"wscript.shell",b"createobject",b"cmd /c",
    b"regsvr32",b"mshta ",b"certutil -decode",b"bitsadmin /transfer",
]


# ── Utility functions ─────────────────────────────────────────────────────────

def calculate_entropy(data: bytes) -> float:
    if not data: return 0.0
    freq: Dict[int,int] = {}
    for b in data: freq[b] = freq.get(b,0)+1
    n = len(data)
    return -sum((c/n)*math.log2(c/n) for c in freq.values())

def read_sample(path: str, max_bytes: int = 1_048_576) -> bytes:
    try:
        with open(path,"rb") as f: return f.read(max_bytes)
    except (PermissionError, OSError): return b""

def compute_sha256(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path,"rb") as f:
            for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
        return h.hexdigest()
    except (PermissionError, OSError): return ""

def is_pe_file(data: bytes) -> bool:
    return len(data) >= 2 and data[:2] == b"MZ"

def count_printable(data: bytes) -> float:
    if not data: return 0.0
    pc = sum(1 for b in data if 32 <= b < 127)
    return pc / len(data)

def extract_pe_imports_basic(data: bytes) -> List[str]:
    known = [b"kernel32.dll",b"ntdll.dll",b"user32.dll",b"advapi32.dll",
             b"shell32.dll",b"wininet.dll",b"urlmon.dll",b"ws2_32.dll",
             b"crypt32.dll",b"winsock2.dll",b"msvcp140.dll",b"vcruntime140.dll",
             b"msvcrt.dll",b"ole32.dll",b"oleaut32.dll",b"comctl32.dll"]
    low = data.lower()
    return [d.decode().upper() for d in known if d in low]

def try_pefile_analysis(path: str) -> Tuple[List[str], List[str]]:
    try:
        import pefile  # type: ignore
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        dlls, apis = [], []
        if hasattr(pe,"DIRECTORY_ENTRY_IMPORT"):
            for e in pe.DIRECTORY_ENTRY_IMPORT:
                dlls.append(e.dll.decode(errors="ignore").upper())
                for imp in e.imports:
                    if imp.name:
                        apis.append(imp.name.decode(errors="ignore"))
        pe.close()
        return dlls, apis
    except Exception: return [], []


# ── BehaviorAnalyzer ─────────────────────────────────────────────────────────

class BehaviorAnalyzer:
    """Detects advanced behavioral indicators in binary data."""

    PERSIST_KEYS = [
        b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        b"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
        b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        b"SYSTEM\\CurrentControlSet\\Services",
        b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders",
    ]
    INJECTION_STRINGS = [
        b"NtMapViewOfSection", b"RtlCreateUserThread",
        b"QueueUserAPC",       b"NtCreateSection",
        b"ZwUnmapViewOfSection",b"CreateRemoteThread",
        b"VirtualAllocEx",     b"WriteProcessMemory",
        b"NtWriteVirtualMemory",
    ]
    ANTI_ANALYSIS = [
        b"IsDebuggerPresent",  b"CheckRemoteDebuggerPresent",
        b"OutputDebugString",  b"NtQueryInformationProcess",
        b"GetTickCount",       b"QueryPerformanceCounter",
        b"FindWindow",         b"NtSetInformationThread",
    ]
    ANTI_VM = [
        b"VMware",b"VirtualBox",b"VBOX",b"QEMU",
        b"vmtoolsd",b"vboxservice",b"vboxtray",
        b"Hyper-V",b"VIRTUAL",b"sandbox",b"cuckoo",
        b"wireshark",b"ollydbg",b"x64dbg",
    ]
    C2_INDICATORS = [
        b"stratum+tcp://",b"beacon",b"implant",b"c2server",
        b"User-Agent: Mozilla",b"POST /gate.php",b"/panel/",
        b"cmd.exe /c",b"http://",b"https://",
    ]
    FILELESS = [
        b"ReflectiveDllInject",b"shellcode",b"PowerShell.exe -EncodedCommand",
        b"[System.Reflection.Assembly]::Load(",
        b"Invoke-ReflectivePEInjection",b"DonutLoader",
    ]

    # MITRE ATT&CK mappings
    MITRE_MAP = {
        "persistence":  "T1547 - Boot/Logon Autostart",
        "injection":    "T1055 - Process Injection",
        "anti_debug":   "T1622 - Debugger Evasion",
        "anti_vm":      "T1497 - Virtualization/Sandbox Evasion",
        "c2":           "T1071 - Application Layer Protocol (C2)",
        "fileless":     "T1620 - Reflective Code Loading",
    }

    def analyze(self, data: bytes) -> Tuple[int, List[str], List[str], List[str]]:
        """Returns (score, reasons, behavior_flags, mitre_ids)."""
        score = 0
        reasons: List[str] = []
        flags: List[str]   = []
        mitre: List[str]   = []
        low = data.lower()

        def _hit(patterns, label, mitre_key, per_hit=8, max_score=25):
            nonlocal score
            found = [p for p in patterns if p.lower() in low]
            if found:
                score += min(len(found) * per_hit, max_score)
                reasons.append(f"{label}: {', '.join(p.decode(errors='ignore')[:20] for p in found[:3])}")
                flags.append(label)
                if mitre_key in self.MITRE_MAP:
                    mitre.append(self.MITRE_MAP[mitre_key])
            return bool(found)

        _hit(self.PERSIST_KEYS,     "Registry persistence",   "persistence", 10, 30)
        _hit(self.INJECTION_STRINGS,"Process injection",      "injection",   10, 35)
        _hit(self.ANTI_ANALYSIS,    "Anti-debug/analysis",    "anti_debug",   8, 20)
        _hit(self.ANTI_VM,          "Anti-VM/sandbox evasion","anti_vm",      8, 20)
        _hit(self.C2_INDICATORS,    "C2 communication",       "c2",           6, 20)
        _hit(self.FILELESS,         "Fileless/reflective load","fileless",    12, 30)

        return min(score, 60), reasons, flags, list(set(mitre))


# ── MachineLearningScorer ────────────────────────────────────────────────────

class MachineLearningScorer:
    """
    Pure-Python weighted feature-vector scorer (no sklearn needed).
    Mimics an ML classifier using domain-expert weights.
    """

    # (feature_extractor_key, weight, threshold, direction)
    # direction: "gt" = score if value > threshold, "lt" = score if value < threshold
    FEATURE_WEIGHTS = [
        # Entropy: packed/encrypted content is suspicious
        ("entropy",        25, 7.2, "gt"),
        ("entropy",        15, 6.8, "gt"),
        ("entropy",        10, 6.0, "gt"),
        # Very low printable ratio in small exe = likely shellcode
        ("printable_ratio", 20, 0.15, "lt"),
        ("printable_ratio", 10, 0.30, "lt"),
        # Tiny PE = dropper
        ("size_kb",         15, 5.0, "lt_pe"),   # only for PE files
        # Many strings = potential data exfil
        ("string_count",    10, 200, "gt"),
        # High import count with suspicious DLLs
        ("import_count",    10, 8,   "gt"),
        # Overlay data (appended after PE sections) common in droppers
        ("has_overlay",     15, 0.5, "gt"),
    ]

    def score(self, data: bytes, file_size: int,
              is_pe: bool, dlls: List[str]) -> int:
        if not data: return 0
        feats = self._extract(data, file_size, is_pe, dlls)
        total = 0
        for key, weight, thresh, direction in self.FEATURE_WEIGHTS:
            val = feats.get(key, 0.0)
            if direction == "gt"    and val > thresh:      total += weight
            elif direction == "lt"  and val < thresh:      total += weight
            elif direction == "lt_pe" and is_pe and val < thresh: total += weight
        return min(total, 100)

    def _extract(self, data: bytes, file_size: int,
                 is_pe: bool, dlls: List[str]) -> Dict[str, float]:
        entropy = calculate_entropy(data)
        printable = count_printable(data)
        size_kb = file_size / 1024.0
        # Count ASCII strings ≥ 4 chars
        str_count = len(re.findall(rb"[\x20-\x7e]{4,}", data))
        import_count = len(dlls)
        # Estimate overlay: data after last PE section (very rough)
        has_overlay = 0.0
        if is_pe and len(data) > 512:
            # simple heuristic: if file has high-entropy tail block
            tail = data[-4096:] if len(data) > 4096 else data
            tail_entropy = calculate_entropy(tail)
            has_overlay = 1.0 if tail_entropy > 7.0 else 0.0
        return {
            "entropy":        entropy,
            "printable_ratio":printable,
            "size_kb":        size_kb,
            "string_count":   float(str_count),
            "import_count":   float(import_count),
            "has_overlay":    has_overlay,
        }


# ── YaraLikeScanner ──────────────────────────────────────────────────────────

class YaraLikeScanner:
    """
    15 built-in YARA-style rules. Each rule has byte strings,
    a condition (all/any/count>=N) and a score + threat_name.
    """

    RULES = [
        {
            "name": "RansomwareDropper",
            "strings": [b"vssadmin delete shadows", b"bcdedit /set", b"wbadmin delete"],
            "condition": "any",
            "score": 85,
            "threat": "Ransom.Dropper",
            "mitre": "T1490 - Inhibit System Recovery",
        },
        {
            "name": "BankingTrojanWebInject",
            "strings": [b"HOOK_HTTP", b"inject32", b"injectdll", b"formgrabber", b"keylogger"],
            "condition": "any",
            "score": 80,
            "threat": "Trojan.BankingWebInject",
            "mitre": "T1185 - Browser Session Hijacking",
        },
        {
            "name": "RATBackdoor",
            "strings": [b"reverse_tcp", b"bind_tcp", b"shell_reverse", b"RemoteAdmin",
                        b"backdoor", b"RAT_COMMAND"],
            "condition": "any",
            "score": 85,
            "threat": "Backdoor.RAT",
            "mitre": "T1219 - Remote Access Software",
        },
        {
            "name": "RootkitDropper",
            "strings": [b"ZwSetSystemInformation", b"NtLoadDriver", b"SeLoadDriverPrivilege",
                        b"\\\\.\\ ", b"DeviceIoControl"],
            "condition": "count>=2",
            "score": 80,
            "threat": "Rootkit.Dropper",
            "mitre": "T1014 - Rootkit",
        },
        {
            "name": "ExploitShellcode",
            "strings": [b"\x90\x90\x90\x90\x90\x90\x90\x90",
                        b"\xeb\x0e\x5b\x56", b"\x31\xc0\x50\x68",
                        b"shellcode", b"\x64\x8b\x45\x30"],
            "condition": "any",
            "score": 75,
            "threat": "Exploit.Shellcode",
            "mitre": "T1203 - Exploitation for Client Execution",
        },
        {
            "name": "FilelessLoader",
            "strings": [b"[System.Reflection.Assembly]::Load(",
                        b"Invoke-ReflectivePEInjection",
                        b"$PEBytes", b"DonutLoader", b"pe_inject"],
            "condition": "any",
            "score": 80,
            "threat": "Trojan.FilelessLoader",
            "mitre": "T1620 - Reflective Code Loading",
        },
        {
            "name": "WormPropagation",
            "strings": [b"net use \\\\", b"copy /y", b"\\\\*\\admin$",
                        b"GetLogicalDrives", b"WNetOpenEnum"],
            "condition": "count>=2",
            "score": 70,
            "threat": "Worm.NetworkPropagation",
            "mitre": "T1021 - Remote Services",
        },
        {
            "name": "CredentialStealer",
            "strings": [b"CredEnumerate", b"CryptUnprotectData",
                        b"SamQueryInformationUser", b"sekurlsa",
                        b"wce64", b"mimikatz"],
            "condition": "any",
            "score": 90,
            "threat": "Trojan.CredStealer",
            "mitre": "T1003 - OS Credential Dumping",
        },
        {
            "name": "CryptoMiner",
            "strings": [b"stratum+tcp://", b"stratum+ssl://",
                        b"xmrig", b"monero", b"CryptoNight",
                        b"--threads", b"--donate-level"],
            "condition": "any",
            "score": 80,
            "threat": "Trojan.CoinMiner",
            "mitre": "T1496 - Resource Hijacking",
        },
        {
            "name": "SpywareKeylogger",
            "strings": [b"GetAsyncKeyState", b"SetWindowsHookEx",
                        b"keylog", b"keystroke", b"GetClipboardData"],
            "condition": "count>=2",
            "score": 75,
            "threat": "Spyware.Keylogger",
            "mitre": "T1056 - Input Capture",
        },
        {
            "name": "DownloaderTrojan",
            "strings": [b"URLDownloadToFile", b"InternetOpenUrl",
                        b"HttpSendRequest", b"WinHttpOpen",
                        b"DownloadFile", b"Net.WebClient"],
            "condition": "count>=2",
            "score": 65,
            "threat": "Downloader.Trojan",
            "mitre": "T1105 - Ingress Tool Transfer",
        },
        {
            "name": "AntiForensics",
            "strings": [b"SHFileOperation", b"DeleteFile",
                        b"NtDeleteFile", b"wipe", b"secure_delete",
                        b"SDelete", b"cipher /w"],
            "condition": "count>=2",
            "score": 60,
            "threat": "Trojan.AntiForensics",
            "mitre": "T1070 - Indicator Removal",
        },
        {
            "name": "ScreenCaptureSpy",
            "strings": [b"BitBlt", b"GetDC(0)", b"PrintWindow",
                        b"screenshot", b"CaptureScreen"],
            "condition": "count>=2",
            "score": 65,
            "threat": "Spyware.ScreenCapture",
            "mitre": "T1113 - Screen Capture",
        },
        {
            "name": "PersistenceAutorun",
            "strings": [b"\\CurrentVersion\\Run", b"HKCU\\Software\\Microsoft\\Windows",
                        b"HKLM\\SOFTWARE\\Microsoft", b"startup", b"Winlogon\\Shell"],
            "condition": "count>=2",
            "score": 55,
            "threat": "Trojan.Persistence",
            "mitre": "T1547 - Boot/Logon Autostart",
        },
        {
            "name": "PackerObfuscator",
            "strings": [b"UPX!", b"UPX0", b"UPX1",
                        b"MPRESS", b"Themida", b"PELock",
                        b"ExeCryptor", b"Obsidium"],
            "condition": "any",
            "score": 50,
            "threat": "Packed.Obfuscator",
            "mitre": "T1027 - Obfuscated Files or Information",
        },
    ]

    def scan(self, data: bytes) -> Tuple[int, List[str], List[str], List[str]]:
        """Returns (score, matched_rule_names, threat_names, mitre_ids)."""
        total = 0
        matched_names: List[str] = []
        threats:       List[str] = []
        mitre:         List[str] = []
        low = data.lower()

        for rule in self.RULES:
            hits = sum(1 for s in rule["strings"] if s.lower() in low)
            cond = rule["condition"]
            triggered = False
            if cond == "any"     and hits >= 1:    triggered = True
            elif cond == "all"   and hits == len(rule["strings"]): triggered = True
            elif cond.startswith("count>="):
                n = int(cond.split(">=")[1])
                triggered = hits >= n

            if triggered:
                total += rule["score"]
                matched_names.append(rule["name"])
                threats.append(rule["threat"])
                mitre.append(rule.get("mitre",""))

        return min(total, 100), matched_names, threats, [m for m in set(mitre) if m]


# ── Core ThreatAnalyzer ───────────────────────────────────────────────────────

class ThreatAnalyzer:
    """
    Multi-layer threat analysis: signatures + heuristics + behavior +
    YARA-like rules + ML-style scoring + MITRE ATT&CK mapping.
    """

    def __init__(self) -> None:
        self._known_safe: set        = set()
        self._behavior   = BehaviorAnalyzer()
        self._ml         = MachineLearningScorer()
        self._yara       = YaraLikeScanner()
        logger.info("ThreatAnalyzer v2 initialized (behavior+ML+YARA).")

    # ── Main entry point ──────────────────────────────────────────────────────

    def analyze_file(self, file_path: str) -> ThreatResult:
        result = ThreatResult(file_path=file_path)
        if not os.path.isfile(file_path):
            result.details = "File not found or not accessible."
            return result

        try:
            result.file_size = os.path.getsize(file_path)
            result.file_hash = compute_sha256(file_path)
        except OSError:
            pass

        if result.file_hash and result.file_hash in self._known_safe:
            result.threat_level = ThreatLevel.SAFE
            result.threat_name  = "Whitelisted"
            result.category     = "Clean"
            return result

        data = read_sample(file_path)
        result.file_entropy   = calculate_entropy(data)
        result.is_executable  = is_pe_file(data)

        # Layer 0 — Immediate-exit checks
        if self._check_eicar(data, result.file_hash, result):    return result
        if self._check_known_hash(result.file_hash, result):     return result

        # Layer 1 — Byte signature scan
        sig_score, sig_reasons, sig_name = self._scan_byte_sigs(data)
        if sig_score >= 75:
            result.threat_score      = sig_score
            result.threat_level      = ThreatLevel.from_score(sig_score)
            result.threat_name       = sig_name
            result.detection_reasons = sig_reasons
            result.confidence        = 0.92
            result.category          = self._map_category(sig_name)
            result.details           = "; ".join(sig_reasons)
            self._map_mitre(sig_reasons, sig_name, result)
            return result

        # Layer 2 — YARA-like rules
        yara_score, yara_names, yara_threats, yara_mitre = self._yara.scan(data)
        result.yara_matches = yara_names

        # Layer 3 — Behavior analysis
        beh_score, beh_reasons, beh_flags, beh_mitre = self._behavior.analyze(data)
        result.behavior_flags = beh_flags

        # Layer 4 — Heuristics
        dlls, apis = try_pefile_analysis(file_path)
        if not dlls: dlls = extract_pe_imports_basic(data)
        result.imported_dlls = dlls

        h_score, h_reasons = self._heuristics(file_path, data,
                                               result.file_entropy,
                                               result.file_size,
                                               result.is_executable,
                                               dlls, apis)

        # Layer 5 — ML scorer
        ml_score = self._ml.score(data, result.file_size, result.is_executable, dlls)
        result.ml_score = ml_score

        # Combine scores with weights
        all_reasons = sig_reasons + beh_reasons + h_reasons
        raw = (
            sig_score  * 0.30 +
            yara_score * 0.25 +
            beh_score  * 0.20 +
            h_score    * 0.15 +
            ml_score   * 0.10
        )
        final = min(int(raw), 100)

        result.threat_score      = final
        result.threat_level      = ThreatLevel.from_score(final)
        result.detection_reasons = all_reasons
        result.threat_name       = self._pick_threat_name(
            yara_threats, sig_name, all_reasons, result.threat_level)
        result.category          = self._map_category(result.threat_name)

        # Merge MITRE IDs
        all_mitre = list(set(yara_mitre + beh_mitre))
        self._map_mitre(all_reasons, result.threat_name, result)
        result.technique_flags   = list(set(result.technique_flags + all_mitre))

        # Confidence from number of independent layers that fired
        layers_hit = sum([
            1 if sig_score > 0  else 0,
            1 if yara_score > 0 else 0,
            1 if beh_score > 0  else 0,
            1 if h_score > 0    else 0,
            1 if ml_score > 30  else 0,
        ])
        result.confidence = min(layers_hit / 5.0 + 0.1, 1.0)
        result.details    = "; ".join(all_reasons) if all_reasons else "No threats detected."
        return result


    # ── Layer helpers ─────────────────────────────────────────────────────────

    def _check_eicar(self, data: bytes, file_hash: str, r: ThreatResult) -> bool:
        eicar_hashes = {
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
        }
        hit = EICAR_SIGNATURE in data or file_hash in eicar_hashes
        if hit:
            r.threat_score=100; r.threat_level=ThreatLevel.CRITICAL
            r.threat_name="EICAR.TestFile"; r.category="TestFile"
            r.confidence=1.0; r.detection_reasons=["EICAR standard test file signature match"]
            r.technique_flags=["T1027 - Obfuscated Files or Information"]
            r.details=r.detection_reasons[0]
        return hit

    def _check_known_hash(self, file_hash: str, r: ThreatResult) -> bool:
        if file_hash and file_hash in KNOWN_MALICIOUS_HASHES:
            name = KNOWN_MALICIOUS_HASHES[file_hash]
            r.threat_score=95; r.threat_level=ThreatLevel.CRITICAL
            r.threat_name=name; r.category=self._map_category(name)
            r.confidence=1.0
            r.detection_reasons=[f"Known malicious hash: {name}"]
            r.details=r.detection_reasons[0]
            return True
        return False

    def _scan_byte_sigs(self, data: bytes) -> Tuple[int, List[str], str]:
        best=0; best_name=""; reasons=[]
        low = data.lower()
        for sig, name, sc in BYTE_SIGNATURES:
            if isinstance(name, str) and name and sig.lower() in low:
                reasons.append(f"Signature: {name} ({sig[:18].decode(errors='ignore')}…)")
                if sc > best: best=sc; best_name=name
        return best, reasons, best_name or "Malware.Signature"

    def _heuristics(self, path: str, data: bytes, entropy: float,
                    fsize: int, is_pe: bool,
                    dlls: List[str], apis: List[str]) -> Tuple[int, List[str]]:
        score=0; reasons=[]

        # Extension
        name = os.path.basename(path).lower()
        _, ext = os.path.splitext(name)
        if ext in DANGEROUS_EXTENSIONS:
            score+=20; reasons.append(f"Dangerous extension: {ext}")
        for pat in DOUBLE_EXT_PATTERNS:
            if name.endswith(pat):
                score+=35; reasons.append(f"Double extension masking: {pat}"); break
        if name.startswith(".") and ext in DANGEROUS_EXTENSIONS:
            score+=15; reasons.append("Hidden executable")

        # Entropy
        if fsize > 0:
            if entropy > 7.5:   score+=25; reasons.append(f"Very high entropy {entropy:.2f} — packed/encrypted")
            elif entropy > 7.0: score+=15; reasons.append(f"High entropy {entropy:.2f} — obfuscated")
            elif entropy > 6.5: score+=5;  reasons.append(f"Elevated entropy {entropy:.2f}")

        # PE imports
        if is_pe:
            susp_dlls = [d for d in dlls if d in SUSPICIOUS_DLLS]
            if len(susp_dlls)>=4: score+=20; reasons.append(f"{len(susp_dlls)} suspicious DLLs imported")
            elif len(susp_dlls)>=2: score+=10; reasons.append(f"{len(susp_dlls)} suspicious DLLs")
            bad_apis=["CreateRemoteThread","VirtualAllocEx","WriteProcessMemory",
                      "SetWindowsHookEx","RegSetValueEx","URLDownloadToFile"]
            hits=[a for a in apis if a in bad_apis]
            if len(hits)>=3: score+=30; reasons.append(f"Dangerous API combo: {', '.join(hits[:3])}")
            elif hits:        score+=10; reasons.append(f"Suspicious APIs: {', '.join(hits)}")

        # String patterns
        found=[p.decode(errors="ignore") for p in MALICIOUS_API_PATTERNS if p in data]
        if len(found)>=5:   score+=25; reasons.append(f"Multiple malicious strings: {', '.join(found[:3])}…")
        elif len(found)>=2: score+=15; reasons.append(f"Suspicious strings: {', '.join(found[:2])}")
        elif found:          score+=5;  reasons.append(f"Suspicious string: {found[0]}")

        # Script analysis
        low=data.lower()
        if ext in {".ps1",".psm1",".psd1"}:
            hits=[p.decode(errors="ignore").strip() for p in POWERSHELL_MALICIOUS if p.lower() in low]
            if len(hits)>=4: score+=35; reasons.append(f"Obfuscated PowerShell: {', '.join(hits[:3])}")
            elif len(hits)>=2: score+=20; reasons.append(f"Malicious PowerShell: {', '.join(hits[:2])}")
            elif hits: score+=10; reasons.append(f"PowerShell pattern: {hits[0]}")
        elif ext in {".vbs",".vbe",".js",".jse",".bat",".cmd",".hta"}:
            hits=[p.decode(errors="ignore").strip() for p in SCRIPT_MALICIOUS if p.lower() in low]
            if len(hits)>=4: score+=30; reasons.append(f"Malicious script patterns: {', '.join(hits[:3])}")
            elif len(hits)>=2: score+=20; reasons.append(f"Suspicious script: {', '.join(hits[:2])}")
            elif hits: score+=10; reasons.append(f"Script pattern: {hits[0]}")

        # File size
        if ext in {".exe",".dll",".sys"} and fsize < 5120:
            score+=15; reasons.append(f"Tiny executable ({fsize}B) — likely dropper")
        _, rext = os.path.splitext(path.lower())
        if rext in RANSOMWARE_EXTENSIONS:
            score+=50; reasons.append(f"Ransomware extension: {rext}")

        return min(score, 100), reasons

    # ── Naming & categorisation ───────────────────────────────────────────────

    def _pick_threat_name(self, yara_threats: List[str],
                          sig_name: str, reasons: List[str],
                          level: ThreatLevel) -> str:
        if yara_threats: return yara_threats[0]
        if sig_name and sig_name not in ("", "Malware.Signature"): return sig_name
        r = " ".join(reasons).lower()
        if "eicar"           in r: return "EICAR.TestFile"
        if "wannacry"        in r: return "Ransom.WannaCry"
        if "ransom"          in r: return "Ransom.Generic"
        if "cobalt"          in r: return "Backdoor.CobaltStrike"
        if "meterpreter"     in r: return "Backdoor.Meterpreter"
        if "keylogger"       in r: return "Spyware.Keylogger"
        if "coinminer"       in r: return "Trojan.CoinMiner"
        if "injection"       in r: return "Trojan.Injector"
        if "double extension"in r: return "Trojan.FakeExt"
        if "powershell"      in r: return "Trojan.PSDropper"
        if "packed"          in r: return "Packed.Unknown"
        if level == ThreatLevel.CRITICAL:   return "Malware.Critical"
        if level == ThreatLevel.DANGEROUS:  return "Malware.Dangerous"
        if level == ThreatLevel.SUSPICIOUS: return "Suspicious.Generic"
        return "Clean"

    def _map_category(self, threat_name: str) -> str:
        n = threat_name.lower()
        if "ransom"   in n: return "Ransomware"
        if "backdoor" in n: return "Backdoor"
        if "spyware"  in n: return "Spyware"
        if "worm"     in n: return "Worm"
        if "trojan"   in n: return "Trojan"
        if "packed"   in n: return "PUA"
        if "miner"    in n: return "Trojan"
        if "eicar"    in n: return "TestFile"
        if "clean"    in n: return "Clean"
        return "Malware"

    def _map_mitre(self, reasons: List[str], name: str,
                   r: ThreatResult) -> None:
        mapping = {
            "double extension":   "T1036 - Masquerading",
            "powershell":         "T1059.001 - PowerShell",
            "script":             "T1059.005 - Visual Basic",
            "packed":             "T1027 - Obfuscated Files/Information",
            "entropy":            "T1027 - Obfuscated Files/Information",
            "registry persist":   "T1547 - Boot/Logon Autostart",
            "urldownload":        "T1105 - Ingress Tool Transfer",
            "download":           "T1105 - Ingress Tool Transfer",
            "injection":          "T1055 - Process Injection",
            "keylogger":          "T1056 - Input Capture",
            "coinminer":          "T1496 - Resource Hijacking",
            "ransomware":         "T1486 - Data Encrypted for Impact",
            "credential":         "T1003 - Credential Dumping",
            "anti-vm":            "T1497 - Virtualization Evasion",
            "shadow":             "T1490 - Inhibit System Recovery",
        }
        joined = (" ".join(reasons) + " " + name).lower()
        for key, tid in mapping.items():
            if key in joined and tid not in r.technique_flags:
                r.technique_flags.append(tid)

    def add_safe_hash(self, h: str) -> None:
        self._known_safe.add(h)


# ── ProcessThreatAnalyzer ─────────────────────────────────────────────────────

class ProcessThreatAnalyzer:
    """Analyzes running processes for suspicious behavior."""

    SUSPICIOUS_NAMES = {
        "mimikatz","procdump","pwdump","fgdump","wce","meterpreter",
        "ncat","netcat","nc64","cobaltstrike","beacon","psexec",
        "wevtutil","vssadmin","bcdedit","cipher","sdelete",
    }

    def analyze_process(self, pid: int, name: str, exe_path: str,
                        cpu_percent: float, memory_mb: float,
                        connections: int) -> Tuple[int, List[str]]:
        score=0; reasons=[]
        clean = name.lower().replace(".exe","")

        if clean in self.SUSPICIOUS_NAMES:
            score+=80; reasons.append(f"Known malicious process: {name}")
        if cpu_percent > 90:
            score+=20; reasons.append(f"CPU {cpu_percent:.1f}%")
        elif cpu_percent > 70:
            score+=10; reasons.append(f"High CPU {cpu_percent:.1f}%")
        if memory_mb > 500:
            score+=10; reasons.append(f"Memory {memory_mb:.0f}MB")
        if connections > 50:
            score+=25; reasons.append(f"Connections: {connections}")
        elif connections > 20:
            score+=10; reasons.append(f"Many connections: {connections}")
        if exe_path:
            for sp in ["\\temp\\","\\tmp\\","\\appdata\\local\\temp\\",
                       "\\downloads\\","\\recycle"]:
                if sp in exe_path.lower():
                    score+=15; reasons.append(f"Suspicious path: {exe_path}"); break
        return min(score, 100), reasons
