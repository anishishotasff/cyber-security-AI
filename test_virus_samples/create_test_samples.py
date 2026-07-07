"""
CyberGuard AI — Test Virus Sample Creator
==========================================
Run this script to generate safe test virus samples.
These files LOOK like malware to scanners but are completely harmless.

Usage:
    python create_test_samples.py

Then copy the generated files to a USB drive and plug it in
to test CyberGuard AI's USB detection.
"""

import os
import struct

OUTPUT_DIR = os.path.dirname(os.path.abspath(__file__))


def create_eicar():
    """
    Standard EICAR test file — recognized by all antivirus programs.
    This is the official industry-standard AV test string.
    """
    # The EICAR test string (safe — this is public domain)
    eicar = (
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )
    path = os.path.join(OUTPUT_DIR, "eicar_test.com")
    with open(path, "wb") as f:
        f.write(eicar)
    print(f"[+] Created EICAR test file: {path}")
    return path


def create_fake_trojan():
    """
    A fake .exe that contains malware-like strings but does nothing harmful.
    Has MZ header + suspicious API strings to trigger heuristic detection.
    """
    # Minimal PE-like header (MZ magic) + suspicious strings
    data = bytearray()

    # MZ header (DOS stub)
    data += b"MZ"
    data += b"\x90\x00" * 30  # padding
    data += b"\x00" * 60

    # Suspicious API strings that real malware uses
    # These trigger the string pattern scanner in ThreatAnalyzer
    suspicious_strings = [
        b"CreateRemoteThread",
        b"VirtualAllocEx",
        b"WriteProcessMemory",
        b"URLDownloadToFile",
        b"cmd.exe /c",
        b"powershell -enc",
        b"HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        b"InternetConnect",
        b"RegSetValueEx",
        b"WinExec",
        b"ShellExecute",
        b"base64",
    ]

    for s in suspicious_strings:
        data += s + b"\x00"

    # Suspicious DLL names to trigger PE import checks
    dll_names = [
        b"WININET.DLL\x00",
        b"URLMON.DLL\x00",
        b"WS2_32.DLL\x00",
        b"CRYPT32.DLL\x00",
        b"ADVAPI32.DLL\x00",
        b"KERNEL32.DLL\x00",
    ]
    for d in dll_names:
        data += d

    # Add high-entropy block (simulates packed/encrypted payload)
    import random
    random.seed(42)
    data += bytes([random.randint(0, 255) for _ in range(4096)])

    path = os.path.join(OUTPUT_DIR, "fake_trojan.exe")
    with open(path, "wb") as f:
        f.write(bytes(data))
    print(f"[+] Created fake trojan: {path}")
    return path


def create_double_extension():
    """
    A file masquerading as a PDF but with .exe extension.
    Tests the double-extension detection.
    """
    data = bytearray()
    data += b"MZ"  # MZ header
    data += b"\x90\x00" * 30
    data += b"This file pretends to be a PDF document\x00"
    data += b"CreateRemoteThread\x00"
    data += b"powershell\x00"

    path = os.path.join(OUTPUT_DIR, "invoice_2024.pdf.exe")
    with open(path, "wb") as f:
        f.write(bytes(data))
    print(f"[+] Created double-extension test: {path}")
    return path


def create_fake_ransomware():
    """
    A file with a known ransomware extension (.wncry = WannaCry).
    Tests ransomware extension detection.
    """
    data = b"WANNACRY_TEST_FILE_SAFE\x00This file is for testing only.\x00"
    path = os.path.join(OUTPUT_DIR, "my_documents.wncry")
    with open(path, "wb") as f:
        f.write(data)
    print(f"[+] Created fake ransomware extension file: {path}")
    return path


def create_autorun():
    """
    Creates an autorun.inf file — classic USB autorun attack vector.
    """
    content = """[AutoRun]
open=fake_trojan.exe
action=Open folder to view files
label=USB Drive
icon=fake_trojan.exe
"""
    path = os.path.join(OUTPUT_DIR, "autorun.inf")
    with open(path, "w") as f:
        f.write(content)
    print(f"[+] Created autorun.inf: {path}")
    return path


def create_fake_vbs_script():
    """
    A VBScript file with suspicious content patterns.
    """
    content = """' TEST FILE - CyberGuard AI Detection Test
' This VBScript contains suspicious patterns for testing

' Simulated malware patterns (safe - does nothing)
Dim strCommand
strCommand = "cmd.exe /c echo test"

' These strings trigger detection
' CreateObject("WScript.Shell")
' powershell -ExecutionPolicy Bypass
' HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run

WScript.Echo "CyberGuard AI Test - If you see this, the script ran"
"""
    path = os.path.join(OUTPUT_DIR, "test_script.vbs")
    with open(path, "w") as f:
        f.write(content)
    print(f"[+] Created fake VBS script: {path}")
    return path


def create_packed_exe():
    """
    An executable with very high entropy (simulates packed/encrypted malware).
    """
    import random
    import math

    random.seed(0xDEADBEEF)

    # MZ header
    data = bytearray(b"MZ" + b"\x90\x00" * 30 + b"\x00" * 60)

    # High-entropy block — entropy close to 8.0 (maximum)
    # Real packed malware has entropy > 7.5
    high_entropy = bytes([random.randint(0, 255) for _ in range(8192)])
    data += high_entropy

    path = os.path.join(OUTPUT_DIR, "packed_installer.exe")
    with open(path, "wb") as f:
        f.write(bytes(data))

    # Verify entropy
    freq = {}
    for b in high_entropy:
        freq[b] = freq.get(b, 0) + 1
    n = len(high_entropy)
    entropy = -sum((c / n) * math.log2(c / n) for c in freq.values())
    print(f"[+] Created packed exe (entropy={entropy:.2f}): {path}")
    return path


if __name__ == "__main__":
    print("=" * 60)
    print("  CyberGuard AI — Test Virus Sample Creator")
    print("=" * 60)
    print(f"Output directory: {OUTPUT_DIR}")
    print()

    files = []
    files.append(create_eicar())
    files.append(create_fake_trojan())
    files.append(create_double_extension())
    files.append(create_fake_ransomware())
    files.append(create_autorun())
    files.append(create_fake_vbs_script())
    files.append(create_packed_exe())

    print()
    print("=" * 60)
    print(f"  Done! Created {len(files)} test files.")
    print()
    print("  HOW TO TEST USB DETECTION:")
    print("  1. Copy ALL files from this folder to your USB drive")
    print("  2. Plug the USB into your computer")
    print("  3. CyberGuard AI will automatically scan and detect threats")
    print("  4. Check the 'Device security' tab in CyberGuard AI")
    print("=" * 60)
