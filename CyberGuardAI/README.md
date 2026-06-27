# CyberGuard AI

> AI-powered Windows desktop security software built with Python and PyQt6.

![Python](https://img.shields.io/badge/Python-3.13+-blue?style=flat-square&logo=python)
![PyQt6](https://img.shields.io/badge/PyQt6-6.6+-green?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows-blue?style=flat-square&logo=windows)
![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)

---

## Overview

CyberGuard AI is a defensive-only desktop security application for Windows that combines real-time file monitoring, process analysis, network inspection, and USB protection under a single clean interface modelled after Windows Security.

**This software is strictly defensive. It contains no offensive, malware creation, or exploitation capabilities.**

---

## Features

| Module | What it does |
|---|---|
| **Real-time protection** | Watches Downloads, Desktop, Temp for new/modified executables |
| **AI threat engine** | Scores files 0–100 using entropy, PE imports, string patterns, extension analysis |
| **Virus & threat scan** | Quick, Full, Folder, USB, and Custom scan modes |
| **Process monitor** | Detects suspicious CPU/RAM/connection patterns in running processes |
| **Network monitor** | Flags connections to suspicious ports and IP ranges |
| **USB protection** | Auto-scans removable drives on insertion, detects autorun/hidden files |
| **Quarantine vault** | Encrypted (Fernet) file isolation with restore and permanent delete |
| **Security advisor** | AI-generated plain-language explanations for every detected threat |
| **Protection history** | Full audit log of all quarantined items with metadata |

---

## Screenshots

> Run the app to see the interface — Windows Security-inspired dark theme with warm grey tones, clean typography, and real-time data.

---

## Requirements

- Windows 10 / 11
- Python 3.13+

---

## Installation

```bash
git clone https://github.com/anishishotasff/cyber-security-AI.git
cd cyber-security-AI
pip install -r requirements.txt
python main.py
```

Or double-click `run.bat`.

---

## Dependencies

```
PyQt6
psutil
watchdog
pefile
pywin32
scikit-learn
numpy
cryptography
Pillow
plyer
```

---

## Project Structure

```
CyberGuardAI/
├── main.py                  # Entry point
├── app_controller.py        # Central orchestrator
├── requirements.txt
├── run.bat
│
├── ui/                      # All PyQt6 views and theme
│   ├── theme.py
│   ├── widgets.py
│   ├── main_window.py
│   ├── dashboard.py
│   ├── scan_view.py
│   ├── quarantine_view.py
│   ├── usb_view.py
│   ├── process_view.py
│   ├── network_view.py
│   ├── ai_assistant_view.py
│   └── settings_view.py
│
├── ai_engine/               # Threat analysis engine
│   └── threat_analyzer.py
│
├── scanner/                 # Scan + monitor modules
│   ├── file_scanner.py
│   ├── realtime_monitor.py
│   ├── process_monitor.py
│   └── network_monitor.py
│
├── usb_monitor/             # USB detection + scanning
│   ├── usb_detector.py
│   └── usb_scanner.py
│
├── quarantine/              # Encrypted quarantine vault
│   └── quarantine_manager.py
│
├── database/                # SQLite persistence layer
│   └── db_manager.py
│
├── notifications/           # Toast + sound alerts
│   └── notifier.py
│
└── models/                  # Trained ML models (Phase 4)
```

---

## Threat Detection

The AI engine analyses files across multiple dimensions:

- **Entropy** — high entropy indicates packed or encrypted content
- **PE imports** — flags dangerous API combinations (CreateRemoteThread, VirtualAllocEx, etc.)
- **String patterns** — scans for malicious API names, registry paths, download URLs
- **Extension masking** — detects double extensions like `invoice.pdf.exe`
- **File size anomalies** — tiny executables often indicate droppers
- **Ransomware extensions** — `.locked`, `.wncry`, `.cerber`, etc.

Risk scores map to:

| Score | Level |
|---|---|
| 0–24 | Safe |
| 25–49 | Suspicious |
| 50–74 | Dangerous |
| 75–100 | Critical |

---

## License

MIT — see [LICENSE](LICENSE) for details.

---

## Disclaimer

CyberGuard AI is a defensive security tool intended for educational and personal protection purposes. It does not contain any malware, exploits, or offensive security capabilities.
