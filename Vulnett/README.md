# 🚀 Vulnett Security Scanner

A portable, cross-platform autonomous security engine. Built for security professionals to perform rapid, automated surface audits with ZERO configuration.

## 🌟 Key Features
- **Self-Healing Environment**: Setup scripts automatically detect and repair corrupted virtual environments.
- **Zero-Symlink Design**: Uses `--copies` for 100% portability on restricted filesystems (VM Shared Folders, FAT32, etc.).
- **One-Click Deployment**: Zero-manual-setup scripts for Linux (`.sh`) and Windows (`.ps1`).
- **Intelligence Dashboard**: Real-time web interface for monitoring scan progress and correlating findings.
- **Advanced PDF Reporting**: Generates premium, client-ready PDF audits with remediation insights.
- **Asset Discovery**: Standard top-1000 port scanning and service fingerprinting.
- **Dynamic Orchestration**: Built-in port conflict resolution and ngrok tunnel automation.

---

## 🛠️ Quick Start

### 🐧 Linux (Kali, Ubuntu, Debian)
```bash
chmod +x setup.sh
./setup.sh
source .venv/bin/activate
python3 scanner.py
```

### 🪟 Windows (Powershell)
```powershell
Set-ExecutionPolicy Bypass -Scope Process
.\setup.ps1
.\.venv\Scripts\Activate.ps1
python scanner.py
```

---

## 🏗️ Requirements
- **System**: Python 3.8+, Nmap, Nuclei.
- **Network**: Internet access for Nuclei template updates and optional ngrok tunneling.

---

## 📂 Architecture
- `scanner.py`: Autonomous engine & Flask orchestration.
- `setup.ps1` / `setup.sh`: Environment bootstrap scripts.
- `static / templates`: Modern, high-fidelity UI system.
- `requirements.txt`: Python package registry.

---
&copy; 2026 Vulnett Security Systems. Enterprise Grade Portability.
