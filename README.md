# NetScope — Local Network Radar & Defensive Security Monitor

**NetScope** is a Windows desktop **Local Network Radar & Blue-Team Security Monitoring Tool** built with **Python, FastAPI, WebSockets, `pywebview`, and `pystray`**. It provides real-time LAN visibility, multi-layer device fingerprinting, Gateway MAC integrity (MITM / ARP spoofing) detection, and on-demand local port inspection inside a sharp, dark tactical interface.

---

## Key Features

- **Resilient Dual-Mode Engine (`backend/capabilities.py`):**
  - **Pro Mode (Admin + Npcap):** Direct Scapy Layer-2 ARP discovery and high-accuracy gateway integrity monitoring.
  - **Light Mode (No Admin / No Npcap):** Automatic, crash-free fallback using a parallel asynchronous ping sweep + Windows `arp -a` parsing, accompanied by a non-intrusive upgrade guide in the UI.
- **Multi-Layer Device Fingerprinting (`backend/scanner.py`):**
  - **OUI Vendor Lookup:** Resolves hardware manufacturers from MAC prefixes.
  - **Randomized MAC Detection:** Inspects the IEEE locally-administered bit (2nd hex character in `2, 6, A, E`) and badges modern mobile devices as `Randomized MAC (Mobile)` instead of generic `Unknown`.
  - **Hostname & mDNS / Bonjour Resolution:** Combines a background `zeroconf` listener with reverse DNS (`socket.gethostbyaddr`) to surface real device names (e.g., `iPhone-Wan.local`).
  - **AP Isolation Auto-Detector:** Detects when a Wi-Fi network isolates peers (only local host + gateway visible) and surfaces an `AP ISOLATION LIKELY ACTIVE` badge.
  - **Persistent Trust Registry:** Mark known devices as `Trusted` in local `devices.json`.
- **Blue-Team Anomaly & MITM Detector (`backend/defender.py`):**
  - Alerts when new, untrusted MAC addresses join the LAN.
  - Continuously monitors Gateway MAC stability and broadcasts high-priority `MITM / ARP SPOOFING DETECTED` alerts over WebSocket if the Gateway MAC changes or another host claims the Gateway MAC.
- **Fast Async Local Port Checker (`backend/portscan.py`):**
  - On-demand asynchronous TCP connect check on 10 common local service ports (`21, 22, 23, 53, 80, 443, 445, 3389, 8080, 8443`) with service labels and latency reporting.
- **Tactical Radar UI & Native Desktop Shell (`frontend/`, `app.py`):**
  - Swiss/Brutalist dark tactical interface (`#090B0E` / `#00E5A0` / `#F5FF00` / `#FF2A2A`, `JetBrains Mono` + `Inter`).
  - Interactive HTML5 Canvas Radar with smooth sweep animation, Gateway at center, and clickable orbiting host nodes.
  - Native desktop window (`pywebview`) + Windows System Tray (`pystray`) with `Open Radar`, `Scan Now`, and `Quit`.

---

## Architecture

```text
netscope/
├── app.py                  # Native pywebview desktop window + pystray System Tray + Uvicorn launcher
├── start_admin.bat         # UAC-elevated launcher for Pro Mode
├── install.ps1             # 1-line Windows PowerShell installer
├── uninstall.ps1           # 1-line Windows PowerShell uninstaller
├── requirements.txt        # Python dependencies
├── backend/
│   ├── capabilities.py     # Admin + Npcap detection & Pro/Light mode selection
│   ├── scanner.py          # Dual-mode LAN discovery, OUI, Randomized MAC, mDNS, AP Isolation
│   ├── defender.py         # Gateway MAC integrity / MITM & unknown-device alert engine
│   ├── portscan.py         # Async local TCP port checker
│   └── server.py           # FastAPI REST API + real-time WebSocket broadcaster
└── frontend/
    ├── index.html          # Tactical Radar dashboard layout
    ├── style.css           # Dark Swiss/Brutalist theme
    └── app.js              # Interactive HTML5 Canvas radar + live WebSocket UI
```

---

## 1-Line PowerShell Install (Windows)

Run in PowerShell to install NetScope into `%LOCALAPPDATA%\NetScope` and create a Desktop shortcut:

```powershell
irm https://raw.githubusercontent.com/itsmewannn/netscope/main/install.ps1 | iex
```

To uninstall cleanly:

```powershell
irm https://raw.githubusercontent.com/itsmewannn/netscope/main/uninstall.ps1 | iex
```

---

## Manual Setup & Pro Mode (Npcap + Admin)

1. **Clone the repository:**
   ```powershell
   git clone https://github.com/itsmewannn/netscope.git
   cd netscope
   ```
2. **Create a Python 3.11/3.12 virtual environment and install dependencies:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
3. **(Optional for Pro Mode) Install Npcap:**
   - Download Npcap from [https://npcap.com/#download](https://npcap.com/#download).
   - During installation, check **Install Npcap in WinPcap API-compatible Mode**.
4. **Launch NetScope:**
   - **Pro Mode (Recommended):** Double-click `start_admin.bat` (requests UAC elevation).
   - **Light Mode / Dev:** Run `.\.venv\Scripts\python.exe app.py` (or `--headless` to serve only on `http://127.0.0.1:8010`).

---

## Technical Limitations

- **AP / Client Isolation:** Many public, guest, and campus Wi-Fi networks enable Wireless Client Isolation (AP Isolation), preventing peer-to-peer Layer-2 discovery. NetScope detects this condition and displays an `AP ISOLATION LIKELY ACTIVE` indicator.
- **MAC Address Randomization:** Modern iOS, Android, and Windows devices rotate locally-administered MAC addresses per SSID for privacy. NetScope identifies these via the locally-administered bit and badges them as `Randomized MAC (Mobile)`.
- **Enterprise Wi-Fi & DAI (Dynamic ARP Inspection):** Managed enterprise switches with DAI, VLAN segmentation, or strict firewall rules may limit ARP/ICMP visibility to the local broadcast domain.
- **Passive Integrity Detection:** Gateway MAC monitoring detects ARP anomalies visible from the local host's network segment and relies on establishing a clean initial gateway baseline.

---

## Disclaimer

> **Educational & Authorized Local Lab Use Only.**  
> NetScope is a strictly defensive network visibility and security monitoring tool designed for personal home labs, cybersecurity study, and networks you own or have explicit permission to monitor. Do not scan or monitor networks without authorization.
