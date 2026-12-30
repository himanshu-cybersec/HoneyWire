# HoneyWire `v1.0.0`

A simple, real-time **Honeypot Sensor** that runs decoy services (`SSH`, `Telnet`, `Web`) and sends instant **Telegram alerts** when someone connects or attacks.

![Version](https://img.shields.io/badge/version-v1.0.0-e11d48)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

*Built by **Himanshu***

## What It Does
- Runs **3 realistic decoy servers** on standard ports:
  - **SSH (`:22`)** — captures scanners & banner probes
  - **Telnet (`:23`)** — fake Ubuntu shell (never executes real commands)
  - **Web Admin (`:80`)** — fake login page capturing credentials & scans
- **Custom Server Identity** — change hostname, SSH banner & web title from the UI
- **Telegram Alerts** — instant notifications with attacker IP, location & payload
- **Dark & Light Mode** — toggle anytime with the top-right bulb icon

## Quick Start
Double-click **`start.bat`**, or run:
```powershell
pip install -r requirements.txt
python run.py
```
Open **`http://127.0.0.1:8000`**.

## Setup Telegram Alerts
1. Create a bot with **`@BotFather`** and copy the **Bot Token**.
2. Get your **Chat ID** from **`@userinfobot`**.
3. Paste both into HoneyWire, switch **Enabled** ON, and click **Save**.

## Folder Structure
```text
HoneyWire/
├── app/
│   ├── main.py       # Web server & live WebSocket API
│   ├── traps.py      # SSH, Telnet & Web decoy services
│   └── core.py       # Config, SQLite DB, IP lookup & Telegram alerts
├── static/           # UI (index.html, style.css, app.js)
├── run.py            # Launcher
├── start.bat         # Windows one-click start
├── requirements.txt
├── LICENSE           # MIT License
└── README.md
```

## Disclaimer
For **educational and defensive use only**. Deploy only on networks you own or have permission to monitor.
