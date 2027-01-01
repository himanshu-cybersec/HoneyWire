<div align="center">

# HoneyWire

**Real-Time Multi-Protocol Honeypot Sensor & Instant Telegram Threat Alerts**

![Version](https://img.shields.io/badge/version-v1.1.0-e11d48)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-WebSocket-009688?logo=fastapi&logoColor=white)
![Telegram](https://img.shields.io/badge/Telegram-Live%20Alerts-26A5E4?logo=telegram&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

*Built by **[Himanshu](https://github.com/himanshu-cybersec)***

</div>

---

## Overview

**HoneyWire** is a lightweight, self-hosted **cybersecurity honeypot sensor**. It deploys realistic decoy services on standard network ports (`SSH :22`, `Telnet :23`, `FTP :21`, `Web :80`), captures **100% real incoming traffic** (zero fake logs), identifies attacker IP **location & ISP**, and sends **instant anti-spam alerts to Telegram**.

All traps are **isolated passive emulators** — attacker commands are matched against safe static responses and **never executed** on your real machine.

---

## Screenshots

| Dark Mode (Full Dashboard) | Light Mode (Controls) | Light Mode (Live Feed) |
| :---: | :---: | :---: |
| <img src="assets/dark-mode.png" alt="Dark Mode Dashboard" width="320" /> | <img src="assets/light-mode-controls.png" alt="Light Mode Controls" width="320" /> | <img src="assets/light-mode-feed.png" alt="Light Mode Live Feed" width="320" /> |

---

## How It Works

```mermaid
flowchart LR
    A["Scanner / Attacker"] -->|"Port 21 / 22 / 23 / 80"| B["HoneyWire Decoy Services"]
    B --> C["Classifier & IP Geo/ISP Intel"]
    C --> D[("SQLite Event Store")]
    C -->|"Live WebSocket"| E["Web Dashboard"]
    C -->|"Anti-Spam Rate Limiter"| F["Telegram Bot Alert"]
```

---

## Key Features

| Feature | Description |
| --- | --- |
| **SSH Decoy (`:22`)** | Presents a customizable OpenSSH banner and records connection & scanner probes. |
| **Telnet Decoy (`:23`)** | Interactive stateful Linux shell (`cd`, `ls`, `pwd`, `cat`, `whoami`, `uname -a`) — zero real execution. |
| **FTP Decoy (`:21`)** | Realistic `vsFTPd 3.0.5` decoy capturing `USER`/`PASS` login attempts & probes. |
| **Web Admin Decoy (`:80`)** | Realistic login portal capturing credentials, SQLi/XSS payloads, and `/.env` scans. |
| **Custom Server Identity** | Edit hostname, SSH banner, and web portal title live from the dashboard. |
| **Telegram Alerts** | Real-time push alerts with IP, Country/City/ISP, severity, and anti-spam cooldown. |
| **Dark / Light Mode** | Smooth circular bulb light-wave transition animation with saved preference. |
| **Live Scrollable Feed** | Fixed-height real-time intrusion log with port filter (`All Ports`, SSH, Telnet, FTP, Web), CSV/JSON export, and toast notifications. |

---

## Quick Start

### Windows (One-Click)
Double-click **`start.bat`**, then open **`http://127.0.0.1:8000`**.

### Manual Setup (Windows / Linux / macOS)
```bash
git clone https://github.com/himanshu-cybersec/HoneyWire.git
cd HoneyWire

python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate

pip install -r requirements.txt
python run.py
```

- **Dashboard:** `http://127.0.0.1:8000` *(private localhost)*
- **Web Admin Decoy:** `http://127.0.0.1` *(port `80`)*

---

## Telegram Alerts Setup

1. Open Telegram and message **`@BotFather`** → send `/newbot` → copy your **Bot Token**.
2. Press **Start** on your new bot.
3. Message **`@userinfobot`** → copy your **Chat ID**.
4. In HoneyWire, paste both fields, switch **Enabled** ON, click **Save**, and verify with **Test Alert**.

> **Privacy note:** Your Bot Token and Chat ID are stored locally in `data/shadowtrap.db`, which is excluded via `.gitignore`.

---

## Testing in Your Own Lab

From another machine (such as a Kali Linux VM) on your own authorized lab network, replace `<SENSOR_IP>` with the host IP:

```bash
nmap -sV -p 21,22,23,80 <SENSOR_IP>
ssh admin@<SENSOR_IP>
nc <SENSOR_IP> 23
nc <SENSOR_IP> 21
curl -i http://<SENSOR_IP>/.env
```

Every probe appears immediately in the **Live Intrusion Stream** and triggers a **Telegram alert**.

---

## API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/overview` | Full snapshot of trap status, stats, analytics, recent events & config |
| `GET` | `/api/analytics` | Top source IPs, usernames, passwords & service breakdown |
| `GET` | `/api/sessions` | Recent interactive sessions (`limit` query param, max `200`) |
| `GET` | `/api/sessions/{session_id}` | Full transcript & metadata for a single session |
| `GET` | `/api/export?format=csv\|json` | Export up to 500 captured events as CSV or JSON |
| `GET` | `/api/config` | Read public sensor & trap settings |

---

## Project Structure

```text
HoneyWire/
├── app/
│   ├── __init__.py   # Package version (v1.1.0)
│   ├── core.py       # Config, SQLite DB, classifier, IP intel & Telegram sender
│   ├── traps.py      # Asyncio SSH (:22), Telnet (:23), FTP (:21) & Web (:80) decoys
│   └── main.py       # FastAPI server, REST API & WebSocket stream
├── static/
│   ├── index.html    # Control dashboard markup
│   ├── style.css     # Dark/Light themes, glow toggles & transitions
│   └── app.js        # Live WebSocket updates, toasts & bulb theme wave
├── assets/           # README screenshots
├── run.py            # CLI launcher
├── start.bat         # Windows double-click launcher
├── requirements.txt  # Python dependencies
├── LICENSE           # MIT License
└── README.md
```

---

## Changelog

- **`v1.1.0`** — Added FTP (`:21`) decoy trap (`vsFTPd 3.0.5`), port filter (`All Ports`), CSV/JSON export, persisted IP Geo/ISP metadata in SQLite across refreshes, responsive lightbulb toggle spacing, and fixed Server identity toggle label
- **`v1.0.0`** — Initial public release (SSH `:22`, Telnet `:23`, and Web `:80` decoys, custom server identity, IP Geo/ISP lookup, Telegram alerts with anti-spam cooldown, Dark/Light bulb transition UI, fixed-height live intrusion stream)

---

## Disclaimer

HoneyWire is built strictly for **educational, research, and defensive cybersecurity purposes**. Deploy only on systems and networks you own or have explicit authorization to monitor.

---

## Author

**Himanshu** — [@himanshu-cybersec](https://github.com/himanshu-cybersec)  
Released under the [MIT License](LICENSE).
