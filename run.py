"""HoneyWire CLI launcher."""

from __future__ import annotations

import argparse
import threading
import time
import webbrowser

import uvicorn

from app.core import CONFIG

BANNER = r"""
  _   _                       __        ___
 | | | | ___  _ __   ___ _   _\ \      / (_)_ __ ___
 | |_| |/ _ \| '_ \ / _ \ | | |\ \ /\ / /| | '__/ _ \
 |  _  | (_) | | | |  __/ |_| | \ V  V / | | | |  __/
 |_| |_|\___/|_| |_|\___|\__, |  \_/\_/  |_|_|  \___|
                         |___/
  Real-Time Honeypot Sensor & Telegram Threat Alerts
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Start HoneyWire Honeypot Sensor")
    parser.add_argument("--host", default=CONFIG.dashboard_host)
    parser.add_argument("--port", type=int, default=CONFIG.dashboard_port)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    url = f"http://{args.host}:{args.port}"
    print(BANNER)
    print(f"  Dashboard   : {url}")
    print(f"  SSH Trap    : 0.0.0.0:{CONFIG.ssh_port}")
    print(f"  Telnet Trap : 0.0.0.0:{CONFIG.telnet_port}")
    print(f"  FTP Trap    : 0.0.0.0:{CONFIG.ftp_port}")
    web_url = "http://127.0.0.1" if CONFIG.web_port == 80 else f"http://127.0.0.1:{CONFIG.web_port}"
    print(f"  Web Decoy   : {web_url}")
    print("  Press CTRL+C to stop.\n")

    if not args.no_browser:
        threading.Thread(target=lambda: (time.sleep(1.2), webbrowser.open(url)), daemon=True).start()

    uvicorn.run("app.main:app", host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
