"""HoneyWire core module: config, SQLite store, classifier, IP intel, and Telegram alerts."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "shadowtrap.db"


@dataclass(frozen=True)
class TrapConfig:
    dashboard_host: str = os.getenv("SHADOWTRAP_HOST", "127.0.0.1")
    dashboard_port: int = int(os.getenv("SHADOWTRAP_PORT", "8000"))
    bind_host: str = os.getenv("SHADOWTRAP_TRAP_HOST", "0.0.0.0")
    ssh_port: int = int(os.getenv("SHADOWTRAP_SSH_PORT", "22"))
    telnet_port: int = int(os.getenv("SHADOWTRAP_TELNET_PORT", "23"))
    ftp_port: int = int(os.getenv("SHADOWTRAP_FTP_PORT", "21"))
    web_port: int = int(os.getenv("SHADOWTRAP_WEB_PORT", "80"))
    ssh_banner: str = os.getenv("SHADOWTRAP_SSH_BANNER", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")
    sensor_name: str = os.getenv("SHADOWTRAP_SENSOR", "local-sensor-01")


CONFIG = TrapConfig()

DEFAULT_SETTINGS: dict[str, Any] = {
    "traps_enabled": {"ssh": True, "telnet": True, "ftp": True, "web": True},
    "server_hostname": "prod-app-02",
    "ssh_banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
    "web_portal_title": "Gateway Management Console",
    "web_portal_subtitle": "Firmware v4.2.1 • Authorized Personnel Only",
    "telegram_enabled": False,
    "telegram_bot_token": "",
    "telegram_chat_id": "",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --- Payload Classifier ---

_RULES: list[tuple[str, str, int, re.Pattern[str]]] = [
    ("SQL Injection", "critical", 92, re.compile(r"(union\s+select|or\s+1\s*=\s*1|'--|\bdrop\s+table\b|\binformation_schema\b|\bsleep\(\d+\))", re.I)),
    ("Malware Dropper", "critical", 95, re.compile(r"\b(wget|curl|tftp|nc\s+-e|bash\s+-i|python.*socket|chmod\s+\+x|/tmp/)\b", re.I)),
    ("XSS Probe", "high", 78, re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<svg)", re.I)),
    ("Path Traversal", "high", 82, re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini)", re.I)),
    ("Sensitive File Scan", "high", 74, re.compile(r"(\.env|\.git|wp-login|phpmyadmin|config\.php|backup\.sql|id_rsa|actuator)", re.I)),
    ("Privilege / Recon", "medium", 56, re.compile(r"\b(whoami|uname|id|passwd|sudo|cat\s+/etc|netstat|ps\s+aux|ifconfig|ip\s+a|ls\s+-la)\b", re.I)),
]


def classify_event(*, service: str, event_type: str, payload: str = "", username: str = "", password: str = "") -> tuple[str, str, int]:
    combined = f"{payload} {username} {password}".strip()
    for category, severity, score, pattern in _RULES:
        if pattern.search(combined):
            return category, severity, score
    if event_type == "auth_attempt":
        return "Credential Brute Force", "high", 72
    if event_type == "shell_command":
        return "Shell Activity", "medium", 58
    if event_type == "http_scan":
        return "Web Recon", "medium", 48
    if service == "ssh":
        return "SSH Probe", "medium", 52
    if service == "ftp":
        return "FTP Probe", "medium", 50
    return "Port Probe", "low", 30


# --- IP Geo / ISP Intelligence ---

_cache_lock = threading.Lock()
_ip_cache: dict[str, dict[str, str]] = {}


def lookup_ip(ip: str, timeout: float = 2.5) -> dict[str, str]:
    clean = (ip or "").strip()
    if not clean:
        return {"label": "Unknown", "country": "", "city": "", "isp": ""}
    try:
        addr = ipaddress.ip_address(clean)
        if addr.is_loopback:
            return {"label": "Localhost", "country": "LOCAL", "city": "", "isp": "Loopback"}
        if addr.is_private or addr.is_link_local:
            return {"label": "LAN / Private", "country": "LAN", "city": "", "isp": "Local Network"}
    except ValueError:
        return {"label": "Unknown", "country": "", "city": "", "isp": ""}

    with _cache_lock:
        if clean in _ip_cache:
            return _ip_cache[clean]

    result = {"label": "Public IP", "country": "", "city": "", "isp": ""}
    try:
        req = urllib.request.Request(f"http://ip-api.com/json/{clean}?fields=status,countryCode,city,isp", headers={"User-Agent": "HoneyWire/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if data.get("status") == "success":
                cc, city, isp = data.get("countryCode", ""), data.get("city", ""), data.get("isp", "")
                label = ", ".join(p for p in (city, cc) if p) or cc or "Public IP"
                result = {"label": label, "country": cc, "city": city, "isp": isp}
    except Exception:
        pass

    with _cache_lock:
        if len(_ip_cache) > 2000:
            _ip_cache.clear()
        _ip_cache[clean] = result
    return result


# --- Telegram Alerts & Rate Limiter ---

_rate_lock = threading.Lock()
_last_alert_ts: dict[tuple[str, str], float] = {}
ALERT_COOLDOWN_SEC = 12.0


def should_send_alert(source_ip: str, service: str) -> bool:
    key = (source_ip, service)
    now = time.monotonic()
    with _rate_lock:
        if now - _last_alert_ts.get(key, 0.0) < ALERT_COOLDOWN_SEC:
            return False
        _last_alert_ts[key] = now
        if len(_last_alert_ts) > 2000:
            _last_alert_ts.clear()
        return True


def send_telegram_message(bot_token: str, chat_id: str, text: str, timeout: float = 8.0) -> tuple[bool, str]:
    token, cid = (bot_token or "").strip(), (chat_id or "").strip()
    if not token or not cid:
        return False, "Bot Token and Chat ID are required."
    payload = json.dumps({"chat_id": cid, "text": text, "disable_web_page_preview": True}).encode("utf-8")
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="ignore"))
            return (True, "Alert sent to Telegram!") if body.get("ok") else (False, str(body.get("description", "Telegram error")))
    except urllib.error.HTTPError as exc:
        try:
            return False, str(json.loads(exc.read().decode("utf-8", errors="ignore")).get("description", f"HTTP {exc.code}"))
        except Exception:
            return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, str(exc)


def format_attack_alert(ev: dict[str, Any]) -> str:
    geo = (ev.get("meta") or {}).get("geo") or {}
    geo_line = ""
    if geo.get("label"):
        geo_line = geo["label"] + (f" ({geo['isp']})" if geo.get("isp") and geo.get("country") not in ("LOCAL", "LAN") else "")
    lines = [
        f"🚨 HoneyWire [{ev.get('severity', 'info').upper()}]",
        f"Trap: {ev.get('service', '').upper()} | {ev.get('category', '')}",
        f"IP: {ev.get('source_ip', '')}" + (f" — {geo_line}" if geo_line else ""),
    ]
    if ev.get("username") or ev.get("password"):
        lines.append(f"Creds: {ev.get('username', '')} : {ev.get('password', '')}")
    if ev.get("payload"):
        lines.append(f"Payload: {ev.get('payload', '')[:300]}")
    lines.append(f"Time: {ev.get('created_at', '')}")
    return "\n".join(lines)


# --- SQLite Stores ---

class _SQLiteBase:
    def __init__(self, path: Path = DB_PATH) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


class SettingsStore(_SQLiteBase):
    def __init__(self, path: Path = DB_PATH) -> None:
        super().__init__(path)
        with self._lock, self._connect() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            for k, v in DEFAULT_SETTINGS.items():
                conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, json.dumps(v)))

    def get_all(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
        data = json.loads(json.dumps(DEFAULT_SETTINGS))
        for r in rows:
            try:
                data[r["key"]] = json.loads(r["value"])
            except Exception:
                data[r["key"]] = r["value"]
        return data

    def update(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            for k, v in updates.items():
                if k in DEFAULT_SETTINGS:
                    conn.execute(
                        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (k, json.dumps(v)),
                    )
        return self.get_all()


class EventStore(_SQLiteBase):
    def __init__(self, path: Path = DB_PATH) -> None:
        super().__init__(path)
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY, sensor TEXT NOT NULL, service TEXT NOT NULL,
                    source_ip TEXT NOT NULL, source_port INTEGER DEFAULT 0,
                    username TEXT DEFAULT '', password TEXT DEFAULT '',
                    transcript TEXT DEFAULT '[]', event_count INTEGER DEFAULT 0,
                    max_severity TEXT DEFAULT 'low', started_at TEXT NOT NULL, ended_at TEXT DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT DEFAULT '',
                    sensor TEXT NOT NULL, service TEXT NOT NULL, event_type TEXT NOT NULL,
                    category TEXT NOT NULL, severity TEXT NOT NULL, risk_score INTEGER DEFAULT 30,
                    source_ip TEXT NOT NULL, source_port INTEGER DEFAULT 0,
                    username TEXT DEFAULT '', password TEXT DEFAULT '',
                    payload TEXT DEFAULT '', meta TEXT DEFAULT '{}', created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC);
                """
            )

    def create_session(self, *, sensor: str, service: str, source_ip: str, source_port: int = 0) -> str:
        sid = uuid.uuid4().hex[:12]
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions (id, sensor, service, source_ip, source_port, started_at) VALUES (?, ?, ?, ?, ?, ?)",
                (sid, sensor, service, source_ip, source_port, utc_now()),
            )
        return sid

    def append_transcript(self, session_id: str, *, role: str, text: str, username: str = "", password: str = "", severity: str = "") -> None:
        rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT transcript, username, password, max_severity, event_count FROM sessions WHERE id = ?", (session_id,)).fetchone()
            if not row:
                return
            items = json.loads(row["transcript"] or "[]")
            items.append({"role": role, "text": text, "at": utc_now()})
            cur_sev = row["max_severity"] or "low"
            if rank.get(severity, 0) > rank.get(cur_sev, 0):
                cur_sev = severity
            conn.execute(
                "UPDATE sessions SET transcript = ?, username = ?, password = ?, max_severity = ?, event_count = ? WHERE id = ?",
                (json.dumps(items), username or row["username"], password or row["password"], cur_sev, int(row["event_count"]) + 1, session_id),
            )

    def close_session(self, session_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE sessions SET ended_at = ? WHERE id = ?", (utc_now(), session_id))

    def add_event(self, **kw: Any) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO events (session_id, sensor, service, event_type, category, severity, risk_score,
                                    source_ip, source_port, username, password, payload, meta, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    kw.get("session_id", ""), kw["sensor"], kw["service"], kw["event_type"],
                    kw["category"], kw["severity"], int(kw.get("risk_score", 30)),
                    kw["source_ip"], int(kw.get("source_port", 0)),
                    str(kw.get("username", ""))[:120], str(kw.get("password", ""))[:120],
                    str(kw.get("payload", ""))[:1000], json.dumps(kw.get("meta") or {}), utc_now(),
                ),
            )
            r = conn.execute("SELECT * FROM events WHERE id = ?", (cur.lastrowid,)).fetchone()
            return self._to_event(r)

    def update_event_meta(self, event_id: int, meta_updates: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT meta FROM events WHERE id = ?", (event_id,)).fetchone()
            if not row:
                return
            current = json.loads(row["meta"] or "{}")
            current.update(meta_updates)
            conn.execute("UPDATE events SET meta = ? WHERE id = ?", (json.dumps(current), event_id))

    @staticmethod
    def _to_event(r: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": r["id"], "session_id": r["session_id"], "sensor": r["sensor"],
            "service": r["service"], "event_type": r["event_type"], "category": r["category"],
            "severity": r["severity"], "risk_score": int(r["risk_score"]),
            "source_ip": r["source_ip"], "source_port": int(r["source_port"]),
            "username": r["username"], "password": r["password"],
            "payload": r["payload"], "meta": json.loads(r["meta"] or "{}"), "created_at": r["created_at"],
        }

    def get_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (min(500, max(1, limit)),)).fetchall()
        return [self._to_event(r) for r in rows]

    @staticmethod
    def _to_session(r: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": r["id"], "sensor": r["sensor"], "service": r["service"],
            "source_ip": r["source_ip"], "source_port": int(r["source_port"]),
            "username": r["username"], "password": r["password"],
            "transcript": json.loads(r["transcript"] or "[]"),
            "event_count": int(r["event_count"]), "max_severity": r["max_severity"],
            "started_at": r["started_at"], "ended_at": r["ended_at"],
        }

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
        return self._to_session(row) if row else None

    def get_sessions(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM sessions ORDER BY started_at DESC LIMIT ?", (min(200, max(1, limit)),)).fetchall()
        return [self._to_session(r) for r in rows]

    def get_analytics(self, limit: int = 5) -> dict[str, Any]:
        lim = max(1, min(20, limit))
        with self._lock, self._connect() as conn:
            top_ips = [
                {"ip": r[0], "count": int(r[1])}
                for r in conn.execute(
                    "SELECT source_ip, COUNT(*) AS c FROM events GROUP BY source_ip ORDER BY c DESC LIMIT ?", (lim,)
                ).fetchall()
            ]
            top_users = [
                {"value": r[0], "count": int(r[1])}
                for r in conn.execute(
                    "SELECT username, COUNT(*) AS c FROM events WHERE username != '' GROUP BY username ORDER BY c DESC LIMIT ?", (lim,)
                ).fetchall()
            ]
            top_passwords = [
                {"value": r[0], "count": int(r[1])}
                for r in conn.execute(
                    "SELECT password, COUNT(*) AS c FROM events WHERE password != '' GROUP BY password ORDER BY c DESC LIMIT ?", (lim,)
                ).fetchall()
            ]
            by_service = [
                {"service": r[0], "count": int(r[1])}
                for r in conn.execute(
                    "SELECT service, COUNT(*) AS c FROM events GROUP BY service ORDER BY c DESC"
                ).fetchall()
            ]
        return {
            "top_ips": top_ips,
            "top_usernames": top_users,
            "top_passwords": top_passwords,
            "by_service": by_service,
        }

    def get_stats(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            ips = conn.execute("SELECT COUNT(DISTINCT source_ip) FROM events").fetchone()[0]
            creds = conn.execute("SELECT COUNT(*) FROM events WHERE username != '' OR password != ''").fetchone()[0]
            critical = conn.execute("SELECT COUNT(*) FROM events WHERE severity = 'critical'").fetchone()[0]
            high = conn.execute("SELECT COUNT(*) FROM events WHERE severity = 'high'").fetchone()[0]
            sessions = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        return {
            "total_events": int(total), "unique_attackers": int(ips),
            "credentials_caught": int(creds), "critical_events": int(critical),
            "high_events": int(high), "total_sessions": int(sessions),
        }

    def clear_all(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM events")
            conn.execute("DELETE FROM sessions")
