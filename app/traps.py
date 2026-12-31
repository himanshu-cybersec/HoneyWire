"""Asyncio multi-protocol stealth honeypot traps (SSH, Telnet, Web Admin).

All traps are strictly passive, isolated emulators: commands are never executed
on the host OS, while decoy banners, errors, files, and per-session directories
are crafted to look authentic and keep attackers engaged longer.
"""

from __future__ import annotations

import asyncio
import html
import random
import urllib.parse
from collections.abc import Awaitable, Callable
from typing import Any

from app.core import EventStore, TrapConfig, classify_event

EventCallback = Callable[[dict[str, Any]], Awaitable[None]]

# Realistic fake filesystem (zero real secrets, zero obvious "honeypot" keywords)
FAKE_FS_DIRS: dict[str, str] = {
    "/root": "backup.tar.gz  deploy.sh  .env  notes.txt",
    "/home": "admin  deploy  ops",
    "/home/admin": ".bash_history  .ssh  projects",
    "/etc": "hostname  hosts  nginx  passwd  ssh  systemd",
    "/var/log": "auth.log  syslog  nginx",
    "/tmp": "",
}

FAKE_FILES: dict[str, str] = {
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "admin:x:1000:1000:System Admin:/home/admin:/bin/bash\n"
        "deploy:x:1001:1001:Deploy Bot:/home/deploy:/bin/bash"
    ),
    "/etc/hostname": "prod-app-02",
    "/etc/hosts": "127.0.0.1 localhost\n10.14.2.18 prod-app-02 internal.local\n10.14.2.4 db-primary.local",
    "/root/.env": (
        "APP_ENV=production\n"
        "APP_PORT=8080\n"
        "DB_HOST=10.14.2.4\n"
        "DB_NAME=app_prod\n"
        "DB_USER=app_rw\n"
        "REDIS_HOST=10.14.2.9\n"
    ),
    "/root/notes.txt": "Reminder: rotate staging keys before Friday maintenance window.\nBackup cron runs 02:30 UTC.",
}

FAKE_SHELL_RESPONSES: dict[str, str] = {
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "uname": "Linux",
    "uname -a": "Linux prod-app-02 5.15.0-112-generic #122-Ubuntu SMP x86_64 GNU/Linux",
    "hostname": "prod-app-02",
    "uptime": " 14:22:09 up 47 days,  3:18,  1 user,  load average: 0.12, 0.08, 0.05",
    "ls -la": (
        "total 28\n"
        "drwx------  4 root root 4096 Dec 24 03:11 .\n"
        "drwxr-xr-x 19 root root 4096 Nov 12 08:40 ..\n"
        "-rw-------  1 root root  612 Dec 27 19:02 .bash_history\n"
        "-rw-------  1 root root  118 Dec 20 11:15 .env\n"
        "-rw-r--r--  1 root root 4820 Dec 24 02:30 backup.tar.gz\n"
        "-rwxr-xr-x  1 root root  742 Dec 18 09:44 deploy.sh\n"
        "-rw-r--r--  1 root root   92 Dec 19 16:05 notes.txt"
    ),
    "ps": "  PID TTY          TIME CMD\n    1 ?        00:00:14 systemd\n  518 ?        00:01:02 sshd\n 1044 pts/0    00:00:00 bash",
    "ps aux": (
        "USER       PID %CPU %MEM COMMAND\n"
        "root         1  0.0  0.3 /sbin/init\n"
        "root       518  0.0  0.2 sshd: /usr/sbin/sshd -D\n"
        "www-data   722  0.3  1.1 nginx: worker process\n"
        "postgres   819  0.4  2.4 postgres: 14/main\n"
        "root      1044  0.0  0.1 -bash"
    ),
    "ifconfig": "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.14.2.18  netmask 255.255.255.0  broadcast 10.14.2.255",
    "ip a": "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet 10.14.2.18/24 brd 10.14.2.255 scope global eth0",
}

LOGIN_PAGE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign In — __TITLE__</title>
<style>
  body{margin:0;height:100vh;display:grid;place-items:center;background:#0f172a;font-family:Segoe UI,system-ui,sans-serif;color:#e2e8f0}
  .box{width:340px;padding:30px;background:#1e293b;border:1px solid #334155;border-radius:12px;box-shadow:0 20px 50px rgba(0,0,0,.45)}
  h1{margin:0 0 6px;font-size:19px}
  p{margin:0 0 20px;font-size:13px;color:#94a3b8}
  label{display:block;font-size:12px;color:#cbd5e1;margin-bottom:5px}
  input{width:100%;box-sizing:border-box;padding:9px 11px;margin-bottom:14px;border-radius:7px;border:1px solid #475569;background:#0f172a;color:#fff}
  button{width:100%;padding:10px;border:none;border-radius:7px;background:#2563eb;color:#fff;font-weight:700;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{margin-top:12px;padding:8px 10px;border-radius:6px;background:rgba(239,68,68,.15);border:1px solid rgba(239,68,68,.4);color:#fca5a5;font-size:12.5px}
</style>
</head>
<body>
  <form class="box" method="POST" action="/login">
    <h1>__TITLE__</h1>
    <p>__SUBTITLE__</p>
    <label>Username</label>
    <input name="username" placeholder="admin" autocomplete="off" required />
    <label>Password</label>
    <input name="password" type="password" placeholder="••••••••" autocomplete="off" required />
    <button type="submit">Sign In</button>
    __MSG__
  </form>
</body>
</html>"""


class TrapManager:
    def __init__(self, config: TrapConfig, store: EventStore, on_event: EventCallback, profile_provider: Callable[[], dict[str, str]] | None = None) -> None:
        self.config = config
        self.store = store
        self.on_event = on_event
        self.profile_provider = profile_provider or (lambda: {})
        self.servers: dict[str, asyncio.AbstractServer] = {}
        self.status: dict[str, dict[str, Any]] = {
            "ssh": {"name": "SSH Server", "port": config.ssh_port, "running": False, "error": ""},
            "telnet": {"name": "Telnet Server", "port": config.telnet_port, "running": False, "error": ""},
            "ftp": {"name": "FTP Server", "port": config.ftp_port, "running": False, "error": ""},
            "web": {"name": "Web Admin Portal", "port": config.web_port, "running": False, "error": ""},
        }

    def _profile(self) -> dict[str, str]:
        p = self.profile_provider() or {}
        return {
            "hostname": (p.get("server_hostname") or "prod-app-02").strip(),
            "ssh_banner": (p.get("ssh_banner") or self.config.ssh_banner).strip(),
            "web_title": (p.get("web_portal_title") or "Gateway Management Console").strip(),
            "web_subtitle": (p.get("web_portal_subtitle") or "Firmware v4.2.1 • Authorized Personnel Only").strip(),
        }

    async def _record(
        self,
        *,
        session_id: str,
        service: str,
        event_type: str,
        source_ip: str,
        source_port: int,
        username: str = "",
        password: str = "",
        payload: str = "",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        category, severity, score = classify_event(
            service=service,
            event_type=event_type,
            payload=payload,
            username=username,
            password=password,
        )
        ev = self.store.add_event(
            session_id=session_id,
            sensor=self.config.sensor_name,
            service=service,
            event_type=event_type,
            category=category,
            severity=severity,
            risk_score=score,
            source_ip=source_ip,
            source_port=source_port,
            username=username,
            password=password,
            payload=payload,
            meta=meta,
        )
        await self.on_event(ev)
        return ev

    async def start_all(self) -> None:
        await self.start_trap("ssh")
        await self.start_trap("telnet")
        await self.start_trap("ftp")
        await self.start_trap("web")

    async def stop_all(self) -> None:
        for name in list(self.servers.keys()):
            await self.stop_trap(name)

    async def start_trap(self, name: str) -> dict[str, Any]:
        if name in self.servers:
            return self.status[name]
        handlers = {
            "ssh": (self._handle_ssh, self.config.ssh_port),
            "telnet": (self._handle_telnet, self.config.telnet_port),
            "ftp": (self._handle_ftp, self.config.ftp_port),
            "web": (self._handle_web, self.config.web_port),
        }
        if name not in handlers:
            raise ValueError(f"Unknown trap: {name}")
        handler, port = handlers[name]
        try:
            srv = await asyncio.start_server(handler, self.config.bind_host, port)
            self.servers[name] = srv
            self.status[name]["running"] = True
            self.status[name]["error"] = ""
        except Exception as exc:
            self.status[name]["running"] = False
            self.status[name]["error"] = str(exc)
        return self.status[name]

    async def stop_trap(self, name: str) -> dict[str, Any]:
        srv = self.servers.pop(name, None)
        if srv:
            srv.close()
            try:
                await srv.wait_closed()
            except Exception:
                pass
        if name in self.status:
            self.status[name]["running"] = False
        return self.status.get(name, {})

    def get_status(self) -> list[dict[str, Any]]:
        return [{"id": k, **v} for k, v in self.status.items()]

    # --- 1. SSH Banner Trap ---
    async def _handle_ssh(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        ip, port = str(peer[0]), int(peer[1])
        sid = self.store.create_session(sensor=self.config.sensor_name, service="ssh", source_ip=ip, source_port=port)
        banner = self._profile()["ssh_banner"]
        try:
            writer.write((banner + "\r\n").encode("utf-8"))
            await writer.drain()
            self.store.append_transcript(sid, role="server", text=banner, severity="medium")
            try:
                data = await asyncio.wait_for(reader.read(512), timeout=4.0)
            except asyncio.TimeoutError:
                data = b""
            client_text = data.decode("utf-8", errors="ignore").strip()
            if client_text:
                self.store.append_transcript(sid, role="attacker", text=client_text, severity="medium")
            await self._record(
                session_id=sid,
                service="ssh",
                event_type="banner_probe",
                source_ip=ip,
                source_port=port,
                payload=client_text or "SSH connection probe",
                meta={"server_banner": banner},
            )
        except Exception:
            pass
        finally:
            self.store.close_session(sid)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    # --- 2. Stealth Stateful Telnet Shell Trap ---
    async def _handle_telnet(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        ip, port = str(peer[0]), int(peer[1])
        sid = self.store.create_session(sensor=self.config.sensor_name, service="telnet", source_ip=ip, source_port=port)
        cwd = "/root"

        async def _send(text: str) -> None:
            writer.write(text.encode("utf-8", errors="ignore"))
            await writer.drain()

        async def _readline(timeout: float = 25.0) -> str | None:
            try:
                raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
                if not raw:
                    return None
                return raw.decode("utf-8", errors="ignore").replace("\r", "").replace("\n", "").strip()
            except asyncio.TimeoutError:
                return None

        host = self._profile()["hostname"]
        try:
            await _send(f"Ubuntu 22.04.4 LTS {host} ttyS0\r\n\r\nlogin: ")
            username = await _readline()
            if username is None:
                await self._record(
                    session_id=sid, service="telnet", event_type="port_probe",
                    source_ip=ip, source_port=port, payload="Telnet connection dropped before login",
                )
                return

            await _send("Password: ")
            await asyncio.sleep(random.uniform(0.35, 0.75))  # Realistic auth delay
            password = await _readline() or ""
            self.store.append_transcript(
                sid, role="attacker", text=f"LOGIN {username}:{password}", username=username, password=password, severity="high"
            )
            await self._record(
                session_id=sid,
                service="telnet",
                event_type="auth_attempt",
                source_ip=ip,
                source_port=port,
                username=username,
                password=password,
                payload=f"Telnet login: {username}:{password}",
            )

            await _send(
                "\r\nWelcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-112-generic x86_64)\r\n"
                "Last login: Fri Dec 27 18:41:12 UTC 2026 from 10.14.2.5\r\n"
            )

            for _ in range(20):
                short_cwd = "~" if cwd == "/root" else cwd
                await _send(f"{username}@{host}:{short_cwd}# ")
                cmd = await _readline(timeout=30.0)
                if cmd is None:
                    break
                if not cmd:
                    continue
                if cmd.lower() in ("exit", "quit", "logout"):
                    await _send("logout\r\n")
                    self.store.append_transcript(sid, role="attacker", text=cmd, severity="medium")
                    break

                ev = await self._record(
                    session_id=sid,
                    service="telnet",
                    event_type="shell_command",
                    source_ip=ip,
                    source_port=port,
                    username=username,
                    payload=cmd,
                )
                self.store.append_transcript(sid, role="attacker", text=cmd, severity=ev["severity"])

                await asyncio.sleep(random.uniform(0.08, 0.25))
                parts = cmd.split()
                base = parts[0].lower()
                low = cmd.lower()

                if low in FAKE_SHELL_RESPONSES:
                    reply = FAKE_SHELL_RESPONSES[low]
                elif base == "pwd":
                    reply = cwd
                elif base == "ls":
                    target = parts[1] if len(parts) > 1 and not parts[1].startswith("-") else cwd
                    if not target.startswith("/"):
                        target = f"{cwd.rstrip('/')}/{target}"
                    reply = FAKE_FS_DIRS.get(target.rstrip("/") or "/", "")
                elif base == "cd":
                    target = parts[1] if len(parts) > 1 else "/root"
                    if target == "..":
                        cwd = "/" + "/".join(cwd.strip("/").split("/")[:-1]) if cwd != "/" else "/"
                    elif target.startswith("/"):
                        cwd = target.rstrip("/") or "/"
                    elif target == "~":
                        cwd = "/root"
                    else:
                        cwd = f"{cwd.rstrip('/')}/{target}"
                    reply = ""
                elif base == "cat" and len(parts) > 1:
                    fpath = parts[1] if parts[1].startswith("/") else f"{cwd.rstrip('/')}/{parts[1]}"
                    reply = FAKE_FILES.get(fpath, f"cat: {parts[1]}: No such file or directory")
                elif base in ("wget", "curl"):
                    await asyncio.sleep(0.4)
                    reply = f"{base}: (28) Failed to connect to remote host: Connection timed out"
                elif base == "echo":
                    reply = cmd[5:]
                else:
                    reply = f"bash: {parts[0]}: command not found"

                if reply:
                    await _send(reply.replace("\n", "\r\n") + "\r\n")
                    self.store.append_transcript(sid, role="server", text=reply, severity=ev["severity"])
        except Exception:
            pass
        finally:
            self.store.close_session(sid)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    # --- 3. Stealth FTP Decoy Trap ---
    async def _handle_ftp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        ip, port = str(peer[0]), int(peer[1])
        sid = self.store.create_session(sensor=self.config.sensor_name, service="ftp", source_ip=ip, source_port=port)
        host = self._profile()["hostname"]
        banner = f"220 ({host}) vsFTPd 3.0.5"
        last_user = ""
        saw_activity = False

        async def _send(line: str) -> None:
            writer.write((line + "\r\n").encode("utf-8", errors="ignore"))
            await writer.drain()

        try:
            await _send(banner)
            self.store.append_transcript(sid, role="server", text=banner, severity="medium")

            for _ in range(15):
                try:
                    raw = await asyncio.wait_for(reader.readline(), timeout=20.0)
                except asyncio.TimeoutError:
                    break
                if not raw:
                    break
                line = raw.decode("utf-8", errors="ignore").replace("\r", "").replace("\n", "").strip()
                if not line:
                    continue
                saw_activity = True
                parts = line.split(" ", 1)
                cmd = parts[0].upper()
                arg = parts[1].strip() if len(parts) > 1 else ""

                if cmd == "USER":
                    last_user = arg
                    self.store.append_transcript(sid, role="attacker", text=line, username=last_user, severity="medium")
                    await _send("331 Please specify the password.")
                elif cmd == "PASS":
                    await asyncio.sleep(random.uniform(0.25, 0.6))
                    self.store.append_transcript(
                        sid, role="attacker", text=f"PASS {arg}", username=last_user, password=arg, severity="high"
                    )
                    await self._record(
                        session_id=sid,
                        service="ftp",
                        event_type="auth_attempt",
                        source_ip=ip,
                        source_port=port,
                        username=last_user,
                        password=arg,
                        payload=f"FTP login: {last_user}:{arg}",
                        meta={"server_banner": banner},
                    )
                    await _send("530 Login incorrect.")
                elif cmd == "SYST":
                    await _send("215 UNIX Type: L8")
                elif cmd == "FEAT":
                    await _send("211-Features:\r\n UTF8\r\n211 End")
                elif cmd == "PWD":
                    await _send('257 "/" is the current directory')
                elif cmd == "TYPE":
                    await _send("200 Switching to Binary mode.")
                elif cmd == "QUIT":
                    self.store.append_transcript(sid, role="attacker", text="QUIT", severity="low")
                    await _send("221 Goodbye.")
                    break
                else:
                    self.store.append_transcript(sid, role="attacker", text=line, severity="medium")
                    await self._record(
                        session_id=sid,
                        service="ftp",
                        event_type="ftp_command",
                        source_ip=ip,
                        source_port=port,
                        username=last_user,
                        payload=line,
                        meta={"server_banner": banner},
                    )
                    await _send("530 Please login with USER and PASS.")

            if not saw_activity:
                await self._record(
                    session_id=sid,
                    service="ftp",
                    event_type="banner_probe",
                    source_ip=ip,
                    source_port=port,
                    payload="FTP connection probe",
                    meta={"server_banner": banner},
                )
        except Exception:
            pass
        finally:
            self.store.close_session(sid)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    # --- 4. Stealth Web Admin Decoy Trap ---
    async def _handle_web(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        ip, port = str(peer[0]), int(peer[1])
        sid = self.store.create_session(sensor=self.config.sensor_name, service="web", source_ip=ip, source_port=port)
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
            head_text = raw_head.decode("utf-8", errors="ignore")
            lines = head_text.split("\r\n")
            if not lines:
                return
            req_parts = lines[0].split(" ")
            method = req_parts[0] if len(req_parts) >= 1 else "GET"
            path = req_parts[1] if len(req_parts) >= 2 else "/"

            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            content_len = min(8192, int(headers.get("content-length", "0") or "0"))
            body_bytes = await asyncio.wait_for(reader.readexactly(content_len), timeout=4.0) if content_len > 0 else b""
            body_text = body_bytes.decode("utf-8", errors="ignore")
            ua = headers.get("user-agent", "")

            prof = self._profile()
            page_tpl = (
                LOGIN_PAGE_HTML
                .replace("__TITLE__", html.escape(prof["web_title"]))
                .replace("__SUBTITLE__", html.escape(prof["web_subtitle"]))
            )
            server_hdr = "Server: nginx/1.24.0\r\n"

            if method.upper() == "POST" and ("/login" in path or body_text):
                parsed = urllib.parse.parse_qs(body_text)
                username = (parsed.get("username", [""])[0] or "").strip()
                password = (parsed.get("password", [""])[0] or "").strip()
                msg_html = '<div class="err">Invalid username or password. Please try again.</div>'
                resp_body = page_tpl.replace("__MSG__", msg_html)
                status_line = "HTTP/1.1 401 Unauthorized"
                await asyncio.sleep(random.uniform(0.2, 0.5))
                self.store.append_transcript(
                    sid, role="attacker", text=f"POST {path} | {username}:{password}", username=username, password=password, severity="high"
                )
                await self._record(
                    session_id=sid,
                    service="web",
                    event_type="auth_attempt",
                    source_ip=ip,
                    source_port=port,
                    username=username,
                    password=password,
                    payload=f"{method} {path} -> {username}:{password}",
                    meta={"user_agent": ua, "path": path},
                )
                encoded = resp_body.encode("utf-8")
                writer.write(
                    f"{status_line}\r\n{server_hdr}Content-Type: text/html; charset=utf-8\r\nContent-Length: {len(encoded)}\r\nConnection: close\r\n\r\n".encode("utf-8")
                    + encoded
                )
                await writer.drain()
                return

            decoded_path = urllib.parse.unquote(path)
            self.store.append_transcript(sid, role="attacker", text=f"{method} {decoded_path} (UA: {ua[:80]})")
            is_scan = any(k in decoded_path.lower() for k in (".env", ".git", "wp-login", "phpmyadmin", "config", "admin", "select", "../"))
            if ".env" in decoded_path.lower():
                resp_body = FAKE_FILES["/root/.env"]
                content_type = "text/plain; charset=utf-8"
            else:
                resp_body = page_tpl.replace("__MSG__", "")
                content_type = "text/html; charset=utf-8"
            await self._record(
                session_id=sid,
                service="web",
                event_type="http_scan" if is_scan else "http_visit",
                source_ip=ip,
                source_port=port,
                payload=f"{method} {decoded_path}",
                meta={"user_agent": ua, "path": html.escape(decoded_path)},
            )
            encoded = resp_body.encode("utf-8")
            writer.write(
                f"HTTP/1.1 200 OK\r\n{server_hdr}Content-Type: {content_type}\r\nContent-Length: {len(encoded)}\r\nConnection: close\r\n\r\n".encode("utf-8")
                + encoded
            )
            await writer.drain()
        except Exception:
            pass
        finally:
            self.store.close_session(sid)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
