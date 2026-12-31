"""HoneyWire FastAPI server — real-time Honeypot + Telegram alerts."""

from __future__ import annotations

import asyncio
import csv
import io
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app import __version__
from app.core import CONFIG, EventStore, SettingsStore, format_attack_alert, lookup_ip, send_telegram_message, should_send_alert
from app.traps import TrapManager

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
store = EventStore()
settings_store = SettingsStore()


class WSManager:
    def __init__(self) -> None:
        self.clients: list[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.clients.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.clients:
            self.clients.remove(ws)

    async def broadcast(self, event: str, data: Any) -> None:
        msg = json.dumps({"event": event, "data": data})
        dead: list[WebSocket] = []
        for ws in list(self.clients):
            try:
                await ws.send_text(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


ws_hub = WSManager()


async def handle_trap_event(ev: dict[str, Any]) -> None:
    # Enrich event with real IP geo/ISP intel (cached, instant for LAN/loopback) and persist in SQLite
    geo = await asyncio.to_thread(lookup_ip, ev.get("source_ip", ""))
    ev.setdefault("meta", {})["geo"] = geo
    store.update_event_meta(ev["id"], {"geo": geo})
    await ws_hub.broadcast("attack_event", {"event": ev, "stats": store.get_stats(), "analytics": store.get_analytics()})

    # Forward alert to Telegram asynchronously with anti-spam rate limiting
    cfg = settings_store.get_all()
    if (
        cfg.get("telegram_enabled")
        and cfg.get("telegram_bot_token")
        and cfg.get("telegram_chat_id")
        and should_send_alert(ev.get("source_ip", ""), ev.get("service", ""))
    ):
        text = format_attack_alert(ev)
        asyncio.create_task(
            asyncio.to_thread(
                send_telegram_message,
                cfg["telegram_bot_token"],
                cfg["telegram_chat_id"],
                text,
            )
        )


traps = TrapManager(CONFIG, store, handle_trap_event, profile_provider=settings_store.get_all)


async def sync_traps_with_settings() -> None:
    cfg = settings_store.get_all()
    enabled_map = cfg.get("traps_enabled") or {}
    for trap_id in ("ssh", "telnet", "ftp", "web"):
        should_run = bool(enabled_map.get(trap_id, True))
        is_running = traps.status[trap_id]["running"]
        if should_run and not is_running:
            await traps.start_trap(trap_id)
        elif not should_run and is_running:
            await traps.stop_trap(trap_id)


def public_settings() -> dict[str, Any]:
    cfg = settings_store.get_all()
    token = cfg.get("telegram_bot_token", "")
    return {
        "traps_enabled": cfg.get("traps_enabled", {"ssh": True, "telnet": True, "ftp": True, "web": True}),
        "server_hostname": cfg.get("server_hostname", "prod-app-02"),
        "ssh_banner": cfg.get("ssh_banner", CONFIG.ssh_banner),
        "web_portal_title": cfg.get("web_portal_title", "Gateway Management Console"),
        "web_portal_subtitle": cfg.get("web_portal_subtitle", "Firmware v4.2.1 • Authorized Personnel Only"),
        "telegram_enabled": bool(cfg.get("telegram_enabled", False)),
        "telegram_bot_token_set": bool(token),
        "telegram_bot_token_masked": (token[:6] + "..." + token[-4:]) if len(token) > 12 else ("***" if token else ""),
        "telegram_chat_id": cfg.get("telegram_chat_id", ""),
    }


def snapshot() -> dict[str, Any]:
    return {
        "version": __version__,
        "traps": traps.get_status(),
        "stats": store.get_stats(),
        "analytics": store.get_analytics(),
        "events": store.get_events(limit=120),
        "config": public_settings(),
    }


@asynccontextmanager
async def lifespan(_: FastAPI):
    await sync_traps_with_settings()
    try:
        yield
    finally:
        await traps.stop_all()


app = FastAPI(title="HoneyWire API", version=__version__, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class ConfigUpdateRequest(BaseModel):
    traps_enabled: dict[str, bool] | None = None
    server_hostname: str | None = None
    ssh_banner: str | None = None
    web_portal_title: str | None = None
    web_portal_subtitle: str | None = None
    telegram_enabled: bool | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None


class TelegramTestRequest(BaseModel):
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket) -> None:
    await ws_hub.connect(ws)
    try:
        await ws.send_text(json.dumps({"event": "connected", "data": snapshot()}))
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_hub.disconnect(ws)
    except Exception:
        ws_hub.disconnect(ws)


@app.get("/api/overview")
async def api_overview() -> dict[str, Any]:
    return snapshot()


@app.get("/api/analytics")
async def api_analytics() -> dict[str, Any]:
    return store.get_analytics()


@app.get("/api/sessions")
async def api_sessions(limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
    return {"sessions": store.get_sessions(limit=limit)}


@app.get("/api/sessions/{session_id}")
async def api_session_detail(session_id: str) -> dict[str, Any]:
    session = store.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    return session


@app.get("/api/export")
async def api_export(format: str = Query("json", pattern="^(json|csv)$")) -> Response:
    events = store.get_events(limit=500)
    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["id", "created_at", "service", "severity", "category", "risk_score", "source_ip", "source_port", "geo", "username", "password", "payload", "session_id"])
        for ev in events:
            geo = (ev.get("meta") or {}).get("geo") or {}
            writer.writerow([
                ev["id"], ev["created_at"], ev["service"], ev["severity"], ev["category"],
                ev["risk_score"], ev["source_ip"], ev["source_port"], geo.get("label", ""),
                ev["username"], ev["password"], ev["payload"], ev["session_id"],
            ])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="honeywire-events.csv"'},
        )
    return Response(
        content=json.dumps(events, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="honeywire-events.json"'},
    )


@app.get("/api/config")
async def api_get_config() -> dict[str, Any]:
    return public_settings()


@app.patch("/api/config")
async def api_update_config(payload: ConfigUpdateRequest) -> dict[str, Any]:
    updates: dict[str, Any] = {}
    if payload.traps_enabled is not None:
        clean = {k: bool(v) for k, v in payload.traps_enabled.items() if k in ("ssh", "telnet", "ftp", "web")}
        cur = settings_store.get_all().get("traps_enabled", {})
        cur.update(clean)
        updates["traps_enabled"] = cur
    if payload.telegram_enabled is not None:
        updates["telegram_enabled"] = payload.telegram_enabled
    if payload.telegram_bot_token is not None and payload.telegram_bot_token.strip() != "":
        updates["telegram_bot_token"] = payload.telegram_bot_token.strip()
    if payload.telegram_chat_id is not None:
        updates["telegram_chat_id"] = payload.telegram_chat_id.strip()
    if payload.server_hostname is not None and payload.server_hostname.strip():
        updates["server_hostname"] = payload.server_hostname.strip()[:64]
    if payload.ssh_banner is not None and payload.ssh_banner.strip():
        updates["ssh_banner"] = payload.ssh_banner.strip()[:120]
    if payload.web_portal_title is not None and payload.web_portal_title.strip():
        updates["web_portal_title"] = payload.web_portal_title.strip()[:80]
    if payload.web_portal_subtitle is not None and payload.web_portal_subtitle.strip():
        updates["web_portal_subtitle"] = payload.web_portal_subtitle.strip()[:120]

    settings_store.update(updates)
    await sync_traps_with_settings()
    await ws_hub.broadcast("config_updated", {"traps": traps.get_status(), "config": public_settings()})
    return {"status": "ok", "traps": traps.get_status(), "config": public_settings()}


@app.post("/api/traps/{trap_id}/toggle")
async def api_toggle_trap(trap_id: str) -> dict[str, Any]:
    if trap_id not in traps.status:
        raise HTTPException(status_code=404, detail="Unknown trap")
    cur = settings_store.get_all().get("traps_enabled", {})
    new_state = not traps.status[trap_id]["running"]
    cur[trap_id] = new_state
    settings_store.update({"traps_enabled": cur})
    await sync_traps_with_settings()
    await ws_hub.broadcast("config_updated", {"traps": traps.get_status(), "config": public_settings()})
    return {"status": "ok", "traps": traps.get_status()}


@app.post("/api/telegram/test")
async def api_telegram_test(payload: TelegramTestRequest) -> dict[str, Any]:
    cfg = settings_store.get_all()
    token = (payload.telegram_bot_token or "").strip() or cfg.get("telegram_bot_token", "")
    chat_id = (payload.telegram_chat_id or "").strip() or cfg.get("telegram_chat_id", "")
    ok, msg = await asyncio.to_thread(
        send_telegram_message,
        token,
        chat_id,
        "✅ HoneyWire Test Alert\nYour Telegram bot is connected and ready to receive live honeypot alerts!",
    )
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"status": "ok", "message": msg}


@app.delete("/api/clear")
async def api_clear() -> dict[str, Any]:
    store.clear_all()
    await ws_hub.broadcast("cleared", snapshot())
    return {"status": "ok"}
