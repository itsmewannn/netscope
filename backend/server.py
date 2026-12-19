"""FastAPI + WebSocket server for NetScope Defensive Network Radar."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from backend.capabilities import detect_capabilities
from backend.defender import NetworkDefender
from backend.portscan import scan_common_ports
from backend.quarantine import quarantine_manager
from backend.scanner import NetworkScanner, normalize_mac


logger = logging.getLogger("netscope")

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"
DEVICES_STORE_PATH = BASE_DIR / "devices.json"
SCAN_INTERVAL_SECONDS = 15


class TrustUpdateRequest(BaseModel):
    trusted: bool
    label: str | None = None


class AcknowledgeRequest(BaseModel):
    reset_baseline: bool = False


class QuarantineReq(BaseModel):
    ip: str
    mac: str
    gateway_ip: str
    gateway_mac: str
    mode: str = "standard"  # "standard" | "stealth"
    ipv6_ra: bool = False


class NetScopeState:
    """Shared runtime state and WebSocket connection manager."""

    def __init__(self) -> None:
        self.capabilities = detect_capabilities()
        self.scanner = NetworkScanner(self.capabilities, DEVICES_STORE_PATH)
        self.defender = NetworkDefender()
        self.clients: set[WebSocket] = set()
        self._active_scan_task: asyncio.Task[dict[str, Any]] | None = None
        self._bg_task: asyncio.Task[Any] | None = None

        self.network: dict[str, Any] = {}
        self.devices: list[dict[str, Any]] = []
        self.ap_isolation_likely: bool = False
        self.last_scan: str | None = None
        self.scanning: bool = False

    def snapshot(self) -> dict[str, Any]:
        return {
            "capabilities": self.capabilities.to_dict(),
            "network": self.network,
            "devices": self.devices,
            "device_count": len(self.devices),
            "ap_isolation_likely": self.ap_isolation_likely,
            "defense_status": self.defender.get_defense_status(),
            "baseline_gateway_mac": self.defender.baseline_gateway_mac,
            "alerts": self.defender.get_alerts(),
            "isolated_ips": quarantine_manager.get_active(),
            "last_scan": self.last_scan,
            "scanning": self.scanning,
        }

    async def broadcast(self, payload: dict[str, Any]) -> None:
        if not self.clients:
            return
        dead: list[WebSocket] = []
        for ws in list(self.clients):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)

    async def _execute_scan(self) -> dict[str, Any]:
        self.scanning = True
        await self.broadcast({"type": "scan_status", "scanning": True})
        try:
            result = await self.scanner.scan()
            self.network = result["network"]
            self.devices = result["devices"]
            self.ap_isolation_likely = result["ap_isolation_likely"]
            self.last_scan = result["scanned_at"]

            new_alerts = self.defender.analyze(
                devices=self.devices,
                gateway_ip=self.network.get("gateway_ip"),
                gateway_mac=self.network.get("gateway_mac"),
                trusted_macs=self.scanner.store.get_trusted_macs(),
            )
            if new_alerts:
                for alert in new_alerts:
                    await self.broadcast({"type": "alert", "alert": alert})
        except Exception as exc:
            logger.exception("Network scan failed: %s", exc)
        finally:
            self.scanning = False

        snap = self.snapshot()
        await self.broadcast({"type": "state", "data": snap})
        return snap

    async def run_scan(self) -> dict[str, Any]:
        if self._active_scan_task is not None and not self._active_scan_task.done():
            return await self._active_scan_task

        self._active_scan_task = asyncio.create_task(self._execute_scan())
        try:
            return await self._active_scan_task
        finally:
            if self._active_scan_task is not None and self._active_scan_task.done():
                self._active_scan_task = None

    async def _periodic_loop(self) -> None:
        while True:
            await self.run_scan()
            await asyncio.sleep(SCAN_INTERVAL_SECONDS)

    def start_background(self) -> None:
        self.scanner.start()
        if self._bg_task is None or self._bg_task.done():
            self._bg_task = asyncio.create_task(self._periodic_loop())

    async def stop_background(self) -> None:
        quarantine_manager.stop_all()
        if self._bg_task is not None and not self._bg_task.done():
            self._bg_task.cancel()
            try:
                await self._bg_task
            except asyncio.CancelledError:
                pass
        self.scanner.stop()


state = NetScopeState()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    state.start_background()
    try:
        yield
    finally:
        await state.stop_background()


app = FastAPI(
    title="NetScope — Local Network Radar",
    version="1.0.0",
    lifespan=lifespan,
)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
async def serve_index() -> FileResponse:
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend assets not found.")
    return FileResponse(str(index_path))


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "mode": state.capabilities.mode,
        "is_admin": state.capabilities.is_admin,
        "has_npcap": state.capabilities.has_npcap,
        "device_count": len(state.devices),
        "defense_status": state.defender.get_defense_status(),
        "last_scan": state.last_scan,
    }


@app.get("/api/state")
async def get_state() -> dict[str, Any]:
    return state.snapshot()


@app.post("/api/scan")
async def trigger_scan() -> dict[str, Any]:
    return await state.run_scan()


@app.post("/api/devices/{mac}/trust")
async def update_device_trust(mac: str, body: TrustUpdateRequest) -> dict[str, Any]:
    norm = normalize_mac(mac)
    if norm == "UNKNOWN":
        raise HTTPException(status_code=400, detail="Invalid MAC address.")
    entry = state.scanner.store.set_trust(norm, body.trusted, label=body.label)

    for dev in state.devices:
        if dev["mac"] == norm:
            if not dev["is_local"] and not dev["is_gateway"]:
                dev["trusted"] = body.trusted
                dev["status"] = "Trusted" if body.trusted else "Unknown"
            if body.label is not None:
                cleaned = body.label.strip()
                dev["custom_label"] = cleaned
                if cleaned:
                    dev["display_name"] = cleaned

    snap = state.snapshot()
    await state.broadcast({"type": "state", "data": snap})
    return {"mac": norm, "entry": entry, "state": snap}


@app.post("/api/defender/acknowledge")
async def acknowledge_alerts(body: AcknowledgeRequest | None = None) -> dict[str, Any]:
    reset_baseline = bool(body.reset_baseline) if body else False
    state.defender.acknowledge_all(reset_baseline=reset_baseline)
    snap = state.snapshot()
    await state.broadcast({"type": "state", "data": snap})
    return snap


@app.get("/api/portscan/{ip}")
async def port_scan(ip: str) -> dict[str, Any]:
    try:
        return await scan_common_ports(ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/quarantine/start")
async def api_quarantine_start(req: QuarantineReq) -> dict[str, Any]:
    res = quarantine_manager.start(
        req.ip,
        req.mac,
        req.gateway_ip,
        req.gateway_mac,
        mode=req.mode,
        ipv6_ra=req.ipv6_ra,
    )
    await state.broadcast({"type": "state", "data": state.snapshot()})
    return res


@app.post("/api/quarantine/stop")
async def api_quarantine_stop(ip: str) -> dict[str, Any]:
    res = quarantine_manager.stop(ip)
    await state.broadcast({"type": "state", "data": state.snapshot()})
    return res


@app.post("/api/quarantine/stop-all")
async def api_quarantine_stop_all() -> dict[str, Any]:
    quarantine_manager.stop_all()
    await state.broadcast({"type": "state", "data": state.snapshot()})
    return {"ok": True, "active": []}


@app.get("/api/quarantine/active")
async def api_quarantine_active() -> dict[str, Any]:
    return {"active": quarantine_manager.get_active()}


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket) -> None:
    await ws.accept()
    state.clients.add(ws)
    try:
        await ws.send_json({"type": "state", "data": state.snapshot()})
        while True:
            raw = await ws.receive_text()
            if raw == "ping":
                await ws.send_text("pong")
            elif raw == "scan":
                asyncio.create_task(state.run_scan())
    except WebSocketDisconnect:
        state.clients.discard(ws)
    except Exception:
        state.clients.discard(ws)