"""FastAPI-Anwendung des eigenständigen SOC Command Center."""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import bridge, config, db, security, worker
from .routers import admin, alerts, analytics, auth, endpoints, events, incidents, intel, network, search, soar, vulnerabilities

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("soc.app")
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    config.jwt_secret()
    config.fernet_key()
    config.ingest_token()
    bridge.bind(asyncio.get_running_loop())
    worker.start()
    log.info("SOC gestartet – Datenbank %s, UI %s", config.DB_PATH, STATIC_DIR)
    yield
    worker.stop()
    log.info("SOC wird beendet")


app = FastAPI(title="SecurityOps SOC", version="1.0.0", docs_url="/api/docs",
              redoc_url=None, lifespan=lifespan)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:;"
        " connect-src 'self' ws: wss:; font-src 'self'; frame-ancestors 'none'; base-uri 'self'")
    return response


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("Unbehandelter Fehler auf %s", request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Interner Serverfehler"})


app.include_router(auth.router)
app.include_router(events.router)
app.include_router(alerts.router)
app.include_router(incidents.router)
app.include_router(intel.router)
app.include_router(network.router)
app.include_router(endpoints.router)
app.include_router(vulnerabilities.router)
app.include_router(soar.router)
app.include_router(analytics.router)
app.include_router(search.router)
app.include_router(admin.router)


@app.get("/api/health")
def health():
    return {"status": "ok", "version": "1.0.0"}


@app.websocket("/ws/live")
async def websocket_live(websocket: WebSocket, token: str = ""):
    try:
        payload = security.decode_token(token)
    except Exception:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    queue = bridge.subscribe()
    await websocket.send_json({"kind": "hello", "user": payload.get("usr"), "recent": bridge.recent()[-10:]})
    try:
        while True:
            try:
                message = await asyncio.wait_for(queue.get(), timeout=20)
                await websocket.send_json(message)
            except asyncio.TimeoutError:
                await websocket.send_json({"kind": "ping"})
    except WebSocketDisconnect:
        pass
    finally:
        bridge.unsubscribe(queue)


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    if path.startswith(("api/", "ws/", "static/")):
        raise HTTPException(status_code=404, detail="Nicht gefunden")
    return FileResponse(STATIC_DIR / "index.html")
