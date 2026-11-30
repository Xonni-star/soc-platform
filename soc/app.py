"""FastAPI-Anwendung des eigenständigen SOC Command Center."""
from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, bridge, config, db, performance_monitoring, proxy, security, worker
from .routers import (admin, ai, alerts, analytics, assets, auth, command, email, endpoints, events, forensics, identity,
                      governance, incidents, incident_ops, intelligence, intel, live, network,
                      monitoring, quality, rules, range as range_router,
                      search, siem, soar, vulnerabilities, web, cloud, data_security,
                      business_continuity, awareness, patch_operations, secmetrics,
                      global_threat_intelligence, security_architecture, network_intelligence, supply_chain)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("soc.app")
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    from . import db_hardening
    db_hardening.prepare_data_directory(config.DATA_DIR)
    db_hardening.verify_and_migrate(
        config.DB_PATH, db.init_db,
        expected_version=db.SCHEMA_VERSION,
        allow_migration=config.DB_MIGRATION_ENABLED,
        require_integrity=config.DB_REQUIRE_INTEGRITY,
        backup_before_init=config.DB_BACKUP_BEFORE_INIT,
    )
    config.jwt_secret()
    config.fernet_key()
    config.ingest_token()
    bridge.bind(asyncio.get_running_loop())
    worker.start()
    log.info("SOC gestartet – Datenbank %s, UI %s", config.DB_PATH, STATIC_DIR)
    yield
    worker.stop()
    log.info("SOC wird beendet")


app = FastAPI(title="SecurityOps SOC", version=__version__, docs_url="/api/docs",
              redoc_url=None, lifespan=lifespan)

# P33: Security-Header, Proxy-Vertrauen, HSTS nur bei HTTPS und dynamische
# CSP/Secure-Cookies. Ersetzt die bisher hart verdrahtete 127.0.0.1-CSP.
proxy.install_proxy_hardening(app)


@app.middleware("http")
async def record_request_performance(request: Request, call_next):
    """P36: echte Antwortzeit je Request messen, ohne sensitive Daten zu speichern."""
    started = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        performance_monitoring.record(request.method, request.url.path, 500,
                                      (time.perf_counter() - started) * 1000)
        raise
    performance_monitoring.record(request.method, request.url.path, response.status_code,
                                  (time.perf_counter() - started) * 1000)
    return response


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("Unbehandelter Fehler auf %s", request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Interner Serverfehler"})


app.include_router(auth.router)
app.include_router(events.router)
app.include_router(siem.explorer_router)
app.include_router(siem.correlation_router)
app.include_router(siem.system_router)
app.include_router(rules.router)
app.include_router(alerts.router)
app.include_router(incidents.router)
app.include_router(incident_ops.center_router)
app.include_router(incident_ops.workflow_router)
app.include_router(incident_ops.sla_router)
app.include_router(incident_ops.notification_router)
app.include_router(incident_ops.report_router)
app.include_router(intel.router)
app.include_router(network.router)
app.include_router(network_intelligence.router)
app.include_router(endpoints.router)
app.include_router(vulnerabilities.router)
app.include_router(soar.router)
app.include_router(intelligence.router)
app.include_router(governance.router)
app.include_router(ai.router)
app.include_router(command.router)
app.include_router(quality.router)
app.include_router(range_router.router)
app.include_router(forensics.router)
app.include_router(assets.router)
app.include_router(identity.router)
app.include_router(email.router)
app.include_router(web.router)
app.include_router(cloud.router)
app.include_router(data_security.router)
app.include_router(business_continuity.router)
app.include_router(awareness.router)
app.include_router(patch_operations.router)
app.include_router(secmetrics.router)
app.include_router(global_threat_intelligence.router)
app.include_router(security_architecture.router)
app.include_router(supply_chain.router)
app.include_router(analytics.router)
app.include_router(search.router)
app.include_router(siem.admin_router)
app.include_router(admin.router)
app.include_router(live.live_router)
app.include_router(live.collector_router)
app.include_router(live.source_admin_router)
app.include_router(monitoring.router)


@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__}


@app.get("/api/health/live")
def health_live():
    """Liveness ohne Datenbankzugriff (Kubernetes-Probe)."""
    return {"status": "ok"}


@app.get("/api/health/ready")
def health_ready():
    """Readiness mit echter DB-Verbindung und Integritätsprüfung."""
    from . import db_hardening
    try:
        con = db.connect()
        try:
            report = db_hardening.integrity_report(con)
        finally:
            con.close()
    except Exception:
        return JSONResponse(status_code=503, content={"status": "unavailable", "integrity": "unavailable"})
    if not report.get("ok"):
        return JSONResponse(status_code=503, content={"status": "unavailable", "integrity": "failed"})
    return {"status": "ready", "integrity": report["integrity_check"]}


def _ws_visible(payload: dict, message: dict) -> bool:
    """Live-Nachrichten nur an Rollen senden, die die Ansicht öffnen dürfen."""
    kind = str(message.get("kind", ""))
    permission = {"health": "system.view", "metrics": "analytics.view",
                  "collector": "sources.view", "alert": "alerts.view",
                  "incident": "incidents.view", "task": "incidents.view",
                  "sla": "sla.view", "notification": "notifications.view",
                  "intel": "intel.read", "hunt": "hunting.view",
                   "command": "command_center.view", "quality": "quality.view",
                    "range": "range.view", "forensics": "forensics.view", "assets": "assets.view", "identity": "identity.view", "email": "email.view", "web": "web.view",
                    "cloud": "cloud.view", "data": "data.view", "bc": "bc.view",
                    "aw": "awareness.view", "p27": "patch.view", "netintel": "netintel.view"}.get(kind, "events.view")
    return security.has_permission(payload, permission)


@app.websocket("/ws/live")
async def websocket_live(websocket: WebSocket):
    """WebSocket ohne Token in der URL; Auth erfolgt als erste Nachricht."""
    await websocket.accept()

    async def close_safely(code: int) -> None:
        try:
            await websocket.close(code=code)
        except (WebSocketDisconnect, RuntimeError):
            pass

    try:
        auth = await asyncio.wait_for(websocket.receive_json(), timeout=5)
    except WebSocketDisconnect:
        return
    except Exception:
        await close_safely(4401)
        return
    try:
        token = str(auth.get("token", "")) if isinstance(auth, dict) else ""
        payload = security.decode_token(token)
        if payload.get("scope") not in {"full", None} or not security.has_permission(payload, "events.view"):
            await close_safely(4403)
            return
    except Exception:
        await close_safely(4401)
        return
    queue = bridge.subscribe()
    try:
        recent = [item for item in bridge.recent()[-20:] if _ws_visible(payload, item)][-10:]
        await websocket.send_json({"kind": "hello", "user": payload.get("usr"),
                                   "recent": recent})
        while True:
            try:
                message = await asyncio.wait_for(queue.get(), timeout=20)
                if _ws_visible(payload, message):
                    await websocket.send_json(message)
            except asyncio.TimeoutError:
                try:
                    security.decode_token(token)
                except Exception:
                    await close_safely(4401)
                    return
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
