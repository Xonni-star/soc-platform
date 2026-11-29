"""Hintergrundverarbeitung der SIEM-Pipeline.

Empfang -> Validierung -> sichere Rohspeicherung -> Normalisierung ->
Anreicherung -> Erkennung -> Korrelation -> SOAR -> Suche/Websocket.

Die SQLite-Queue aus Phase 1/2 wird beibehalten: für das einzelne, lokal
installierte SOC ist sie ausreichend, solange Batches, Indizes, Retry und
Rückstauüberwachung konsequent genutzt werden. Ein externer Broker würde
zusätzliche Infrastruktur und Treats ohne hier erkennbaren Nutzen erfordern.
Die Grenzen dieser Entscheidung sind im SIEM-Audit dokumentiert.
"""
from __future__ import annotations

import hashlib
import json
import logging
import socket
import socketserver
import ssl
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from . import bridge, config, db, detection, enrichment, normalization, notifications, soar

log = logging.getLogger("soc.worker")
_stop = threading.Event()
_thread: threading.Thread | None = None
_syslog_threads: list[threading.Thread] = []
_servers: list[socketserver.BaseServer] = []
_started_at: float | None = None
_processed_total = 0
_error_total = 0
_worker_id = "soc-worker-1"
_lock = threading.Lock()


class IngestError(Exception):
    """Nicht akzeptierte Nachricht (Größe, Rate, Rückstau, Validierung)."""


class RateLimitError(IngestError):
    pass


class QueueFullError(IngestError):
    pass


def _dedup_key(source: str, payload: str) -> str:
    return "RAW-" + hashlib.sha256(f"{source}|{payload}".encode("utf-8", "replace")).hexdigest()[:40]


def _rate_allowed(con, source: str, limit: int) -> bool:
    if limit <= 0:
        return True
    since = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat(timespec="seconds")
    row = db.one(con, "SELECT COUNT(*) AS n FROM raw_events WHERE source_id=? AND received_at>=?",
                 (source[:120], since))
    return not row or row["n"] < limit


def enqueue(payload: str, source: str, fmt: str = "auto", source_type: str = "",
            is_demo: bool = False, endpoint_id: str = "", source_ip: str = "",
            priority: int = 0, rate_limit: int | None = None, dedup: bool = True,
            collector_id: str = "") -> int:
    """Nimmt eine Nachricht schnell und validiert in die SQLite-Queue auf."""
    ok, reason = normalization.validate_payload(payload)
    if not ok:
        raise IngestError(reason)
    key = _dedup_key(source, payload) if dedup else ""
    limit = config.RATE_LIMIT_PER_MINUTE if rate_limit is None else int(rate_limit)
    with db.session(write=True) as con:
        depth = db.one(con, "SELECT COUNT(*) AS n FROM raw_events WHERE status IN ('new','retry','processing')")
        if depth and depth["n"] >= config.MAX_QUEUE_DEPTH:
            raise QueueFullError(f"Queue-Rückstau: {depth['n']} ausstehende Nachrichten")
        if not _rate_allowed(con, source, limit):
            raise RateLimitError(f"Ratenlimit für Quelle {source} erreicht")
        cur = con.execute(
            "INSERT OR IGNORE INTO raw_events(ts,source_id,format,source_type,is_demo,payload,status,"
            "received_at,dedup_key,ingest_endpoint_id,source_ip,collector_id,priority,payload_size) "
            "VALUES(?,?,?,?,?,?,'new',?,?,?,?,?,?,?)",
            (normalization.utc_now(), source[:120], fmt[:20], source_type[:40], int(bool(is_demo)),
             payload, db.now(), key, endpoint_id[:64], source_ip[:64], collector_id[:120],
             int(priority), len(payload.encode("utf-8", "replace"))))
        if cur.rowcount == 0 and key:
            existing = db.one(con, "SELECT id FROM raw_events WHERE dedup_key=?", (key,))
            if existing:
                con.execute("UPDATE raw_events SET duplicate_count=duplicate_count+1 WHERE id=?",
                            (existing["id"],))
                return int(existing["id"])
        return int(cur.lastrowid)


def enqueue_invalid(payload: str, source: str, reason: str, fmt: str = "syslog",
                    endpoint_id: str = "", source_ip: str = "") -> int:
    """Isoliert ungültige Nachrichten, ohne sie in die Event-Pipeline zu geben."""
    with db.session(write=True) as con:
        cur = con.execute(
            "INSERT INTO raw_events(ts,source_id,format,source_type,payload,status,error,received_at,"
            "ingest_endpoint_id,source_ip,payload_size) VALUES(?,?,?,?,?,'invalid',?,?,?,?,?)",
            (normalization.utc_now(), source[:120], fmt[:20], "untrusted", payload[:config.MAX_PAYLOAD_BYTES],
             reason[:500], db.now(), endpoint_id[:64], source_ip[:64], len(payload)))
        con.execute("UPDATE ingest_endpoints SET status='error', last_error=? WHERE id=?",
                    (reason[:300], endpoint_id[:64]))
        return int(cur.lastrowid)


def _heartbeat_state(con, processed: int, errors: int, batch_seconds: float = 0.0):
    depth = db.one(con, "SELECT COUNT(*) AS n FROM raw_events WHERE status IN ('new','retry','processing')")
    con.execute(
        "INSERT INTO worker_state(worker_id,started_at,last_seen,status,processed_total,error_total,"
        "last_batch_at,last_batch_seconds,queue_depth) VALUES(?,?,?,'running',?,?,?,?,?) "
        "ON CONFLICT(worker_id) DO UPDATE SET last_seen=excluded.last_seen,status='running',"
        "processed_total=worker_state.processed_total+excluded.processed_total,"
        "error_total=worker_state.error_total+excluded.error_total,"
        "last_batch_at=excluded.last_batch_at,last_batch_seconds=excluded.last_batch_seconds,"
        "queue_depth=excluded.queue_depth",
        (_worker_id, datetime.fromtimestamp(_started_at or time.time(), timezone.utc).isoformat(
            timespec="seconds"), db.now(), processed, errors, db.now(), batch_seconds,
         depth["n"] if depth else 0))


def process_batch() -> int:
    """Verarbeitet einen begrenzten Batch; Fehler führen zu Retry oder DLQ."""
    started = time.monotonic()
    processed = errors = 0
    now = db.now()
    with db.session(write=True) as con:
        pending = db.rows(con,
            "SELECT * FROM raw_events WHERE status='new' OR (status='retry' AND "
            "(next_attempt_at IS NULL OR next_attempt_at<=?)) "
            "ORDER BY priority DESC, id ASC LIMIT ?", (now, config.MAX_BATCH_SIZE))
        for raw in pending:
            con.execute("UPDATE raw_events SET status='processing' WHERE id=?", (raw["id"],))
            try:
                source = raw["source_id"]
                source_type = raw["source_type"] or raw["format"]
                event = normalization.normalize(
                    raw["payload"], source, None if raw["format"] == "auto" else raw["format"], source_type)
                event_uid = "EV-" + hashlib.sha256(
                    f"{raw['id']}|{source}|{raw['payload']}".encode("utf-8", "replace")).hexdigest()[:24]
                event["event_uid"] = event_uid
                event["source_id"] = source
                event["ingest_endpoint_id"] = raw["ingest_endpoint_id"]
                demo_source = (source.upper() == "DEMO-FEED" or source_type == "demo"
                               or bool(raw["is_demo"]))
                event["is_demo"] = int(bool(event.get("is_demo")) or demo_source)
                received = _parse_db_ts(raw["received_at"])
                latency = max(0.0, (datetime.now(timezone.utc) - received).total_seconds() * 1000)
                if not db.one(con, "SELECT 1 FROM events WHERE event_uid=?", (event_uid,)):
                    con.execute(
                        "INSERT INTO events(event_uid,ts,received_at,source,source_type,target,src_ip,dst_ip,"
                        "dst_port,event_type,severity,title,description,raw,status,mitre,asset_id,is_demo,"
                        "normalized_json,user_name,host_name,source_id,ingest_endpoint_id,collector_id,"
                        "latency_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (event_uid, event["ts"], db.now(), event["source"], event["source_type"],
                         event["target"], event["src_ip"], event["dst_ip"], event["dst_port"],
                         event["event_type"], event["severity"], event["title"], event["description"],
                         event["raw"], "new", event["mitre"], "", event["is_demo"],
                         json.dumps(event["ecs"], ensure_ascii=False)[:20000], event["user_name"],
                         event["host_name"], source, raw["ingest_endpoint_id"],
                         raw["collector_id"] or "", round(latency, 2)))
                    event["id"] = con.execute("SELECT last_insert_rowid()").fetchone()[0]
                    items = enrichment.enrich(con, event)
                    enrichment.store(con, event["id"], items)
                    event["enrichment"] = items
                    alerts, incident_id = detection.evaluate_event(con, event)
                    alert_rows = db.rows(con, "SELECT id,severity FROM alerts WHERE id IN (" +
                                         ",".join("?" for _ in alerts) + ")", tuple(alerts)) if alerts else []
                    soar.evaluate(con, event, alert_rows, incident_id)
                    bridge.publish_sync({
                        "kind": "event", "id": event["id"], "ts": event["ts"],
                        "severity": event["severity"], "title": event["title"],
                        "source": event["source"], "source_id": source,
                        "collector_id": raw["collector_id"] or "", "src_ip": event["src_ip"],
                        "dst_ip": event["dst_ip"], "host": event["host_name"],
                        "user": event["user_name"], "description": event["description"][:200],
                        "event_type": event["event_type"], "severity_num": event["severity"],
                        "alerts": len(alerts), "incident": incident_id,
                        "is_demo": event["is_demo"],
                    })
                con.execute("UPDATE raw_events SET status='processed', error='', processed_at=?, "
                            "next_attempt_at=NULL WHERE id=?", (db.now(), raw["id"]))
                source_ids = {source}
                if source_type in ("api", "agent", "rest"):
                    source_ids.add("ingest-api")
                for source_id in source_ids:
                    old = db.one(con, "SELECT status FROM data_sources WHERE id=?", (source_id,))
                    con.execute("UPDATE data_sources SET event_count=event_count+1, status='connected', "
                                "last_success=?, last_error='' WHERE id=?", (db.now(), source_id))
                    if old and old["status"] != "connected":
                        db.log_connection(con, "source", source_id, "receive", "connected",
                                          "Erstes erfolgreich verarbeitetes Ereignis", "system")
                if raw["ingest_endpoint_id"]:
                    con.execute("UPDATE ingest_endpoints SET status='connected', last_success=?, "
                                "last_error='' WHERE id=?", (db.now(), raw["ingest_endpoint_id"]))
                if raw["collector_id"]:
                    con.execute(
                        "UPDATE collectors SET events_total=events_total+1, bytes_total=bytes_total+?, "
                        "status='connected', last_contact=?, error_count=0, last_error='' WHERE id=?",
                        (raw["payload_size"], db.now(), raw["collector_id"]))
                    source_ids.add("collector:" + raw["collector_id"])
                processed += 1
            except Exception as exc:
                errors += 1
                log.exception("Ereignis %s konnte nicht verarbeitet werden", raw["id"])
                con.execute("UPDATE data_sources SET error_count=error_count+1, last_error=? "
                            "WHERE id=?", (str(exc)[:300], raw["source_id"]))
                attempts = int(raw["attempts"] or 0) + 1
                error = str(exc)[:500]
                if attempts >= config.MAX_ATTEMPTS:
                    con.execute("UPDATE raw_events SET status='dead', attempts=?, error=?, last_error_at=? "
                                "WHERE id=?", (attempts, "DLQ: " + error, db.now(), raw["id"]))
                    notifications.create(
                        con, "Dead Letter Queue: Ereignis verworfen",
                        f"Rohereignis {raw['id']} nach {attempts} Versuchen in DLQ: {error[:200]}",
                        priority="high", ref_type="raw_event", ref_id=raw["id"])
                else:
                    delay = config.RETRY_DELAY_SECONDS * attempts
                    next_at = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat(
                        timespec="seconds")
                    con.execute("UPDATE raw_events SET status='retry', attempts=?, error=?, "
                                "last_error_at=?, next_attempt_at=? WHERE id=?",
                                (attempts, error, db.now(), next_at, raw["id"]))
    global _processed_total, _error_total
    with _lock:
        _processed_total += processed
        _error_total += errors
    elapsed = time.monotonic() - started
    with db.session(write=True) as con:
        _heartbeat_state(con, processed, errors, elapsed)
    return processed


def _parse_db_ts(value: str) -> datetime:
    return detection._parse_ts(value)


def heartbeat():
    payload = json.dumps({
        "id": "HB-" + uuid.uuid4().hex[:12], "timestamp": normalization.utc_now(),
        "event_type": "heartbeat", "severity": "info", "source": "soc-internal",
        "message": "SOC event pipeline healthy",
    })
    enqueue(payload, "soc-internal", "json", "self", dedup=False)


def cleanup():
    cutoff = (datetime.now(timezone.utc) - timedelta(days=config.RETENTION_DAYS)).isoformat(
        timespec="seconds")
    with db.session(write=True) as con:
        con.execute("DELETE FROM incident_events WHERE event_id IN (SELECT id FROM events WHERE ts<?)",
                    (cutoff,))
        con.execute("DELETE FROM alerts WHERE event_id IN (SELECT id FROM events WHERE ts<?)", (cutoff,))
        con.execute("DELETE FROM event_enrichments WHERE event_id IN (SELECT id FROM events WHERE ts<?)",
                    (cutoff,))
        con.execute("DELETE FROM correlation_results WHERE created_at<?", (cutoff,))
        con.execute("DELETE FROM rule_executions WHERE ts<?", (cutoff,))
        con.execute("DELETE FROM events WHERE ts<?", (cutoff,))
        con.execute("DELETE FROM raw_events WHERE ts<?", (cutoff,))
        con.execute("DELETE FROM health_events WHERE created_at<? AND status='resolved'", (cutoff,))
        con.execute("DELETE FROM connection_logs WHERE created_at<?", (cutoff,))
        con.execute("DELETE FROM collector_nonces WHERE ts<?", (cutoff,))
        con.execute("DELETE FROM sessions WHERE expires_at<?", (db.now(),))
        from . import iam
        iam.prune_auth_logs(con, int(iam.get_policy(con, "audit_retention_days")))


def _set_source_status(source_id: str, status: str, error: str = "") -> None:
    with db.session(write=True) as con:
        con.execute("UPDATE data_sources SET status=?, last_error=? WHERE id=?",
                    (status, error[:300], source_id))


def _handle_syslog(data: bytes, endpoint_id: str, source_ip: str = "") -> None:
    """Syslog-Nachricht validieren und als vertrauenswürdig markiert einreihen."""
    if len(data) > config.MAX_PAYLOAD_BYTES:
        enqueue_invalid(data[:200].decode("utf-8", "replace"), "syslog",
                        f"Nachricht zu groß ({len(data)} Bytes)", "syslog", endpoint_id, source_ip)
        return
    try:
        text = data.decode("utf-8", "strict").strip()
    except UnicodeDecodeError:
        enqueue_invalid(data[:200].decode("utf-8", "replace"), "syslog", "Ungültige UTF-8-Kodierung",
                        "syslog", endpoint_id, source_ip)
        return
    ok, reason = normalization.validate_payload(text)
    if not ok or not (text.startswith("<") or " " in text):
        enqueue_invalid(text[:200], "syslog", reason or "Keine gültige Syslog-Nachricht",
                        "syslog", endpoint_id, source_ip)
        return
    try:
        enqueue(text, "syslog", "syslog", "syslog", endpoint_id=endpoint_id, source_ip=source_ip)
    except IngestError as exc:
        enqueue_invalid(text[:200], "syslog", str(exc), "syslog", endpoint_id, source_ip)


def _syslog_udp_loop():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.0)
    try:
        sock.bind((config.SYSLOG_HOST, config.SYSLOG_PORT))
    except OSError as exc:
        _set_source_status("syslog", "error", str(exc))
        with db.session(write=True) as con:
            notifications.create(
                con, "Datenquelle nicht erreichbar: Syslog UDP",
                f"Listener auf {config.SYSLOG_HOST}:{config.SYSLOG_PORT} konnte nicht starten: {exc}",
                priority="high", ref_type="source", ref_id="syslog")
        log.error("Syslog-UDP-Listener konnte nicht starten: %s", exc)
        return
    _set_source_status("syslog", "connected")
    log.info("Syslog-UDP-Listener auf %s:%s", config.SYSLOG_HOST, config.SYSLOG_PORT)
    try:
        while not _stop.is_set():
            try:
                data, addr = sock.recvfrom(config.MAX_PAYLOAD_BYTES + 1)
                if data:
                    _handle_syslog(data, "syslog-udp", addr[0] if addr else "")
            except socket.timeout:
                continue
            except Exception as exc:
                log.warning("Syslog-UDP-Fehler: %s", exc)
    finally:
        sock.close()


class _SyslogTCPHandler(socketserver.BaseRequestHandler):
    endpoint = "syslog-tcp"

    def handle(self):
        self.request.settimeout(2.0)
        source_ip = self.client_address[0] if self.client_address else ""
        buffer = b""
        while not _stop.is_set():
            try:
                chunk = self.request.recv(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            buffer += chunk
            if len(buffer) > config.MAX_PAYLOAD_BYTES:
                _handle_syslog(buffer[:config.MAX_PAYLOAD_BYTES], self.endpoint, source_ip)
                buffer = b""
                continue
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                if line.strip():
                    _handle_syslog(line.rstrip(b"\r"), self.endpoint, source_ip)


class _SyslogTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _syslog_stream_loop(port: int, tls: bool = False):
    handler = type("Handler", (_SyslogTCPHandler,), {"endpoint": "syslog-tls" if tls else "syslog-tcp"})
    try:
        server = _SyslogTCPServer((config.SYSLOG_HOST, port), handler)
        if tls:
            if not config.SYSLOG_TLS_CERT or not config.SYSLOG_TLS_KEY:
                raise OSError("TLS-Zertifikat und -Key müssen konfiguriert sein")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(config.SYSLOG_TLS_CERT, config.SYSLOG_TLS_KEY)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        _servers.append(server)
        with db.session(write=True) as con:
            con.execute("UPDATE ingest_endpoints SET status='connected', last_error='' WHERE id=?",
                        ("syslog-tls" if tls else "syslog-tcp",))
        log.info("Syslog-%s-Listener auf %s:%s", "TLS" if tls else "TCP", config.SYSLOG_HOST, port)
        server.serve_forever(poll_interval=0.5)
    except Exception as exc:
        endpoint = "syslog-tls" if tls else "syslog-tcp"
        _set_source_status("syslog", "error", str(exc))
        with db.session(write=True) as con:
            con.execute("UPDATE ingest_endpoints SET status='error', last_error=? WHERE id=?",
                        (str(exc)[:300], endpoint))
            notifications.create(
                con, "Syslog-Listener nicht verfügbar", f"{endpoint}: {exc}",
                priority="high", ref_type="source", ref_id=endpoint)
        log.error("Syslog-%s-Listener konnte nicht starten: %s", endpoint, exc)


def _run():
    # Lokale Importe vermeiden zyklische Modulabhängigkeiten beim Start.
    from . import (ai, governance, incident_notifications, ingestion_health, risk_engine,
                   siem_metrics, sla, wazuh)

    next_hb = time.time() + 30
    next_cleanup = time.time() + 3600
    next_correlation = time.time() + config.CORRELATION_INTERVAL_SECONDS
    next_health = time.time() + 15
    next_wazuh = time.time() + 30
    next_metrics = time.time() + config.LIVE_METRICS_PUBLISH_SECONDS
    next_sla = time.time() + config.SLA_CHECK_INTERVAL_SECONDS
    next_intelligence = time.time() + min(60, config.INTELLIGENCE_INTERVAL_SECONDS)
    next_governance = time.time() + min(60, config.GOVERNANCE_INTERVAL_SECONDS)
    next_ai_maintenance = time.time() + min(60, config.AI_MAINTENANCE_INTERVAL_SECONDS)
    next_delivery = time.time() + 30
    while not _stop.is_set():
        try:
            processed = process_batch()
            if processed:
                log.debug("%s Events verarbeitet", processed)
        except Exception:
            log.exception("Worker-Zyklus fehlgeschlagen")
        if time.time() >= next_hb:
            heartbeat()
            next_hb = time.time() + 60
        if time.time() >= next_correlation:
            try:
                with db.session(write=True) as con:
                    hits = detection.run_correlation(con, 200)
                if hits:
                    log.info("%s Korrelationstreffer erzeugt", len(hits))
            except Exception:
                log.exception("Korrelationslauf fehlgeschlagen")
            next_correlation = time.time() + max(30, config.CORRELATION_INTERVAL_SECONDS)
        if time.time() >= next_health:
            try:
                result = ingestion_health.run_checks()
                if result.get("opened"):
                    log.warning("%s neue Ingestion-Health-Warnung(en)", result["opened"])
            except Exception:
                log.exception("Ingestion-Health-Prüfung fehlgeschlagen")
            next_health = time.time() + max(30, config.HEALTH_CHECK_INTERVAL_SECONDS)
        if time.time() >= next_wazuh and config.WAZUH_ENABLED:
            try:
                with db.session() as con:
                    row = db.one(con, "SELECT status FROM integrations WHERE id='wazuh'")
                if row and row["status"] == "connected":
                    result = wazuh.sync("system")
                    if not result.get("ok"):
                        log.warning("Wazuh-Sync fehlgeschlagen: %s", result.get("message"))
            except Exception:
                log.exception("Wazuh-Synchronisation fehlgeschlagen")
            next_wazuh = time.time() + max(60, config.WAZUH_SYNC_INTERVAL_SECONDS)
        if time.time() >= next_metrics:
            try:
                bridge.publish_sync({"kind": "metrics", "payload": siem_metrics.metrics(),
                                     "ts": db.now()})
            except Exception:
                log.debug("Live-Metriken konnten nicht veröffentlicht werden")
            next_metrics = time.time() + max(2, config.LIVE_METRICS_PUBLISH_SECONDS)
        if time.time() >= next_sla:
            try:
                result = sla.run_checks()
                if result.get("escalations"):
                    log.warning("%s SLA-Eskalation(en)", result["escalations"])
            except Exception:
                log.exception("SLA-Prüfung fehlgeschlagen")
            next_sla = time.time() + max(30, config.SLA_CHECK_INTERVAL_SECONDS)
        if time.time() >= next_intelligence:
            try:
                with db.session(write=True) as con:
                    score = risk_engine.calculate_security_score(con)
                    risk_engine.assess_posture(con)
                    risk_engine.build_feed(con)
                    risk_engine.generate_recommendations(con)
                log.info("Intelligence-Zyklus: Score %s/%s", score["score"], score["grade"])
            except Exception:
                log.exception("Intelligence-Berechnung fehlgeschlagen")
            next_intelligence = time.time() + max(60, config.INTELLIGENCE_INTERVAL_SECONDS)
        if time.time() >= next_governance:
            try:
                with db.session(write=True) as con:
                    results = governance.run_monitoring(con)
                    governance.build_calendar(con)
                log.info("Governance-Zyklus: %s Controls geprüft", len(results))
            except Exception:
                log.exception("Governance-Prüfung fehlgeschlagen")
            next_governance = time.time() + max(60, config.GOVERNANCE_INTERVAL_SECONDS)
        if time.time() >= next_ai_maintenance:
            try:
                # Kein Provideraufruf im Worker: nur abgelaufene Freigaben aufräumen.
                with db.session(write=True) as con:
                    expired = ai.expire_approvals(con)
                if expired:
                    log.info("%s abgelaufene KI-Freigaben beendet", expired)
            except Exception:
                log.exception("KI-Wartung fehlgeschlagen")
            next_ai_maintenance = time.time() + max(60, config.AI_MAINTENANCE_INTERVAL_SECONDS)
        if time.time() >= next_delivery:
            try:
                delivered = incident_notifications.deliver_pending()
                if delivered.get("failed"):
                    log.warning("%s Benachrichtigungszustellungen fehlgeschlagen", delivered["failed"])
            except Exception:
                log.exception("Benachrichtigungszustellung fehlgeschlagen")
            next_delivery = time.time() + 30
        if time.time() >= next_cleanup:
            cleanup()
            next_cleanup = time.time() + 3600
        _stop.wait(config.WORKER_INTERVAL)


def start():
    global _thread, _started_at
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _started_at = time.time()
    _thread = threading.Thread(target=_run, name="soc-worker", daemon=True)
    _thread.start()
    if config.SYSLOG_ENABLED and not any(t.name == "soc-syslog-udp" and t.is_alive()
                                         for t in _syslog_threads):
        thread = threading.Thread(target=_syslog_udp_loop, name="soc-syslog-udp", daemon=True)
        _syslog_threads.append(thread)
        thread.start()
    if config.SYSLOG_TCP_ENABLED and not any(t.name == "soc-syslog-tcp" and t.is_alive()
                                             for t in _syslog_threads):
        thread = threading.Thread(target=_syslog_stream_loop, args=(config.SYSLOG_TCP_PORT, False),
                                  name="soc-syslog-tcp", daemon=True)
        _syslog_threads.append(thread)
        thread.start()
    if config.SYSLOG_TLS_ENABLED and not any(t.name == "soc-syslog-tls" and t.is_alive()
                                             for t in _syslog_threads):
        thread = threading.Thread(target=_syslog_stream_loop, args=(config.SYSLOG_TLS_PORT, True),
                                  name="soc-syslog-tls", daemon=True)
        _syslog_threads.append(thread)
        thread.start()


def stop():
    _stop.set()
    for server in list(_servers):
        try:
            server.shutdown()
        except Exception:
            pass


def is_alive() -> bool:
    return bool(_thread and _thread.is_alive())


def uptime_seconds() -> int:
    return int(time.time() - _started_at) if _started_at else 0


def status() -> dict:
    """Echte Queue- und Worker-Kennzahlen für Monitoring und Dashboard."""
    with db.session() as con:
        counts = {row["status"]: row["n"] for row in db.rows(
            con, "SELECT status, COUNT(*) AS n FROM raw_events GROUP BY status")}
        state = db.one(con, "SELECT * FROM worker_state WHERE worker_id=?", (_worker_id,))
    pending = counts.get("new", 0) + counts.get("retry", 0) + counts.get("processing", 0)
    return {
        "worker_alive": is_alive(),
        "uptime_seconds": uptime_seconds(),
        "queue": {"pending": pending, "new": counts.get("new", 0),
                  "retry": counts.get("retry", 0), "processing": counts.get("processing", 0),
                  "dead_letter": counts.get("dead", 0), "invalid": counts.get("invalid", 0),
                  "processed": counts.get("processed", 0), "max_depth": config.MAX_QUEUE_DEPTH},
        "processed_total": (state or {}).get("processed_total", _processed_total),
        "error_total": (state or {}).get("error_total", _error_total),
        "last_seen": (state or {}).get("last_seen"),
        "last_batch_seconds": (state or {}).get("last_batch_seconds", 0),
        "backpressure": pending >= config.MAX_QUEUE_DEPTH,
        "max_attempts": config.MAX_ATTEMPTS,
        "retry_delay_seconds": config.RETRY_DELAY_SECONDS,
        "batch_size": config.MAX_BATCH_SIZE,
    }
