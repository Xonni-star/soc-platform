"""P18 – Asset Intelligence, CMDB und EASM aus echten SOC-Daten.

Es gibt keine ausgehenden Scans und keine vorgetäuschten Integrationen. Discovery
erfolgt ausschließlich über (untrusted) Importe oder über vorhandene SOC-Tabellen.
Nicht verifizierte Daten werden explizit als solche gekennzeichnet.
"""
from __future__ import annotations

import ipaddress
import json
import uuid
from pathlib import Path

from . import config, db

ALLOWED_CI_FIELDS = {"name", "ci_type", "asset_id", "ip", "environment", "owner",
                     "criticality", "status", "attributes"}
ALLOWED_IMPORT_FIELDS = {"name", "ip", "ci_type", "os", "ports", "evidence"}
ALLOWED_SETTINGS = {"assets.max_ci", "assets.max_import_records", "assets.retention_days"}


def audit_change(con, actor, client_ip, action, entity, entity_id, old, new,
                 reason="", severity="info", actor_id=None, ci_uid="") -> None:
    detail = json.dumps({"ts": db.now(), "old": old or {}, "new": new or {},
                         "reason": str(reason or "")[:500]}, ensure_ascii=False,
                        sort_keys=True, default=str)
    db.audit(con, actor, action, entity, entity_id, detail,
             actor_id=actor_id, ip=client_ip, severity=severity)
    con.execute("INSERT INTO p18_audit_events(ci_uid,action,actor,detail,created_at) "
                "VALUES(?,?,?,?,?)", (ci_uid[:120], action[:80], str(actor)[:120], detail, db.now()))


def _settings(con) -> dict[str, str]:
    return {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p18_settings")}


def settings(con) -> dict:
    return {"items": [{"key": k, "value": v} for k, v in sorted(_settings(con).items())],
            "outbound_allowed": bool(config.ASSET_OUTBOUND_ALLOWED),
            "note": "Discovery ausschließlich aus lokalen Daten oder expliziten Importen"}


def update_settings(con, updates: dict, actor, client_ip, reason, actor_id=None) -> dict:
    before = _settings(con)
    changes = []
    for key, value in (updates or {}).items():
        if key not in ALLOWED_SETTINGS:
            raise ValueError(f"Einstellung {key} ist nicht änderbar")
        number = int(value)
        if number < 1 or number > 1_000_000:
            raise ValueError("Wert muss zwischen 1 und 1000000 liegen")
        if key == "assets.max_ci":
            number = min(number, config.ASSET_MAX_CI)
        if key == "assets.max_import_records":
            number = min(number, config.ASSET_MAX_IMPORT_RECORDS)
        con.execute("UPDATE p18_settings SET value=?,updated_at=?,updated_by=? WHERE key=?",
                    (str(number), db.now(), str(actor)[:120], key))
        changes.append({"key": key, "old": before.get(key, ""), "new": str(number)})
    audit_change(con, actor, client_ip, "assets_settings_updated", "p18_settings",
                 ",".join(c["key"] for c in changes), {"items": before}, {"items": changes},
                 reason, actor_id=actor_id)
    return settings(con)


def _scalar(con, sql, args=()) -> int:
    return int((db.one(con, sql, args) or {}).get("n") or 0)


def overview(con) -> dict:
    return {
        "ci_total": _scalar(con, "SELECT COUNT(*) n FROM p18_ci"),
        "ci_verified": _scalar(con, "SELECT COUNT(*) n FROM p18_ci WHERE verified=1"),
        "ci_unverified": _scalar(con, "SELECT COUNT(*) n FROM p18_ci WHERE verified=0"),
        "relations": _scalar(con, "SELECT COUNT(*) n FROM p18_relations"),
        "sources": _scalar(con, "SELECT COUNT(*) n FROM p18_sources"),
        "sources_verified": _scalar(con, "SELECT COUNT(*) n FROM p18_sources WHERE verified=1"),
        "discovered": _scalar(con, "SELECT COUNT(*) n FROM p18_discovered"),
        "exposures": _scalar(con, "SELECT COUNT(*) n FROM p18_exposures"),
        "exposures_verified": _scalar(con, "SELECT COUNT(*) n FROM p18_exposures WHERE verified=1"),
        "reconciled": _scalar(con, "SELECT COUNT(*) n FROM p18_reconciliation"),
        "gaps": _scalar(con, "SELECT COUNT(*) n FROM p18_reconciliation WHERE outcome='unmatched'"),
        "local_assets": _scalar(con, "SELECT COUNT(*) n FROM assets"),
        "local_vulnerabilities": _scalar(con, "SELECT COUNT(*) n FROM vulnerabilities"),
        "local_network_connections": _scalar(con, "SELECT COUNT(*) n FROM network_connections"),
        "outbound_allowed": bool(config.ASSET_OUTBOUND_ALLOWED),
        "generated_at": db.now(),
    }


def _ci(con, uid: str) -> dict:
    row = db.one(con, "SELECT * FROM p18_ci WHERE ci_uid=?", (uid[:120],))
    if not row:
        raise LookupError("Configuration Item nicht gefunden")
    return row


def _parse_attributes(value) -> dict:
    if isinstance(value, dict):
        return value
    if not value:
        return {}
    parsed = json.loads(value)
    if not isinstance(parsed, dict):
        raise ValueError("attributes muss ein Objekt sein")
    return parsed


def _validate_ip(value: str) -> str:
    value = str(value or "").strip()
    if not value:
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError(f"Ungültige IP-Adresse: {value}") from exc


def items(con, ci_type: str = "", status: str = "", q: str = "",
          limit: int = 100, offset: int = 0) -> dict:
    where, args = [], []
    for column, value in (("ci_type", ci_type), ("status", status)):
        if value:
            where.append(f"{column}=?"); args.append(value[:60])
    if q:
        like = "%" + q[:200] + "%"
        where.append("(name LIKE ? OR ip LIKE ? OR owner LIKE ?)")
        args += [like, like, like]
    clause = " WHERE " + " AND ".join(where) if where else ""
    total = _scalar(con, "SELECT COUNT(*) n FROM p18_ci" + clause, tuple(args))
    rows = db.rows(con, "SELECT * FROM p18_ci" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
                   tuple(args) + (limit, offset))
    for row in rows:
        row["attributes"] = _parse_attributes(row["attributes"])
        row["relations"] = _scalar(con, "SELECT COUNT(*) n FROM p18_relations WHERE from_ci=? OR to_ci=?",
                                   (row["id"], row["id"]))
        row["vulnerabilities"] = _scalar(con, "SELECT COUNT(*) n FROM vulnerabilities WHERE asset_id=?",
                                         (row["asset_id"] or "",))
    return {"items": rows, "total": total, "limit": limit, "offset": offset}


def get_item(con, ci_uid: str) -> dict:
    row = _ci(con, ci_uid)
    row["attributes"] = _parse_attributes(row["attributes"])
    row["relations"] = db.rows(con, "SELECT r.*,a.ci_uid from_uid,b.ci_uid to_uid FROM p18_relations r "
                                    "JOIN p18_ci a ON a.id=r.from_ci JOIN p18_ci b ON b.id=r.to_ci "
                                    "WHERE r.from_ci=? OR r.to_ci=? ORDER BY r.id DESC LIMIT 100",
                               (row["id"], row["id"]))
    row["changes"] = db.rows(con, "SELECT * FROM p18_changes WHERE ci_id=? ORDER BY id DESC LIMIT 100",
                             (row["id"],))
    row["exposures"] = db.rows(con, "SELECT * FROM p18_exposures WHERE ci_id=? ORDER BY id DESC LIMIT 100",
                               (row["id"],))
    row["vulnerabilities"] = db.rows(con, "SELECT * FROM vulnerabilities WHERE asset_id=? ORDER BY id DESC LIMIT 100",
                                     (row["asset_id"] or "",))
    row["risk"] = db.rows(con, "SELECT * FROM asset_risk_profiles WHERE asset_id=? ORDER BY ts DESC LIMIT 20",
                          (row["asset_id"] or "",))
    row["network_connections"] = db.rows(con, "SELECT * FROM network_connections WHERE asset_id=? "
                                              "ORDER BY id DESC LIMIT 100", (row["asset_id"] or "",))
    return row


def _record_change(con, ci_id, action, field, old, new, actor, reason) -> None:
    con.execute("INSERT INTO p18_changes(change_uid,ci_id,action,field,old_value,new_value,actor,"
                "reason,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                ("PHASE18-CHG-" + uuid.uuid4().hex[:10].upper(), ci_id, action[:40], field[:60],
                 str(old or "")[:500], str(new or "")[:500], str(actor)[:120],
                 str(reason or "")[:500], db.now()))


def create_item(con, name: str, ci_type: str, ip: str, environment: str, owner: str,
                criticality: str, status: str, attributes: dict, reason: str,
                actor, client_ip, actor_id=None) -> dict:
    limit = min(int(_settings(con).get("assets.max_ci", 10000)), config.ASSET_MAX_CI)
    if _scalar(con, "SELECT COUNT(*) n FROM p18_ci") >= limit:
        raise ValueError("Maximale Anzahl an Configuration Items erreicht")
    if not str(name or "").strip():
        raise ValueError("name darf nicht leer sein")
    uid = "PHASE18-CI-" + uuid.uuid4().hex[:10].upper()
    attrs = _parse_attributes(attributes)
    con.execute("INSERT INTO p18_ci(ci_uid,name,ci_type,ip,environment,owner,criticality,status,"
                "source,source_ref,verified,attributes,created_by,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, name.strip()[:200], ci_type[:60], _validate_ip(ip), environment[:60],
                 owner[:120], criticality[:20], status[:40], "manual", "", 0,
                 json.dumps(attrs, ensure_ascii=False, sort_keys=True), str(actor)[:120],
                 db.now(), db.now()))
    ci_id = int(con.execute("SELECT last_insert_rowid()").fetchone()[0])
    _record_change(con, ci_id, "created", "ci", "", uid, actor, reason)
    audit_change(con, actor, client_ip, "assets_ci_created", "p18_ci", uid, {},
                 {"name": name, "ci_type": ci_type, "verified": False}, reason,
                 actor_id=actor_id, ci_uid=uid)
    return get_item(con, uid)


def update_item(con, ci_uid: str, updates: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = _ci(con, ci_uid)
    changed = {}
    for key, value in (updates or {}).items():
        if key not in ALLOWED_CI_FIELDS:
            raise ValueError(f"Feld {key} ist nicht änderbar")
        if key == "asset_id" and value not in (None, ""):
            if not db.one(con, "SELECT id FROM assets WHERE id=?", (str(value)[:120],)):
                raise LookupError("Asset nicht gefunden")
            value = str(value)[:120]
        if key == "ip":
            value = _validate_ip(value)
        if key == "attributes":
            value = _parse_attributes(value)
            con.execute("DELETE FROM p18_attribute_history WHERE ci_id=?", (row["id"],))
            for attr_key, attr_value in value.items():
                con.execute("INSERT INTO p18_attribute_history(ci_id,key,value,actor,created_at) "
                            "VALUES(?,?,?,?,?)", (row["id"], str(attr_key)[:120],
                                                  json.dumps(attr_value, ensure_ascii=False, default=str)[:1000],
                                                  str(actor)[:120], db.now()))
            value = json.dumps(value, ensure_ascii=False, sort_keys=True)
        changed[key] = value
    if not changed:
        raise ValueError("Keine änderbaren Felder übergeben")
    old = {k: row[k] for k in changed}
    con.execute("UPDATE p18_ci SET " + ",".join(f"{k}=?" for k in changed) +
                ",updated_at=? WHERE id=?", tuple(changed.values()) + (db.now(), row["id"]))
    for key, value in changed.items():
        _record_change(con, row["id"], "updated", key, old.get(key), value, actor, reason)
    audit_change(con, actor, client_ip, "assets_ci_updated", "p18_ci", ci_uid, old, changed,
                 reason, actor_id=actor_id, ci_uid=ci_uid)
    return get_item(con, ci_uid)


def sync_assets(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Übernimmt echte vorhandene Assets in die CMDB; keine Erfindung von Daten."""
    created, updated, skipped = 0, 0, 0
    for asset in db.rows(con, "SELECT * FROM assets ORDER BY id LIMIT 2000"):
        existing = db.one(con, "SELECT * FROM p18_ci WHERE asset_id=?", (asset["id"],))
        values = {"name": asset["name"] or asset["id"], "ci_type": asset["type"] or "unknown",
                  "ip": asset["ip"] or "", "environment": "unbekannt",
                  "owner": asset["owner"] or "unbekannt",
                  "criticality": asset["criticality"] or "unknown",
                  "status": asset["status"] or "unknown"}
        if existing:
            changed = {k: v for k, v in values.items() if existing[k] != v}
            if not changed:
                skipped += 1
                continue
            con.execute("UPDATE p18_ci SET " + ",".join(f"{k}=?" for k in changed) +
                        ",verified=1,source='assets',updated_at=? WHERE id=?",
                        tuple(changed.values()) + (db.now(), existing["id"]))
            for key, value in changed.items():
                _record_change(con, existing["id"], "asset_sync", key, existing[key], value, actor, reason)
            updated += 1
            uid = existing["ci_uid"]
        else:
            uid = "PHASE18-CI-" + uuid.uuid4().hex[:10].upper()
            con.execute("INSERT INTO p18_ci(ci_uid,name,ci_type,asset_id,ip,environment,owner,"
                        "criticality,status,source,source_ref,verified,attributes,created_by,"
                        "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (uid, values["name"][:200], values["ci_type"][:60], asset["id"],
                         values["ip"], "unbekannt", values["owner"][:120], values["criticality"][:20],
                         values["status"][:40], "assets", asset["id"], 1, "{}", str(actor)[:120],
                         db.now(), db.now()))
            _record_change(con, int(con.execute("SELECT last_insert_rowid()").fetchone()[0]),
                           "asset_sync", "asset_id", "", asset["id"], actor, reason)
            created += 1
    audit_change(con, actor, client_ip, "assets_synced", "assets", "local_assets",
                 {}, {"created": created, "updated": updated, "skipped": skipped},
                 reason, actor_id=actor_id)
    return {"created": created, "updated": updated, "skipped": skipped}


def relations(con, ci_uid: str = "", limit: int = 200) -> dict:
    if ci_uid:
        target = _ci(con, ci_uid)
        rows = db.rows(con, "SELECT r.*,a.ci_uid from_uid,b.ci_uid to_uid FROM p18_relations r "
                            "JOIN p18_ci a ON a.id=r.from_ci JOIN p18_ci b ON b.id=r.to_ci "
                            "WHERE r.from_ci=? OR r.to_ci=? ORDER BY r.id DESC LIMIT ?",
                       (target["id"], target["id"], limit))
    else:
        rows = db.rows(con, "SELECT r.*,a.ci_uid from_uid,b.ci_uid to_uid FROM p18_relations r "
                            "JOIN p18_ci a ON a.id=r.from_ci JOIN p18_ci b ON b.id=r.to_ci "
                            "ORDER BY r.id DESC LIMIT ?", (limit,))
    return {"items": rows}


def _has_path(con, start: int, goal: int, seen: set[int] | None = None) -> bool:
    seen = seen or set()
    if start == goal:
        return True
    if start in seen:
        return False
    seen.add(start)
    for row in db.rows(con, "SELECT to_ci FROM p18_relations WHERE from_ci=?", (start,)):
        if _has_path(con, row["to_ci"], goal, seen):
            return True
    return False


def create_relation(con, from_uid: str, to_uid: str, relation_type: str,
                    criticality: str, description: str, reason: str,
                    actor, client_ip, actor_id=None) -> dict:
    source, target = _ci(con, from_uid), _ci(con, to_uid)
    if source["id"] == target["id"]:
        raise ValueError("Selbstabhängigkeit ist nicht zulässig")
    if _has_path(con, target["id"], source["id"]):
        raise ValueError("Abhängigkeit würde einen Zyklus erzeugen")
    uid = "PHASE18-REL-" + uuid.uuid4().hex[:10].upper()
    con.execute("INSERT INTO p18_relations(relation_uid,from_ci,to_ci,relation_type,criticality,"
                "description,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (uid, source["id"], target["id"], relation_type[:60], criticality[:20],
                 description[:500], str(actor)[:120], db.now()))
    _record_change(con, source["id"], "relation_created", to_uid, "", uid, actor, reason)
    audit_change(con, actor, client_ip, "assets_relation_created", "p18_relations", uid, {},
                 {"from": from_uid, "to": to_uid, "type": relation_type}, reason,
                 actor_id=actor_id, ci_uid=from_uid)
    return {"relation_uid": uid, "from": from_uid, "to": to_uid}


def delete_relation(con, relation_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p18_relations WHERE relation_uid=?", (relation_uid[:120],))
    if not row:
        raise LookupError("Abhängigkeit nicht gefunden")
    con.execute("DELETE FROM p18_relations WHERE id=?", (row["id"],))
    audit_change(con, actor, client_ip, "assets_relation_deleted", "p18_relations", relation_uid,
                 {"relation_type": row["relation_type"]}, {}, reason, actor_id=actor_id)
    return {"deleted": True, "relation_uid": relation_uid}


def service_map(con) -> dict:
    nodes = db.rows(con, "SELECT ci_uid,name,ci_type,criticality,status FROM p18_ci ORDER BY name LIMIT 500")
    edges = db.rows(con, "SELECT r.relation_uid,a.ci_uid from_uid,b.ci_uid to_uid,r.relation_type "
                         "FROM p18_relations r JOIN p18_ci a ON a.id=r.from_ci "
                         "JOIN p18_ci b ON b.id=r.to_ci ORDER BY r.id LIMIT 1000")
    return {"nodes": nodes, "edges": edges,
            "note": "Kanten stammen ausschließlich aus gepflegten CMDB-Abhängigkeiten"}


def sources(con) -> dict:
    rows = db.rows(con, "SELECT s.*,(SELECT COUNT(*) FROM p18_discovered d WHERE d.source_id=s.id) "
                        "discovered FROM p18_sources s ORDER BY s.id DESC LIMIT 200")
    for row in rows:
        row["status"] = "nicht verifiziert" if not row["verified"] else "verifiziert"
        row["note"] = "kein ausgehender Connector; nur explizite Importe" if not row["enabled"] else ""
    return {"items": rows}


def create_source(con, name: str, kind: str, endpoint: str, reason: str,
                  actor, client_ip, actor_id=None) -> dict:
    if kind not in ("import", "manual", "local_tables"):
        raise ValueError("Quelltyp nicht unterstützt")
    uid = "PHASE18-SRC-" + uuid.uuid4().hex[:10].upper()
    con.execute("INSERT INTO p18_sources(source_uid,name,kind,endpoint,enabled,verified,"
                "created_by,created_at) VALUES(?,?,?,?,0,0,?,?)",
                (uid, name[:200], kind, endpoint[:500], str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "assets_source_created", "p18_sources", uid,
                 {}, {"name": name, "kind": kind, "verified": False}, reason,
                 actor_id=actor_id)
    return {"source_uid": uid, "verified": False, "enabled": False}


def discovered(con, source_uid: str = "", limit: int = 100, offset: int = 0) -> dict:
    where, args = "", ()
    if source_uid:
        where = " WHERE source_id=(SELECT id FROM p18_sources WHERE source_uid=?)"
        args = (source_uid[:120],)
    total = _scalar(con, "SELECT COUNT(*) n FROM p18_discovered" + where, args)
    rows = db.rows(con, "SELECT d.*,s.source_uid FROM p18_discovered d "
                        "JOIN p18_sources s ON s.id=d.source_id" + where +
                        " ORDER BY d.id DESC LIMIT ? OFFSET ?", args + (limit, offset))
    for row in rows:
        row["ports"] = json.loads(row.get("ports") or "[]")
        row["raw"] = json.loads(row.get("raw") or "{}")
    return {"items": rows, "total": total, "limit": limit, "offset": offset}


def import_records(con, source_uid: str, records: list, reason: str,
                   actor, client_ip, actor_id=None) -> dict:
    source = db.one(con, "SELECT * FROM p18_sources WHERE source_uid=?", (source_uid[:120],))
    if not source:
        raise LookupError("Discovery-Quelle nicht gefunden")
    limit = min(int(_settings(con).get("assets.max_import_records", 500)),
                config.ASSET_MAX_IMPORT_RECORDS)
    if not isinstance(records, list) or not records or len(records) > limit:
        raise ValueError(f"records muss eine Liste mit 1 bis {limit} Einträgen sein")
    created = 0
    for item in records:
        if not isinstance(item, dict):
            raise ValueError("jeder Datensatz muss ein Objekt sein")
        if set(item) - ALLOWED_IMPORT_FIELDS:
            raise ValueError("Datensatz enthält nicht erlaubte Felder")
        name = str(item.get("name") or "").strip()
        if not name or len(name) > 200:
            raise ValueError("name ist erforderlich und maximal 200 Zeichen")
        address = _validate_ip(item.get("ip"))
        ports = item.get("ports") or []
        if not isinstance(ports, list) or len(ports) > 100:
            raise ValueError("ports muss eine Liste mit maximal 100 Einträgen sein")
        ports = [str(p)[:20] for p in ports]
        uid = "PHASE18-DISC-" + uuid.uuid4().hex[:10].upper()
        con.execute("INSERT INTO p18_discovered(discovery_uid,source_id,name,ip,ci_type,os,ports,"
                    "evidence,observed_at,verified,raw) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (uid, source["id"], name, address, str(item.get("ci_type") or "unknown")[:60],
                     str(item.get("os") or "unbekannt")[:120],
                     json.dumps(ports), str(item.get("evidence") or "")[:500], db.now(), 0,
                     json.dumps({k: v for k, v in item.items() if k != "ports"},
                                ensure_ascii=False, sort_keys=True, default=str)[:5000]))
        created += 1
    con.execute("UPDATE p18_sources SET last_import_at=?,last_error='' WHERE id=?", (db.now(), source["id"]))
    con.execute("INSERT INTO p18_scans(scan_uid,source_id,kind,input,result,actor,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                ("PHASE18-SCAN-" + uuid.uuid4().hex[:10].upper(), source["id"], "untrusted_import",
                 json.dumps({"count": len(records)}, sort_keys=True),
                 json.dumps({"created": created, "verified": 0}, sort_keys=True),
                 str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "assets_import_completed", "p18_sources", source_uid, {},
                 {"created": created, "verified": False}, reason, actor_id=actor_id)
    return {"created": created, "verified": False, "source_uid": source_uid}


def scans(con, limit: int = 100) -> dict:
    return {"items": db.rows(con, "SELECT s.*,q.source_uid FROM p18_scans s LEFT JOIN p18_sources q "
                                  "ON q.id=s.source_id ORDER BY s.id DESC LIMIT ?", (limit,))}


def refresh_exposures(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    """Leitet Exposures aus echten Tabellen ab; Importfunde bleiben unverifiziert."""
    created = 0
    existing = {(r["kind"], r["value"], r["source"]): True for r in
                db.rows(con, "SELECT kind,value,source FROM p18_exposures")}

    def add(ci_id, kind, value, severity, evidence, source, verified):
        nonlocal created
        key = (kind, str(value), source)
        if key in existing:
            return
        existing[key] = True
        con.execute("INSERT INTO p18_exposures(exposure_uid,ci_id,discovered_id,kind,value,severity,"
                    "evidence,source,verified,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    ("PHASE18-EXP-" + uuid.uuid4().hex[:10].upper(), ci_id, None, kind, str(value)[:300],
                     severity[:20], evidence[:500], source[:120], 1 if verified else 0, db.now()))
        created += 1

    for vuln in db.rows(con, "SELECT v.*,c.id ci_id FROM vulnerabilities v "
                             "JOIN p18_ci c ON c.asset_id=v.asset_id WHERE v.patch_status!='closed' "
                             "LIMIT 1000"):
        add(vuln["ci_id"], "vulnerability", vuln["cve"], vuln["severity"],
            f"{vuln['title']} (cvss={vuln['cvss']})", "vulnerabilities", True)
    for conn in db.rows(con, "SELECT n.*,c.id ci_id FROM network_connections n "
                             "JOIN p18_ci c ON c.asset_id=n.asset_id WHERE n.suspicious=1 "
                             "LIMIT 1000"):
        add(conn["ci_id"], "suspicious_connection", conn["src_ip"] + "→" + conn["dst_ip"],
            "high", f"port={conn['dst_port']} protocol={conn['protocol']}",
            "network_connections", True)
    for event in db.rows(con, "SELECT e.*,c.id ci_id FROM events e JOIN p18_ci c ON c.asset_id=e.asset_id "
                              "WHERE e.severity IN ('high','critical') LIMIT 1000"):
        add(event["ci_id"], "event", event["event_uid"], event["severity"],
            event["title"], "events", True)
    for found in db.rows(con, "SELECT d.* FROM p18_discovered d LIMIT 1000"):
        if not found["verified"]:
            add(None, "unverified_discovery", found["name"], "unknown",
                found["evidence"] or "Import ohne externe Verifikation", "untrusted_import", False)
    audit_change(con, actor, client_ip, "assets_exposures_refreshed", "p18_exposures", "local",
                 {}, {"created": created}, reason, actor_id=actor_id)
    return {"created": created, "total": _scalar(con, "SELECT COUNT(*) n FROM p18_exposures")}


def exposures(con, kind: str = "", limit: int = 200) -> dict:
    clause = " WHERE kind=?" if kind else ""
    args = (kind[:60],) if kind else ()
    return {"items": db.rows(con, "SELECT e.*,c.ci_uid FROM p18_exposures e "
                                  "LEFT JOIN p18_ci c ON c.id=e.ci_id" + clause +
                                  " ORDER BY e.id DESC LIMIT ?", args + (limit,))}


def reconciliation(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    con.execute("DELETE FROM p18_reconciliation")
    matched, unmatched, unknown = 0, 0, 0
    for found in db.rows(con, "SELECT * FROM p18_discovered LIMIT 2000"):
        ci = None
        if found["ip"]:
            ci = db.one(con, "SELECT * FROM p18_ci WHERE ip=? LIMIT 1", (found["ip"],))
        if not ci:
            ci = db.one(con, "SELECT * FROM p18_ci WHERE name=? LIMIT 1", (found["name"][:200],))
        key = "ip" if found["ip"] and ci and ci["ip"] == found["ip"] else (
            "name" if ci else "none")
        outcome = "matched" if ci else "unmatched"
        verified = bool(ci and ci["verified"] and found["verified"])
        if verified:
            unknown += 0
        elif ci:
            unknown += 1
        else:
            unmatched += 1
        matched += 1 if ci else 0
        con.execute("INSERT INTO p18_reconciliation(ci_id,discovered_id,outcome,match_key,created_at) "
                    "VALUES(?,?,?,?,?)", (ci["id"] if ci else None, found["id"], outcome,
                                          key, db.now()))
    audit_change(con, actor, client_ip, "assets_reconciled", "p18_reconciliation", "local",
                 {}, {"matched": matched, "unmatched": unmatched, "unverified": unknown},
                 reason, actor_id=actor_id)
    return {"matched": matched, "unmatched": unmatched, "unverified": unknown}


def gaps(con, limit: int = 200) -> dict:
    rows = []
    for ci in db.rows(con, "SELECT * FROM p18_ci ORDER BY id DESC LIMIT 1000"):
        missing = []
        if not ci["ip"]:
            missing.append("ip unbekannt")
        if ci["owner"] in ("", "unbekannt"):
            missing.append("owner unbekannt")
        if ci["environment"] in ("", "unbekannt"):
            missing.append("environment unbekannt")
        if _scalar(con, "SELECT COUNT(*) n FROM p18_relations WHERE from_ci=? OR to_ci=?",
                   (ci["id"], ci["id"])) == 0:
            missing.append("keine Abhängigkeit dokumentiert")
        if _scalar(con, "SELECT COUNT(*) n FROM asset_risk_profiles WHERE asset_id=?",
                   (ci["asset_id"] or "",)) == 0:
            missing.append("kein Risikoprofil")
        if missing:
            rows.append({"ci_uid": ci["ci_uid"], "name": ci["name"], "missing": missing,
                         "verified": bool(ci["verified"])})
    unmatched = db.rows(con, "SELECT d.discovery_uid,d.name,d.ip FROM p18_reconciliation r "
                             "JOIN p18_discovered d ON d.id=r.discovered_id "
                             "WHERE r.outcome='unmatched' ORDER BY r.id DESC LIMIT ?", (limit,))
    return {"items": rows[:limit], "unmatched_discoveries": unmatched}


def adopt_discovery(con, discovery_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    found = db.one(con, "SELECT * FROM p18_discovered WHERE discovery_uid=?", (discovery_uid[:120],))
    if not found:
        raise LookupError("Discovery-Eintrag nicht gefunden")
    if db.one(con, "SELECT id FROM p18_ci WHERE ip=? AND ip!=''", (found["ip"],)) and found["ip"]:
        raise ValueError("CI mit gleicher IP existiert bereits")
    uid = "PHASE18-CI-" + uuid.uuid4().hex[:10].upper()
    con.execute("INSERT INTO p18_ci(ci_uid,name,ci_type,ip,environment,owner,criticality,status,"
                "source,source_ref,verified,attributes,created_by,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, found["name"][:200], found["ci_type"][:60], found["ip"], "unbekannt",
                 "unbekannt", "unknown", "unknown", "untrusted_import", discovery_uid, 0,
                 json.dumps({"os": found["os"], "ports": found["ports"]}, ensure_ascii=False),
                 str(actor)[:120], db.now(), db.now()))
    _record_change(con, int(con.execute("SELECT last_insert_rowid()").fetchone()[0]),
                   "adopted", "discovery_uid", "", discovery_uid, actor, reason)
    audit_change(con, actor, client_ip, "assets_discovery_adopted", "p18_ci", uid, {},
                 {"discovery_uid": discovery_uid, "verified": False}, reason,
                 actor_id=actor_id, ci_uid=uid)
    return {"ci_uid": uid, "verified": False}


def vulnerabilities_view(con, limit: int = 200) -> dict:
    return {"items": db.rows(con, "SELECT v.*,a.name asset_name,c.ci_uid FROM vulnerabilities v "
                                  "LEFT JOIN assets a ON a.id=v.asset_id "
                                  "LEFT JOIN p18_ci c ON c.asset_id=v.asset_id "
                                  "ORDER BY v.cvss DESC,v.id DESC LIMIT ?", (limit,))}


def network_view(con, limit: int = 200) -> dict:
    return {"items": db.rows(con, "SELECT n.*,a.name asset_name,c.ci_uid FROM network_connections n "
                                  "LEFT JOIN assets a ON a.id=n.asset_id "
                                  "LEFT JOIN p18_ci c ON c.asset_id=n.asset_id "
                                  "ORDER BY n.id DESC LIMIT ?", (limit,))}


def risk_view(con, limit: int = 200) -> dict:
    return {"items": db.rows(con, "SELECT r.*,a.name asset_name,c.ci_uid FROM asset_risk_profiles r "
                                  "LEFT JOIN assets a ON a.id=r.asset_id "
                                  "LEFT JOIN p18_ci c ON c.asset_id=r.asset_id "
                                  "ORDER BY r.id DESC LIMIT ?", (limit,))}


def changes(con, ci_uid: str = "", limit: int = 200) -> dict:
    if ci_uid:
        return {"items": db.rows(con, "SELECT h.*,c.ci_uid FROM p18_changes h "
                                      "JOIN p18_ci c ON c.id=h.ci_id "
                                      "WHERE c.ci_uid=? ORDER BY h.id DESC LIMIT ?",
                                 (ci_uid[:120], limit))}
    return {"items": db.rows(con, "SELECT h.*,c.ci_uid FROM p18_changes h "
                                  "JOIN p18_ci c ON c.id=h.ci_id ORDER BY h.id DESC LIMIT ?", (limit,))}


def audit_events(con, limit: int = 200) -> dict:
    return {"items": db.rows(con, "SELECT * FROM p18_audit_events ORDER BY id DESC LIMIT ?", (limit,))}


def _payload(con, ci_uid: str) -> dict:
    return {"item": get_item(con, ci_uid), "overview": overview(con),
            "exposures": exposures(con)["items"][:500], "gaps": gaps(con)["items"][:500],
            "generated_at": db.now()}


def report(con, ci_uid: str, fmt: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    if fmt not in ("json", "csv"):
        raise ValueError("format muss json oder csv sein")
    data = _payload(con, ci_uid)
    if fmt == "json":
        content = json.dumps(data, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    else:
        lines = ["ci_uid,name,type,ip,owner,criticality,status,verified"]
        item = data["item"]
        lines.append(",".join(json.dumps(item.get(k, ""), ensure_ascii=False) for k in
                              ("ci_uid", "name", "ci_type", "ip", "owner", "criticality",
                               "status", "verified")))
        content = ("\n".join(lines) + "\n").encode("utf-8")
    con.execute("INSERT INTO p18_scans(scan_uid,source_id,kind,input,result,actor,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                ("PHASE18-REP-" + uuid.uuid4().hex[:10].upper(), None, "report_" + fmt,
                 json.dumps({"ci_uid": ci_uid}, sort_keys=True),
                 json.dumps({"size": len(content)}, sort_keys=True), str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "assets_report_created", "p18_scans", ci_uid, {},
                 {"format": fmt, "size": len(content)}, reason, actor_id=actor_id, ci_uid=ci_uid)
    return {"format": fmt, "filename": ci_uid + "." + fmt, "content": content.decode("utf-8", "replace")}


def export(con, ci_uid: str, fmt: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    result = report(con, ci_uid, fmt, reason, actor, client_ip, actor_id)
    audit_change(con, actor, client_ip, "assets_export_created", "p18_ci", ci_uid, {},
                 {"format": fmt, "size": len(result["content"])}, reason,
                 actor_id=actor_id, ci_uid=ci_uid)
    return {"export_uid": "PHASE18-EXP-" + uuid.uuid4().hex[:10].upper(),
            "format": fmt, "content": result["content"]}
