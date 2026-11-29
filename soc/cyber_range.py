"""P16 – sichere, deterministische Cyber Range und Detection-Validierung.

Es werden ausschließlich harmlose synthetische Ereignisse erzeugt. Es gibt
keinen egress, keine destruktiven Aktionen, keine echten Angreifer-IPs und
keine Verbindung zu VM- oder Container-Infrastrukturen. Die Erkennung nutzt
die bestehende Bedingungslogik aus ``soc.detection``; es entsteht keine zweite
Detection-Engine.
"""
from __future__ import annotations

import ipaddress
import json
import random
import time
import uuid
from datetime import datetime, timedelta, timezone

from . import bridge, config, db, detection

TEST_NETWORKS = tuple(ipaddress.ip_network(n) for n in config.RANGE_TEST_NETWORKS)
SIMULATED_SOURCE_IPS = ("192.0.2.11", "198.51.100.23", "203.0.113.37")

SCENARIO_EVENTS: dict[str, list[dict]] = {
    "P16-SC-RECON": [
        {"event_type": "sim_recon", "severity": "medium", "title": "PHASE16 synthetic service scan",
         "target": "range-host-01", "user": "", "mitre": "T1046", "detail": "harmless marker, no packet sent"},
        {"event_type": "sim_recon", "severity": "medium", "title": "PHASE16 synthetic service scan repeated",
         "target": "range-host-02", "user": "", "mitre": "T1046", "detail": "harmless marker, no packet sent"},
    ],
    "P16-SC-AUTH": [
        {"event_type": "sim_auth_failed", "severity": "high", "title": "PHASE16 synthetic auth failure",
         "target": "range-app-01", "user": "sim-user", "mitre": "T1110", "detail": "no real account involved"},
        {"event_type": "sim_auth_failed", "severity": "high", "title": "PHASE16 synthetic auth failure 2",
         "target": "range-app-01", "user": "sim-user", "mitre": "T1110", "detail": "no real account involved"},
        {"event_type": "sim_auth_failed", "severity": "high", "title": "PHASE16 synthetic auth failure 3",
         "target": "range-app-01", "user": "sim-user", "mitre": "T1110", "detail": "no real account involved"},
    ],
    "P16-SC-PHISH": [
        {"event_type": "sim_phishing_message", "severity": "low", "title": "PHASE16 synthetic message marker",
         "target": "range-mailbox-01", "user": "sim-recipient", "mitre": "T1566", "detail": "no email was sent"},
        {"event_type": "sim_phishing_click", "severity": "high", "title": "PHASE16 synthetic click marker",
         "target": "range-mailbox-01", "user": "sim-recipient", "mitre": "T1566", "detail": "no URL was opened"},
    ],
    "P16-SC-C2": [
        {"event_type": "sim_beacon", "severity": "high", "title": "PHASE16 synthetic beacon marker 1",
         "target": "range-host-03", "user": "", "mitre": "T1071", "detail": "no network connection"},
        {"event_type": "sim_beacon", "severity": "high", "title": "PHASE16 synthetic beacon marker 2",
         "target": "range-host-03", "user": "", "mitre": "T1071", "detail": "no network connection"},
        {"event_type": "sim_beacon", "severity": "high", "title": "PHASE16 synthetic beacon marker 3",
         "target": "range-host-03", "user": "", "mitre": "T1071", "detail": "no network connection"},
    ],
    "P16-SC-PERSIST": [
        {"event_type": "sim_account_change", "severity": "high", "title": "PHASE16 synthetic account change",
         "target": "range-idp", "user": "sim-identity", "mitre": "T1098", "detail": "no real identity changed"},
    ],
    "P16-SC-LATERAL": [
        {"event_type": "sim_remote_service", "severity": "high", "title": "PHASE16 synthetic remote service marker",
         "target": "range-host-04", "user": "sim-identity", "mitre": "T1021", "detail": "no service accessed"},
    ],
    "P16-SC-EXEC": [
        {"event_type": "sim_command", "severity": "high", "title": "PHASE16 synthetic command marker",
         "target": "range-host-05", "user": "sim-identity", "mitre": "T1059", "detail": "no command executed"},
    ],
    "P16-SC-STORAGE": [
        {"event_type": "sim_storage_enum", "severity": "medium", "title": "PHASE16 synthetic storage enumeration",
         "target": "range-storage-01", "user": "sim-identity", "mitre": "T1530", "detail": "no data accessed"},
    ],
}

SCENARIO_EXPECTATIONS: dict[str, list[tuple[str, str, str]]] = {
    "P16-SC-RECON": [("P16-R-RECON", "T1046", "Two synthetic discovery markers must be detected")],
    "P16-SC-AUTH": [("P16-R-AUTH", "T1110", "Repeated synthetic failures must be detected")],
    "P16-SC-PHISH": [("P16-R-PHISH", "T1566", "Synthetic click marker must be detected")],
    "P16-SC-C2": [("P16-R-C2", "T1071", "Periodic synthetic beacon markers must be detected")],
    "P16-SC-PERSIST": [("P16-R-PERSIST", "T1098", "Synthetic account-change marker must be detected")],
    "P16-SC-LATERAL": [("P16-R-LATERAL", "T1021", "Synthetic remote-service marker must be detected")],
    "P16-SC-EXEC": [("P16-R-EXEC", "T1059", "Synthetic command marker must be detected")],
    "P16-SC-STORAGE": [("P16-R-STORAGE", "T1530", "Synthetic storage marker must be detected")],
}


def audit_change(con, actor, ip, action, entity, entity_id, old, new,
                 reason="", severity="info", actor_id=None) -> None:
    detail = json.dumps({"ts": db.now(), "old": old or {}, "new": new or {},
                         "reason": str(reason or "")[:500]},
                        ensure_ascii=False, sort_keys=True, default=str)
    db.audit(con, actor, action, entity, entity_id, detail,
             actor_id=actor_id, ip=ip, severity=severity)


def publish(action: str, entity_id: str, actor: str) -> None:
    try:
        bridge.publish_sync({"kind": "range", "action": str(action)[:60],
                             "entity": str(entity_id)[:120], "actor": str(actor)[:120],
                             "ts": db.now(), "simulated": True})
    except Exception:
        pass


def _settings(con) -> dict[str, str]:
    return {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p16_settings")}


def settings(con) -> dict:
    values = _settings(con)
    return {"items": [{"key": k, "value": v,
                       "source": "konfigurationsdatei" if k.startswith("range.") else "datenbank"}
                      for k, v in sorted(values.items())],
            "egress_allowed": config.RANGE_EGRESS_ALLOWED,
            "destructive_actions_allowed": config.RANGE_DESTRUCTIVE_ACTIONS_ALLOWED,
            "simulated_only": config.RANGE_SIMULATED_ONLY,
            "test_networks": list(config.RANGE_TEST_NETWORKS)}


def update_settings(con, updates: dict, actor, ip, reason, actor_id=None) -> dict:
    allowed = {"range.max_events_per_run", "range.max_parallel_runs", "range.retention_days"}
    changed = []
    for key, value in (updates or {}).items():
        if key not in allowed:
            raise ValueError(f"Einstellung {key} ist nicht änderbar")
        number = int(value)
        if number < 1 or number > 10000:
            raise ValueError("Wert muss zwischen 1 und 10000 liegen")
        old = _settings(con).get(key, "")
        con.execute("UPDATE p16_settings SET value=?,updated_at=?,updated_by=? WHERE key=?",
                    (str(number), db.now(), str(actor)[:120], key))
        changed.append({"key": key, "old": old, "new": str(number)})
    audit_change(con, actor, ip, "range_settings_updated", "p16_settings", ",".join(allowed),
                 {"items": changed}, {"items": changed}, reason, actor_id=actor_id)
    return settings(con)


def _assert_isolation(con) -> None:
    values = _settings(con)
    if config.RANGE_EGRESS_ALLOWED or values.get("range.egress_allowed") != "0":
        raise ValueError("Range verweigert Start: egress muss deaktiviert sein")
    if config.RANGE_DESTRUCTIVE_ACTIONS_ALLOWED or values.get("range.destructive_actions_allowed") != "0":
        raise ValueError("Range verweigert Start: destruktive Aktionen sind gesperrt")
    if not config.RANGE_SIMULATED_ONLY or values.get("range.simulated_only") != "1":
        raise ValueError("Range verweigert Start: simulated_only muss aktiv sein")


def _safe_source_ip(seed: int) -> str:
    return SIMULATED_SOURCE_IPS[seed % len(SIMULATED_SOURCE_IPS)]


def scenarios(con, limit: int = 100) -> dict:
    rows = db.rows(con, "SELECT * FROM p16_scenarios WHERE enabled=1 ORDER BY id LIMIT ?", (limit,))
    for row in rows:
        row["mitre"] = json.loads(row.get("mitre") or "[]")
        row["event_count"] = len(SCENARIO_EVENTS.get(row["scenario_uid"], []))
        row["expected_count"] = len(SCENARIO_EXPECTATIONS.get(row["scenario_uid"], []))
    return {"items": rows, "total": len(rows)}


def rules(con, limit: int = 100) -> dict:
    rows = db.rows(con, "SELECT * FROM p16_rules ORDER BY rule_id LIMIT ?", (limit,))
    for row in rows:
        row["conditions"] = json.loads(row.get("conditions") or "{}")
    return {"items": rows, "total": len(rows)}


def rule_history(con, limit: int = 100) -> dict:
    return {"items": db.rows(con, "SELECT * FROM p16_rule_history ORDER BY id DESC LIMIT ?", (limit,))}


def toggle_rule(con, rule_id: str, enabled: bool, actor, ip, reason, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p16_rules WHERE rule_id=?", (rule_id[:80],))
    if not row:
        raise LookupError("Simulationsregel nicht gefunden")
    new = 1 if enabled else 0
    old = row["enabled"]
    con.execute("UPDATE p16_rules SET enabled=?,updated_at=? WHERE rule_id=?",
                (new, db.now(), rule_id))
    con.execute("INSERT INTO p16_rule_history(rule_id,action,old_value,new_value,actor,created_at) "
                "VALUES(?,?,?,?,?,?)", (rule_id, "enabled" if enabled else "disabled",
                                       str(old), str(new), str(actor), db.now()))
    audit_change(con, actor, ip, "range_rule_toggled", "p16_rules", rule_id,
                 {"enabled": old}, {"enabled": new}, reason, actor_id=actor_id)
    return {"rule_id": rule_id, "enabled": bool(new)}


def overview(con, days: int = 7) -> dict:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    scalar = lambda sql, args=(): int((db.one(con, sql, args) or {}).get("n") or 0)
    metrics = db.one(con, "SELECT AVG(precision) p,AVG(recall) r,AVG(f1) f,"
                          "AVG(detection_latency_ms) latency,AVG(coverage) coverage,"
                          "AVG(alert_generation_success_rate) alerts FROM p16_validation_metrics")
    return {
        "scenarios": scalar("SELECT COUNT(*) n FROM p16_scenarios WHERE enabled=1"),
        "rules": scalar("SELECT COUNT(*) n FROM p16_rules WHERE enabled=1"),
        "runs": scalar("SELECT COUNT(*) n FROM p16_runs"),
        "running_runs": scalar("SELECT COUNT(*) n FROM p16_runs WHERE status IN ('queued','running')"),
        "events": scalar("SELECT COUNT(*) n FROM p16_generated_events WHERE ts>=?", (cutoff,)),
        "actual_detections": scalar("SELECT COUNT(*) n FROM p16_actual_detections"),
        "validation_results": scalar("SELECT COUNT(*) n FROM p16_validation_results"),
        "gaps": scalar("SELECT COUNT(*) n FROM p16_validation_results WHERE outcome='false_negative'"),
        "precision": (metrics or {}).get("p"), "recall": (metrics or {}).get("r"),
        "f1": (metrics or {}).get("f"), "latency_ms": (metrics or {}).get("latency"),
        "coverage": (metrics or {}).get("coverage"), "alert_success": (metrics or {}).get("alerts"),
        "isolation": {"egress": False, "destructive_actions": False, "simulated_only": True,
                      "networks": list(config.RANGE_TEST_NETWORKS)},
        "generated_at": db.now(),
    }


def list_runs(con, status: str = "", scenario_uid: str = "", limit: int = 100, offset: int = 0) -> dict:
    where, args = [], []
    if status:
        where.append("status=?"); args.append(status[:40])
    if scenario_uid:
        where.append("scenario_uid=?"); args.append(scenario_uid[:80])
    clause = " WHERE " + " AND ".join(where) if where else ""
    total = int((db.one(con, "SELECT COUNT(*) n FROM p16_runs" + clause, tuple(args)) or {})["n"])
    rows = db.rows(con, "SELECT * FROM p16_runs" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
                   tuple(args) + (limit, offset))
    for row in rows:
        row["summary"] = json.loads(row.get("summary") or "{}")
    return {"items": rows, "total": total, "limit": limit, "offset": offset}


def get_run(con, run_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM p16_runs WHERE run_uid=?", (run_uid[:120],))
    if not row:
        raise LookupError("Range-Lauf nicht gefunden")
    row["summary"] = json.loads(row.get("summary") or "{}")
    row["events"] = db.rows(con, "SELECT * FROM p16_generated_events WHERE run_id=? ORDER BY sequence",
                            (row["id"],))
    for event in row["events"]:
        event["payload"] = json.loads(event.get("payload") or "{}")
    row["expected"] = db.rows(con, "SELECT * FROM p16_expected_detections WHERE run_id=? ORDER BY id",
                              (row["id"],))
    row["actual"] = db.rows(con, "SELECT * FROM p16_actual_detections WHERE run_id=? ORDER BY id",
                            (row["id"],))
    row["validation"] = db.rows(con, "SELECT * FROM p16_validation_results WHERE run_id=? ORDER BY id",
                                (row["id"],))
    row["metrics"] = db.one(con, "SELECT * FROM p16_validation_metrics WHERE run_id=?", (row["id"],))
    return row


def generated_events(con, run_uid: str, limit: int = 200, offset: int = 0) -> dict:
    run = db.one(con, "SELECT id FROM p16_runs WHERE run_uid=?", (run_uid[:120],))
    if not run:
        raise LookupError("Range-Lauf nicht gefunden")
    rows = db.rows(con, "SELECT * FROM p16_generated_events WHERE run_id=? ORDER BY sequence LIMIT ? OFFSET ?",
                   (run["id"], limit, offset))
    for row in rows:
        row["payload"] = json.loads(row.get("payload") or "{}")
    return {"items": rows, "run_uid": run_uid}


def cancel_run(con, run_uid: str, actor, ip, reason, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p16_runs WHERE run_uid=?", (run_uid[:120],))
    if not row:
        raise LookupError("Range-Lauf nicht gefunden")
    if row["status"] not in ("queued", "running"):
        raise ValueError("Lauf ist nicht mehr aktiv")
    con.execute("UPDATE p16_runs SET cancel_requested=1 WHERE id=?", (row["id"],))
    audit_change(con, actor, ip, "range_run_cancelled", "p16_runs", row["run_uid"],
                 {"cancel_requested": row["cancel_requested"]}, {"cancel_requested": 1},
                 reason, actor_id=actor_id)
    con.execute("INSERT INTO p16_audit_events(run_uid,action,actor,detail,created_at) VALUES(?,?,?,?,?)",
                (row["run_uid"], "cancelled", str(actor), json.dumps({"reason": reason}), db.now()))
    publish("cancelled", row["run_uid"], actor)
    return {"run_uid": row["run_uid"], "cancel_requested": True}


def start_run(con, scenario_uid: str, actor, actor_id, reason: str, ip: str) -> dict:
    _assert_isolation(con)
    scenario = db.one(con, "SELECT * FROM p16_scenarios WHERE scenario_uid=? AND enabled=1",
                      (scenario_uid[:80],))
    if not scenario:
        raise LookupError("Simulationsszenario nicht verfügbar")
    values = _settings(con)
    max_events = min(int(values.get("range.max_events_per_run", config.RANGE_MAX_EVENTS_PER_RUN)),
                     config.RANGE_MAX_EVENTS_PER_RUN)
    active = int((db.one(con, "SELECT COUNT(*) n FROM p16_runs WHERE status IN ('queued','running')")
                  or {})["n"])
    max_parallel = min(int(values.get("range.max_parallel_runs", config.RANGE_MAX_PARALLEL_RUNS)),
                       config.RANGE_MAX_PARALLEL_RUNS)
    if active >= max_parallel:
        raise ValueError("Maximale Anzahl paralleler Simulationen erreicht")
    templates = SCENARIO_EVENTS.get(scenario["scenario_uid"], [])
    if not templates or len(templates) > max_events:
        raise ValueError("Szenario hat keine zulässigen Ereignisse")
    run_uid = "PHASE16-RUN-" + uuid.uuid4().hex[:12].upper()
    namespace = config.RANGE_NAMESPACE_PREFIX + ":" + run_uid
    seed = random.SystemRandom().randrange(1, 2_000_000_000)
    con.execute("INSERT INTO p16_runs(run_uid,scenario_id,scenario_uid,status,namespace,seed,reason,"
                "requested_by,requested_by_id,started_at,egress_enabled,destructive_actions_allowed,simulated_only) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (run_uid, scenario["id"], scenario["scenario_uid"], "running", namespace, seed,
                 str(reason or "")[:500], str(actor)[:120], actor_id, db.now(), 0, 0, 1))
    run_id = int(con.execute("SELECT last_insert_rowid()").fetchone()[0])
    _simulate(con, run_id, run_uid, namespace, scenario, templates, seed, actor, ip, actor_id)
    audit_change(con, actor, ip, "range_run_started", "p16_runs", run_uid,
                 {}, {"scenario": scenario_uid, "namespace": namespace, "seed": seed},
                 reason, actor_id=actor_id)
    publish("run_started", run_uid, actor)
    return get_run(con, run_uid)


def _source_allowed(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in TEST_NETWORKS)


def _parse_conditions(raw: str) -> dict:
    try:
        value = json.loads(raw or "{}")
        return value if isinstance(value, dict) else {}
    except ValueError:
        return {}


def _simulate(con, run_id: int, run_uid: str, namespace: str, scenario: dict,
              templates: list[dict], seed: int, actor, ip, actor_id) -> None:
    rng = random.Random(seed)
    base = datetime.now(timezone.utc).replace(microsecond=0)
    source_ip = _safe_source_ip(seed)
    if not _source_allowed(source_ip):
        raise ValueError("Simulations-IP liegt außerhalb dokumentierter TEST-NET-Netze")
    expectation_ids: dict[str, int] = {}
    for rule_id, mitre, rationale in SCENARIO_EXPECTATIONS.get(scenario["scenario_uid"], []):
        expectation_uid = "PHASE16-EXP-" + uuid.uuid4().hex[:10].upper()
        cur = con.execute("INSERT INTO p16_expected_detections(run_id,expectation_uid,rule_id,mitre,severity,"
                          "window_seconds,rationale) VALUES(?,?,?,?,?,?,?)",
                          (run_id, expectation_uid, rule_id, mitre, "high", 300, rationale))
        expectation_ids[rule_id] = int(cur.lastrowid)
    true_negative_events = 0
    expected_rules = set(expectation_ids)
    cancelled = False
    for index, template in enumerate(templates, 1):
        running = db.one(con, "SELECT cancel_requested FROM p16_runs WHERE id=?", (run_id,))
        if running and running["cancel_requested"]:
            cancelled = True
            break
        event_uid = "PHASE16-EVT-" + uuid.uuid4().hex[:10].upper()
        ts = (base + timedelta(seconds=index)).isoformat(timespec="seconds")
        payload = {"namespace": namespace, "run_uid": run_uid, "scenario": scenario["scenario_uid"],
                   "detail": template["detail"], "simulated": True, "egress": False,
                   "destructive": False, "jitter_ms": rng.randint(0, 250)}
        event = {"event_type": template["event_type"], "severity": template["severity"],
                 "src_ip": source_ip, "target_host": template["target"],
                 "user_name": template["user"], "title": template["title"],
                 "description": template["detail"], "host_name": template["target"],
                 "mitre": template["mitre"], "is_demo": 1}
        con.execute("INSERT INTO p16_generated_events(run_id,event_uid,sequence,ts,event_type,title,description,"
                    "source_ip,target_host,user_name,severity,mitre,payload,namespace) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (run_id, event_uid, index, ts, event["event_type"], event["title"],
                     event["description"], source_ip, template["target"], template["user"],
                     event["severity"], template["mitre"],
                     json.dumps(payload, ensure_ascii=False, sort_keys=True), namespace))
        evaluation_started = time.perf_counter()
        for rule in db.rows(con, "SELECT * FROM p16_rules WHERE enabled=1 ORDER BY rule_id"):
            matched, why = detection._condition_matches(con, event, _parse_conditions(rule["conditions"]))
            if not matched:
                continue
            expectation_id = expectation_ids.get(rule["rule_id"])
            detected_at = db.now()
            # Gemessen wird die reale Auswertungszeit der bestehenden
            # Bedingungslogik – kein aus Zeitstempeln abgeleiteter Ersatzwert.
            latency = round((time.perf_counter() - evaluation_started) * 1000, 3)
            alert_uid = "PHASE16-ALT-" + uuid.uuid4().hex[:10].upper()
            reason = f"PHASE16-SIMULATION namespace={namespace} run={run_uid}; {why}"
            con.execute("INSERT INTO alerts(alert_uid,ts,rule_id,title,severity,status,description,mitre,"
                        "is_demo,reason,src_ip,dst_ip,systems,correlation_id,priority) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (alert_uid, detected_at, rule["rule_id"],
                         f"SYNTHETIC {rule['name']}: {event['title']}"[:200],
                         rule["severity"], "new", template["detail"], rule["mitre"], 1,
                         reason[:500], source_ip, template["target"], "range-simulation",
                         namespace[:64], 10))
            alert_id = int(con.execute("SELECT last_insert_rowid()").fetchone()[0])
            detection_uid = "PHASE16-DET-" + uuid.uuid4().hex[:10].upper()
            con.execute("INSERT INTO p16_actual_detections(run_id,detection_uid,expectation_id,event_uid,alert_id,"
                        "rule_id,mitre,detected_at,latency_ms,alert_generated,reason) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                        (run_id, detection_uid, expectation_id, event_uid, alert_id,
                         rule["rule_id"], rule["mitre"], detected_at, round(latency, 2), 1,
                         f"{why}; {reason}"[:500]))
            audit_change(con, actor, ip, "range_alert_created", "alerts", alert_uid,
                         {}, {"alert_uid": alert_uid, "rule_id": rule["rule_id"],
                              "namespace": namespace, "simulated": True},
                         reason, actor_id=actor_id)
        if not any(_expected_for_event(rule_id, template["event_type"])
                   for rule_id in expected_rules):
            true_negative_events += 1
    expectation_rows = db.rows(con, "SELECT * FROM p16_expected_detections WHERE run_id=? ORDER BY id", (run_id,))
    tp = 0
    fn = 0
    for exp in expectation_rows:
        actual = db.one(con, "SELECT * FROM p16_actual_detections WHERE run_id=? AND rule_id=? ORDER BY id LIMIT 1",
                        (run_id, exp["rule_id"]))
        outcome = "true_positive" if actual else "false_negative"
        if actual:
            tp += 1
            con.execute("UPDATE p16_actual_detections SET expectation_id=? WHERE id=?",
                        (exp["id"], actual["id"]))
        else:
            fn += 1
        con.execute("INSERT INTO p16_validation_results(run_id,expectation_id,outcome,rule_id,detail,created_at) "
                    "VALUES(?,?,?,?,?,?)",
                    (run_id, exp["id"], outcome, exp["rule_id"],
                     "simulation rule matched expected detection" if actual else
                     "no actual detection for declared expectation", db.now()))
    false_positives = int((db.one(con, "SELECT COUNT(*) n FROM p16_actual_detections "
                                  "WHERE run_id=? AND expectation_id IS NULL", (run_id,)) or {})["n"])
    if false_positives:
        for actual in db.rows(con, "SELECT * FROM p16_actual_detections WHERE run_id=? AND expectation_id IS NULL",
                              (run_id,)):
            con.execute("INSERT INTO p16_validation_results(run_id,expectation_id,outcome,rule_id,detail,created_at) "
                        "VALUES(?,?,?,?,?,?)",
                        (run_id, None, "false_positive", actual["rule_id"],
                         "actual detection without declared expectation", db.now()))
    tn = max(0, true_negative_events - false_positives)
    precision = tp / (tp + false_positives) if tp + false_positives else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)) if precision is not None and recall is not None and \
        (precision + recall) else None
    latencies = [float(r["latency_ms"]) for r in db.rows(
        con, "SELECT latency_ms FROM p16_actual_detections WHERE run_id=?", (run_id,))]
    latency = round(sum(latencies) / len(latencies), 2) if latencies else None
    coverage = tp / len(expectation_rows) if expectation_rows else None
    actual_count = int((db.one(con, "SELECT COUNT(*) n FROM p16_actual_detections WHERE run_id=?",
                               (run_id,)) or {})["n"])
    alert_success = 1.0 if actual_count == 0 else round(
        int((db.one(con, "SELECT COUNT(*) n FROM p16_actual_detections WHERE run_id=? AND alert_generated=1",
                    (run_id,)) or {})["n"]) / actual_count, 4)
    con.execute("INSERT INTO p16_validation_metrics(run_id,true_positive,false_positive,false_negative,"
                "true_negative,precision,recall,f1,detection_latency_ms,coverage,"
                "alert_generation_success_rate,calculated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (run_id, tp, false_positives, fn, tn, precision, recall, f1, latency,
                 coverage, alert_success, db.now()))
    status = "cancelled" if cancelled else "completed"
    summary = {"true_positive": tp, "false_positive": false_positives, "false_negative": fn,
               "true_negative": tn, "precision": precision, "recall": recall, "f1": f1,
               "detection_latency_ms": latency, "coverage": coverage,
               "alert_generation_success_rate": alert_success, "namespace": namespace,
               "simulated_only": True, "egress": False, "destructive_actions": False,
               "cancelled": cancelled}
    con.execute("UPDATE p16_runs SET status=?,finished_at=?,summary=? WHERE id=?",
                (status, db.now(), json.dumps(summary, ensure_ascii=False, sort_keys=True), run_id))
    con.execute("INSERT INTO p16_audit_events(run_uid,action,actor,detail,created_at) VALUES(?,?,?,?,?)",
                (run_uid, status, str(actor), json.dumps(summary, ensure_ascii=False), db.now()))
    audit_change(con, actor, ip, "range_run_" + status, "p16_runs", run_uid,
                 {"status": "running"}, {"status": status, "summary": summary},
                 "Abschluss der sicheren Simulation" if not cancelled else
                 "Simulation wurde nach Abbruchanforderung beendet", actor_id=actor_id)


def _expected_for_event(rule_id: str, event_type: str) -> bool:
    mapping = {v[0][0]: k for k, v in SCENARIO_EXPECTATIONS.items()}
    scenario_uid = mapping.get(rule_id, "")
    return any(t["event_type"] == event_type for t in SCENARIO_EVENTS.get(scenario_uid, []))


def validation(con, run_uid: str = "", limit: int = 100) -> dict:
    if run_uid:
        run = db.one(con, "SELECT id FROM p16_runs WHERE run_uid=?", (run_uid[:120],))
        if not run:
            raise LookupError("Range-Lauf nicht gefunden")
        return {"items": db.rows(con, "SELECT * FROM p16_validation_results WHERE run_id=? ORDER BY id LIMIT ?",
                                 (run["id"], limit))}
    return {"items": db.rows(con, "SELECT v.*,r.run_uid FROM p16_validation_results v "
                                  "JOIN p16_runs r ON r.id=v.run_id ORDER BY v.id DESC LIMIT ?", (limit,))}


def metrics(con, limit: int = 100) -> dict:
    rows = db.rows(con, "SELECT m.*,r.run_uid,r.scenario_uid,r.namespace FROM p16_validation_metrics m "
                        "JOIN p16_runs r ON r.id=m.run_id ORDER BY m.run_id DESC LIMIT ?", (limit,))
    return {"items": rows}


def timeline(con, run_uid: str) -> dict:
    run = db.one(con, "SELECT id,namespace FROM p16_runs WHERE run_uid=?", (run_uid[:120],))
    if not run:
        raise LookupError("Range-Lauf nicht gefunden")
    steps = []
    for row in db.rows(con, "SELECT ts,event_type,title,severity,mitre,event_uid FROM p16_generated_events "
                            "WHERE run_id=? ORDER BY sequence", (run["id"],)):
        steps.append(dict(row, kind="event", simulated=True))
    for row in db.rows(con, "SELECT detected_at ts,rule_id,mitre,reason,detection_uid FROM p16_actual_detections "
                            "WHERE run_id=? ORDER BY detected_at,id", (run["id"],)):
        steps.append({"ts": row["ts"], "kind": "detection", "rule_id": row["rule_id"],
                      "mitre": row["mitre"], "title": "SYNTHETIC Erkennung",
                      "severity": "info", "detail": row["reason"], "id": row["detection_uid"],
                      "simulated": True})
    steps.sort(key=lambda x: (x.get("ts", ""), x.get("kind", "")))
    return {"run_uid": run_uid, "namespace": run["namespace"], "steps": steps,
            "replay_only": True, "egress": False}


def replay(con, run_uid: str) -> dict:
    data = timeline(con, run_uid)
    data["replay"] = [{"step": i, **step} for i, step in enumerate(data["steps"], 1)]
    return data


def mitre_matrix(con) -> dict:
    rows = db.rows(con, """
        SELECT t.code,t.name,t.tactic,
          (SELECT COUNT(*) FROM p16_expected_detections e WHERE e.mitre=t.code) expected,
          (SELECT COUNT(*) FROM p16_validation_results v WHERE v.outcome='true_positive'
            AND v.rule_id IN (SELECT rule_id FROM p16_expected_detections WHERE mitre=t.code)) detected,
          (SELECT COUNT(*) FROM p16_validation_results v WHERE v.outcome='false_negative'
            AND v.rule_id IN (SELECT rule_id FROM p16_expected_detections WHERE mitre=t.code)) missed
        FROM p16_mitre_techniques t ORDER BY t.tactic,t.code
    """)
    return {"items": rows, "gaps": [r for r in rows if r["expected"] and not r["detected"]]}


def audit_events(con, limit: int = 100) -> dict:
    return {"items": db.rows(con, "SELECT * FROM p16_audit_events ORDER BY id DESC LIMIT ?", (limit,))}


def report(con, days: int = 7, fmt: str = "json") -> dict:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    runs = db.rows(con, "SELECT run_uid,scenario_uid,status,started_at,finished_at,summary "
                        "FROM p16_runs WHERE started_at>=? ORDER BY id DESC LIMIT 500", (cutoff,))
    for row in runs:
        row["summary"] = json.loads(row.get("summary") or "{}")
    matrix = mitre_matrix(con)["items"]
    return {"kind": "range_validation", "format": fmt, "window_days": days,
            "generated_at": db.now(), "simulated_only": True,
            "sources": ["p16_runs", "p16_validation_results", "p16_validation_metrics",
                        "p16_mitre_techniques"],
            "runs": runs, "mitre": matrix}
