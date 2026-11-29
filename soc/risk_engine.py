"""Risiko-, Score- und Posture-Bewertung für das SOC Intelligence Center.

Alle Bewertungen entstehen ausschließlich aus vorhandenen SOC-Daten. Gewichtungen
und Schwellen liegen konfigurierbar in ``risk_config`` und sind über eine
versionierte Formel dokumentiert. Fehlende Daten werden nicht als positiv
gewertet, sondern senken die Datenqualität und werden als Einschränkung
ausgewiesen.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone

from . import db

MODEL_VERSION = "1.0"

RISK_LEVELS = ("critical", "high", "medium", "low", "unknown")
POSTURE_CATEGORIES = (
    "Asset Security", "Vulnerability Management", "Endpoint Security",
    "Network Security", "Threat Exposure", "Incident Management",
    "Detection Coverage", "Data Source Health", "Response Readiness",
    "Automation Health",
)
RECOMMENDATION_STATUSES = ("offen", "in Bearbeitung", "abgeschlossen", "verworfen")
RISK_CASE_STATUSES = ("Neu", "Analyse", "Maßnahme erforderlich", "In Bearbeitung",
                      "Beobachtung", "Akzeptiert", "Behoben", "Geschlossen")

DEFAULT_CONFIG = {
    "risk.weight.vulnerability": 12.0, "risk.weight.criticality": 10.0,
    "risk.weight.threat": 10.0, "risk.weight.alert": 8.0,
    "risk.weight.incident": 10.0, "risk.weight.exposure": 6.0,
    "risk.weight.endpoint": 6.0, "risk.weight.network": 5.0,
    "risk.weight.data_quality": 5.0,
    "risk.threshold.critical": 70.0, "risk.threshold.high": 50.0,
    "risk.threshold.medium": 30.0, "risk.stale_days": 30,
    "risk.floor.critical_asset_confirmed": 50.0,
    "score.penalty.critical_incident": 12.0, "score.penalty.critical_vuln": 8.0,
    "score.penalty.ioc_hit": 5.0, "score.penalty.sla_breach": 6.0,
    "score.penalty.source_down": 5.0, "score.model_version": MODEL_VERSION,
}

MAX_CONFIG = {"risk.weight.vulnerability": 20, "risk.weight.criticality": 15,
              "risk.weight.threat": 12, "risk.weight.alert": 12,
              "risk.weight.incident": 15, "risk.weight.exposure": 8,
              "risk.weight.endpoint": 8, "risk.weight.network": 8,
              "risk.weight.data_quality": 8, "risk.floor.critical_asset_confirmed": 100,
              "score.penalty.critical_incident": 20,
              "score.penalty.critical_vuln": 15, "score.penalty.ioc_hit": 10,
              "score.penalty.sla_breach": 10, "score.penalty.source_down": 10}


def _parse(value):
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value))
    except (ValueError, TypeError):
        return None


def config_values(con) -> dict:
    values = dict(DEFAULT_CONFIG)
    for row in db.rows(con, "SELECT key,value FROM risk_config"):
        parsed = _parse(row["value"])
        if parsed is not None:
            values[row["key"]] = parsed
    return values


def risk_level(score: float, cfg: dict) -> str:
    if score >= cfg["risk.threshold.critical"]:
        return "critical"
    if score >= cfg["risk.threshold.high"]:
        return "high"
    if score >= cfg["risk.threshold.medium"]:
        return "medium"
    return "low"


def _recent(value, days: int) -> bool:
    if not value:
        return False
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed >= datetime.now(timezone.utc) - timedelta(days=days)
    except (ValueError, TypeError):
        return False


def _limit(value, maximum: float, minimum: float = 0.0) -> float:
    return max(minimum, min(maximum, float(value)))


def _factor(key, label, weight, maximum, detail, evidence):
    return {"key": key, "label": label, "weight": round(float(weight), 2),
            "maximum": maximum, "detail": str(detail)[:300],
            "evidence": str(evidence)[:300]}


def data_quality(con, asset_id: str | None, cfg: dict) -> tuple[float, str, list[str]]:
    """Datenqualität 0-100; unbekannt, wenn keine verlässliche Basis existiert."""
    limitations = []
    signals = []
    if asset_id:
        asset = db.one(con, "SELECT * FROM assets WHERE id=?", (asset_id,))
        if not asset:
            return 0.0, "unknown", ["Asset nicht im Inventar"]
        signals.append(0.7 if asset.get("criticality") not in ("", "unknown") else 0.3)
        signals.append(0.7 if asset.get("ip") else 0.3)
        signals.append(0.8 if _recent(asset.get("last_seen"), int(cfg["risk.stale_days"])) else 0.2)
        if not _recent(asset.get("last_seen"), int(cfg["risk.stale_days"])):
            limitations.append("Asset-Kontakt veraltet oder unbekannt")
    else:
        count = db.one(con, "SELECT COUNT(*) n FROM assets")["n"]
        signals.append(0.9 if count else 0.0)
        if not count:
            limitations.append("Keine Assets im Inventar")
    sources = db.one(con, "SELECT COUNT(*) n FROM data_sources WHERE enabled=1")["n"]
    signals.append(0.6 if sources else 0.2)
    if not sources:
        limitations.append("Keine aktiven Datenquellen")
    if not db.one(con, "SELECT COUNT(*) n FROM events")["n"]:
        limitations.append("Keine normalisierten Ereignisse vorhanden")
    if not signals:
        return 0.0, "unknown", limitations or ["Keine Datenbasis"]
    score = round(sum(signals) / len(signals) * 100, 1)
    level = "high" if score >= 80 else "medium" if score >= 50 else "low"
    return score, level, limitations


def _ioc_hits(con, values: set[str]) -> list[dict]:
    if not values:
        return []
    hits = []
    for ioc in db.rows(con, "SELECT type,value,severity,confidence,source FROM iocs "
                            "WHERE active=1 AND is_demo=0"):
        candidate = str(ioc.get("value") or "").strip().lower()
        if candidate and candidate in values:
            hits.append(ioc)
    return hits[:20]


def _asset_values(asset: dict | None) -> set[str]:
    if not asset:
        return set()
    values = set()
    for key in ("ip", "name", "mac"):
        val = str(asset.get(key) or "").strip()
        if val:
            values.add(val.lower())
    return values


def assess_asset(con, asset_id: str, cfg: dict | None = None) -> dict:
    """Nachvollziehbare Risikobewertung eines Assets aus echten SOC-Daten."""
    cfg = cfg or config_values(con)
    asset = db.one(con, "SELECT * FROM assets WHERE id=?", (asset_id,))
    if not asset:
        return {"error": "Asset nicht gefunden"}
    values = _asset_values(asset)
    factors = []
    evidence = []
    limitations = []

    vulns = db.rows(con, "SELECT cve,cvss,severity,exploitability,patch_status,discovered_at,closed_at "
                          "FROM vulnerabilities WHERE asset_id=? AND closed_at IS NULL", (asset_id,))
    vuln_score = 0.0
    for v in vulns:
        cvss = _parse(v.get("cvss")) or 0.0
        base = _limit(cvss * 2.5, 10)
        if str(v.get("exploitability") or "").lower() in ("high", "confirmed", "kev"):
            base = _limit(base + 2, 12)
        if str(v.get("patch_status") or "").lower() in ("open", "overdue"):
            base = _limit(base + 1, 12)
        vuln_score += base
    vuln_score = _limit(vuln_score, 20)
    factors.append(_factor("vulnerability", "Offene Schwachstellen (CVSS, Exploitability, Patch)",
                           vuln_score / 20 * cfg["risk.weight.vulnerability"], 20,
                           f"{len(vulns)} offene Schwachstellen",
                           ", ".join(str(v.get("cve")) for v in vulns[:8]) or "keine"))
    if not vulns:
        limitations.append("Keine Schwachstellendaten für dieses Asset")

    criticality = str(asset.get("criticality") or "unknown").lower()
    crit_map = {"critical": 15, "high": 11, "medium": 6, "low": 2}
    crit_score = _limit(crit_map.get(criticality, 0), 15)
    factors.append(_factor("criticality", "Asset-Kritikalität",
                           crit_score / 15 * cfg["risk.weight.criticality"], 15,
                           criticality, asset_id))

    hits = _ioc_hits(con, values)
    threat_score = _limit(sum({"critical": 8, "high": 6, "medium": 4, "low": 2, "info": 1}.get(
        str(h.get("severity") or "info").lower(), 1) for h in hits), 12)
    factors.append(_factor("threat", "Bestätigte IOC-Treffer",
                           threat_score / 12 * cfg["risk.weight.threat"], 12,
                           f"{len(hits)} Treffer", ", ".join(str(h.get("value")) for h in hits[:8]) or "keine"))

    if values:
        placeholders = ",".join("?" for _ in values)
        ordered = sorted(values)
        alerts = db.rows(
            con, "SELECT severity FROM alerts WHERE status IN ('new','acknowledged','in_progress') "
                 f"AND (systems LIKE ? OR dst_ip IN ({placeholders}) OR src_ip IN ({placeholders}))",
            tuple(["%" + asset_id + "%"] + ordered + ordered))
    else:
        alerts = db.rows(con, "SELECT severity FROM alerts WHERE status IN "
                              "('new','acknowledged','in_progress') AND systems LIKE ?",
                         ("%" + asset_id + "%",))
    alert_sev = {"critical": 8, "high": 6, "medium": 4, "low": 2, "info": 1}
    alert_score = _limit(sum(alert_sev.get(str(a.get("severity") or "info").lower(), 1)
                             for a in alerts), 12)
    factors.append(_factor("alert", "Offene Security Alerts",
                           alert_score / 12 * cfg["risk.weight.alert"], 12,
                           f"{len(alerts)} offene Alerts", asset_id))

    incidents = db.rows(con, "SELECT priority_code,status FROM incidents WHERE status NOT IN "
                             "('closed','resolved','Gelöst','In Bearbeitung') AND "
                             "(affected_systems LIKE ? OR systems LIKE ?)",
                        ("%" + asset_id + "%", "%" + str(asset.get("name") or "") + "%"))
    inc_score = _limit(sum({"P1": 15, "P2": 10, "P3": 6, "P4": 3}.get(
        str(i.get("priority_code") or "P3"), 3) for i in incidents), 15)
    factors.append(_factor("incident", "Zugehörige offene Incidents",
                           inc_score / 15 * cfg["risk.weight.incident"], 15,
                           f"{len(incidents)} offene Incidents", asset_id))

    exposed = db.one(con, "SELECT COUNT(*) n FROM network_connections WHERE asset_id=? AND "
                          "suspicious=1 AND ts>=?", (asset_id,
                          (datetime.now(timezone.utc) - timedelta(days=7)).isoformat(timespec="seconds")))["n"]
    exposure_score = _limit(exposed * 2, 8)
    factors.append(_factor("exposure", "Auffällige Netzwerkaktivität (7 Tage)",
                           exposure_score / 8 * cfg["risk.weight.exposure"], 8,
                           f"{exposed} auffällige Verbindungen", asset_id))

    endpoint_status = str(asset.get("status") or "unknown").lower()
    endpoint_score = {"compromised": 8, "at_risk": 6, "degraded": 4, "healthy": 1}.get(endpoint_status, 3)
    factors.append(_factor("endpoint", "Endpoint-Sicherheitszustand",
                           endpoint_score / 8 * cfg["risk.weight.endpoint"], 8,
                           endpoint_status, asset_id))
    if endpoint_status == "unknown":
        limitations.append("Endpoint-Status unbekannt")

    dq, dq_level, dq_limits = data_quality(con, asset_id, cfg)
    factors.append(_factor("data_quality", "Datenqualität (Fehlende/veraltete Daten)",
                           (100 - dq) / 100 * cfg["risk.weight.data_quality"], 8,
                           f"{dq}% ({dq_level})", asset_id))
    limitations.extend(dq_limits)

    score = round(_limit(sum(f["weight"] for f in factors), 100), 1)
    # Dokumentierte Untergrenze: Ein kritisch klassifiziertes Asset mit
    # bestätigtem IOC-Treffer oder bestätigt ausnutzbarer kritischer
    # Schwachstelle darf nicht unter "high" fallen. Das ist keine Erfindung
    # von Daten, sondern eine konservative Gewichtungsregel.
    confirmed_critical = criticality == "critical" and (
        bool(hits) or any(str(v.get("exploitability") or "").lower() in
                          ("high", "confirmed", "kev") and
                          (_parse(v.get("cvss")) or 0) >= 9.0 for v in vulns))
    if confirmed_critical:
        floor = _limit(cfg.get("risk.floor.critical_asset_confirmed", 50.0), 100, 0)
        if score < floor:
            score = round(floor, 1)
            limitations.append("Kritische Untergrenze angewendet (bestätigte Kritikalität)")
    score = max(score, round(100 - dq, 1) if dq < 50 else 0)
    level = risk_level(score, cfg)
    ts = db.now()
    return {
        "asset_id": asset_id, "asset_name": asset.get("name"), "ts": ts,
        "score": score, "level": level, "inherent_score": round(min(100, score + 10), 1),
        "residual_score": score, "factors": factors,
        "evidence": {"vulnerabilities": [str(v.get("cve")) for v in vulns[:20]],
                     "iocs": [str(h.get("value")) for h in hits[:20]],
                     "open_alerts": len(alerts), "open_incidents": len(incidents)},
        "recommendations": [], "data_quality": dq, "data_quality_level": dq_level,
        "sources": ["assets", "vulnerabilities", "iocs", "alerts", "incidents",
                    "network_connections", "data_sources"],
        "limitations": limitations, "model_version": cfg.get("score.model_version", MODEL_VERSION),
    }


def persist_assessment(con, result: dict, actor: str = "system") -> dict:
    uid = "RISK-" + uuid.uuid4().hex[:12].upper()
    previous = db.one(con, "SELECT score,level FROM risk_assessments WHERE asset_id=? "
                           "ORDER BY id DESC LIMIT 1", (result["asset_id"],))
    con.execute(
        "INSERT INTO risk_assessments(assessment_uid,ts,asset_id,category,score,level,inherent_score,"
        "residual_score,factors,evidence,recommendations,data_quality,data_quality_level,sources,"
        "limitations,model_version,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (uid, result["ts"], result["asset_id"], "asset", result["score"], result["level"],
         result.get("inherent_score", 0), result.get("residual_score", result["score"]),
         json.dumps(result["factors"]), json.dumps(result["evidence"]),
         json.dumps(result.get("recommendations", [])), result["data_quality"],
         result["data_quality_level"], json.dumps(result["sources"]),
         json.dumps(result["limitations"]), result["model_version"], actor))
    assessment_id = con.execute("SELECT last_insert_rowid() id").fetchone()["id"]
    con.execute(
        "INSERT INTO risk_history(assessment_id,asset_id,ts,event,old_score,new_score,old_level,new_level,"
        "measures,actor,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (assessment_id, result["asset_id"], result["ts"], "assessment",
         previous["score"] if previous else None, result["score"],
         previous["level"] if previous else None, result["level"], "", actor,
         "Automatische Neubewertung aus aktuellen SOC-Daten"))
    result["assessment_uid"] = uid
    result["id"] = assessment_id
    return result


def calculate_security_score(con, period: str = "current", scope: str = "global",
                             asset_group: str = "", actor: str = "system") -> dict:
    """Globaler Security Score 0-100 mit dokumentierten Abzügen und Datenqualität."""
    cfg = config_values(con)
    penalties = []
    sources = []
    limitations = []

    critical_incidents = db.one(con, "SELECT COUNT(*) n FROM incidents WHERE status NOT IN "
                                     "('closed','resolved','Gelöst') AND (priority_code='P1' OR severity='critical')")["n"]
    penalties.append(("critical_incidents", critical_incidents,
                      cfg["score.penalty.critical_incident"], "Kritische offene Incidents"))
    critical_vulns = db.one(con, "SELECT COUNT(*) n FROM vulnerabilities WHERE closed_at IS NULL "
                                 "AND (UPPER(severity)='CRITICAL' OR cvss>=9.0)")["n"]
    penalties.append(("critical_vulnerabilities", critical_vulns,
                      cfg["score.penalty.critical_vuln"], "Kritische offene Schwachstellen"))
    ioc_hits = db.one(con, "SELECT COUNT(*) n FROM iocs WHERE active=1 AND is_demo=0")["n"]
    penalties.append(("active_iocs", ioc_hits, cfg["score.penalty.ioc_hit"], "Aktive IOC-Einträge"))
    sla_breaches = db.one(con, "SELECT COUNT(*) n FROM sla_tracking WHERE state='breached'")["n"] if \
        db.one(con, "SELECT COUNT(*) n FROM sqlite_master WHERE type='table' AND name='sla_tracking'")["n"] else 0
    penalties.append(("sla_breaches", sla_breaches, cfg["score.penalty.sla_breach"], "SLA-Verletzungen"))
    source_down = db.one(con, "SELECT COUNT(*) n FROM data_sources WHERE enabled=1 AND "
                              "(status='down' OR last_success IS NULL)")["n"] if \
        db.one(con, "SELECT COUNT(*) n FROM data_sources WHERE enabled=1")["n"] else 0
    penalties.append(("sources_down", source_down, cfg["score.penalty.source_down"],
                      "Ausgefallene/unkontaktierte Datenquellen"))

    dq, dq_level, dq_limits = data_quality(con, None, cfg)
    limitations.extend(dq_limits)
    penalty_total = 0.0
    factors = []
    for key, count, weight, label in penalties:
        deduction = round(_limit(count * weight, weight * 5), 1)
        penalty_total += deduction
        factors.append({"key": key, "label": label, "count": count,
                        "weight_per_item": weight, "deduction": deduction})
    score = round(_limit(100 - penalty_total, 0, 100), 1)
    if dq < 50:
        limitations.append(f"Datumqualität {dq}% – Score eingeschränkt aussagekräftig")
    grade = ("critical" if score < 40 else "high" if score < 60 else
             "elevated" if score < 80 else "normal") if dq >= 30 else "unknown"
    result = {
        "ts": db.now(), "period": period, "scope": scope, "asset_group": asset_group,
        "score": score, "grade": grade, "factors": factors,
        "data_quality": dq, "data_quality_level": dq_level,
        "sources": ["incidents", "vulnerabilities", "iocs", "sla_tracking", "data_sources", "events"],
        "limitations": limitations, "model_version": cfg.get("score.model_version", MODEL_VERSION),
        "method": ("100 minus summierte, gedeckelte Abzüge. Jeder Abzug = Anzahl * konfiguriertes Gewicht, "
                   "maximal 5x das Gewicht je Faktor. Fehlende Daten senken die Datenqualität."),
    }
    con.execute(
        "INSERT INTO security_score_snapshots(ts,scope,asset_group,period,score,grade,factors,data_quality,"
        "data_quality_level,sources,limitations,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (result["ts"], scope, asset_group, period, score, grade, json.dumps(factors), dq,
         dq_level, json.dumps(result["sources"]), json.dumps(limitations), actor))
    return result


def assess_posture(con, actor: str = "system") -> list[dict]:
    """Security Posture je Kategorie aus realen Zählungen, mit Datenqualität."""
    cfg = config_values(con)
    results = []
    def count(sql, args=()):
        try:
            return db.one(con, sql, args)["n"]
        except Exception:
            return 0
    definitions = [
        ("Asset Security", count("SELECT COUNT(*) n FROM assets WHERE criticality IN ('high','critical')"),
         count("SELECT COUNT(*) n FROM assets WHERE status NOT IN ('healthy','active','unknown')"),
         ["assets"]),
        ("Vulnerability Management", count("SELECT COUNT(*) n FROM vulnerabilities WHERE closed_at IS NULL"),
         count("SELECT COUNT(*) n FROM vulnerabilities WHERE closed_at IS NULL AND due_date<>'' AND due_date<?",
               (db.now(),)), ["vulnerabilities"]),
        ("Endpoint Security", count("SELECT COUNT(*) n FROM assets WHERE status='compromised'"),
         count("SELECT COUNT(*) n FROM assets WHERE status NOT IN ('healthy','active')"), ["assets"]),
        ("Network Security", count("SELECT COUNT(*) n FROM network_connections WHERE suspicious=1"),
         count("SELECT COUNT(*) n FROM firewall_rules WHERE applied=0"), ["network_connections", "firewall_rules"]),
        ("Threat Exposure", count("SELECT COUNT(*) n FROM iocs WHERE active=1 AND is_demo=0"),
         count("SELECT COUNT(*) n FROM threat_feeds WHERE status<>'ok'"), ["iocs", "threat_feeds"]),
        ("Incident Management", count("SELECT COUNT(*) n FROM incidents WHERE status NOT IN "
                                      "('closed','resolved','Gelöst')"),
         count("SELECT COUNT(*) n FROM sla_tracking WHERE state='breached'"), ["incidents", "sla_tracking"]),
        ("Detection Coverage", count("SELECT COUNT(*) n FROM detection_rules WHERE enabled=1"),
         count("SELECT COUNT(*) n FROM detection_coverage WHERE status='unknown'"),
         ["detection_rules", "detection_coverage"]),
        ("Data Source Health", count("SELECT COUNT(*) n FROM data_sources WHERE enabled=1"),
         count("SELECT COUNT(*) n FROM data_sources WHERE enabled=1 AND status='down'"), ["data_sources"]),
        ("Response Readiness", count("SELECT COUNT(*) n FROM soar_rules WHERE enabled=1"),
         count("SELECT COUNT(*) n FROM soar_executions WHERE status IN ('failed','error')"),
         ["soar_rules", "soar_executions"]),
        ("Automation Health", count("SELECT COUNT(*) n FROM soar_executions WHERE status='success'"),
         count("SELECT COUNT(*) n FROM soar_executions WHERE status IN ('failed','error','pending')"),
         ["soar_executions"]),
    ]
    ts = db.now()
    for category, systems, issues, srcs in definitions:
        score = round(_limit(100 - systems * 3 - issues * 5, 0, 100), 1)
        level = ("critical" if score < 40 else "high" if score < 60 else
                 "elevated" if score < 80 else "normal")
        dq, dq_level, _ = data_quality(con, None, cfg)
        previous = db.one(con, "SELECT score FROM posture_assessments WHERE category=? "
                               "ORDER BY id DESC LIMIT 1", (category,))
        trend = "unknown"
        if previous:
            trend = "improving" if score > previous["score"] + 2 else \
                    "degrading" if score < previous["score"] - 2 else "stable"
        con.execute(
            "INSERT INTO posture_assessments(ts,category,score,level,affected_systems,open_issues,trend,"
            "data_quality,recommendations,sources,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (ts, category, score, level, systems, issues, trend, dq, "[]", json.dumps(srcs), actor))
        results.append({"category": category, "score": score, "level": level,
                        "affected_systems": systems, "open_issues": issues, "trend": trend,
                        "data_quality": dq, "sources": srcs})
    return results


def build_feed(con, limit: int = 100) -> list[dict]:
    """Zentraler Intelligence Feed aus echten Einträgen aller Module."""
    entries = []
    def add(ts, category, severity, module, ref, title, detail, asset_id, status, view, param=""):
        entries.append({"ts": ts, "category": category, "severity": severity,
                        "source_module": module, "source_ref": str(ref), "title": title,
                        "detail": str(detail)[:300], "asset_id": str(asset_id or ""),
                        "status": status, "link_view": view, "link_param": str(param)})
    for a in db.rows(con, "SELECT ts,alert_uid,title,severity,status,systems,priority_code FROM alerts "
                          "ORDER BY ts DESC LIMIT 50"):
        if a["severity"] in ("critical", "high") or a.get("priority_code") in ("P1", "P2"):
            add(a["ts"], "Alert", a["severity"], "alerts", a["alert_uid"], a["title"],
                a.get("systems") or "", "", a["status"], "alarms", a["alert_uid"])
    for i in db.rows(con, "SELECT id,detected_at,incident_uid,title,severity,priority_code,status FROM incidents "
                          "ORDER BY detected_at DESC LIMIT 50"):
        if i["severity"] in ("critical", "high") or i.get("priority_code") in ("P1", "P2"):
            add(i["detected_at"], "Incident", i["severity"], "incidents", i["incident_uid"], i["title"],
                i["status"], "", i["status"], "incidents", i["id"])
    for v in db.rows(con, "SELECT discovered_at,cve,title,severity,asset_id,patch_status FROM vulnerabilities "
                          "WHERE closed_at IS NULL ORDER BY discovered_at DESC LIMIT 50"):
        if str(v["severity"]).lower() in ("critical", "high"):
            add(v["discovered_at"], "Schwachstelle", v["severity"], "vulnerabilities", v["cve"],
                v["title"], v["patch_status"], v["asset_id"], "open", "vulnerabilities", v["cve"])
    for r in db.rows(con, "SELECT ts,rule_id,action,status,detail FROM soar_executions "
                          "WHERE status IN ('failed','error') ORDER BY ts DESC LIMIT 30"):
        add(r["ts"], "SOAR", "high", "soar", r["rule_id"], f"Fehlgeschlagene Automatisierung: {r['action']}",
            r["detail"], "", r["status"], "soar", r["rule_id"])
    for h in db.rows(con, "SELECT created_at,entity_id,title,detail,severity,status FROM health_events "
                          "WHERE status='open' ORDER BY created_at DESC LIMIT 30"):
        add(h["created_at"], "Datenquelle", h["severity"] or "high", "sources", h["entity_id"],
            h["title"], h["detail"], "", h["status"], "health", h["entity_id"])
    entries.sort(key=lambda x: str(x["ts"]), reverse=True)
    seen = set()
    unique = []
    for e in entries:
        key = (e["source_module"], e["source_ref"], e["category"], str(e["ts"])[:13])
        if key not in seen:
            seen.add(key)
            unique.append(e)
    con.executemany(
        "INSERT INTO intelligence_feed(ts,category,severity,source_module,source_ref,title,detail,asset_id,"
        "status,link_view,link_param) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        [(e["ts"], e["category"], e["severity"], e["source_module"], e["source_ref"], e["title"],
          e["detail"], e["asset_id"], e["status"], e["link_view"], e["link_param"]) for e in unique])
    return unique[:limit]


def generate_recommendations(con, actor: str = "system") -> list[dict]:
    """Regelbasierte Empfehlungen aus realen Befunden; keine KI, keine Erfindung."""
    ts = db.now()
    recs = []
    def add(title, description, rationale, category, asset_id, priority, effect, effort, owner):
        recs.append({"ts": ts, "title": title, "description": description, "rationale": rationale,
                     "category": category, "asset_id": str(asset_id or ""), "priority": priority,
                     "expected_effect": effect, "effort": effort, "owner": owner,
                     "source": "automatic", "created_by": actor})
    for v in db.rows(con, "SELECT cve,title,severity,asset_id,patch_status FROM vulnerabilities "
                          "WHERE closed_at IS NULL AND (UPPER(severity)='CRITICAL' OR cvss>=9.0) LIMIT 30"):
        add(f"Kritische Schwachstelle {v['cve']} beheben",
            f"{v['title']} auf Asset {v['asset_id'] or 'unbekannt'}, Patchstatus: {v['patch_status']}.",
            "Kritische CVSS-Bewertung und offener Patchstatus aus Schwachstellendaten.",
            "vulnerability", v["asset_id"], "Sofort handeln",
            "Reduzierung des ausnutzbaren Angriffsvektors", "unbekannt", "vulnerability.owner")
    for i in db.rows(con, "SELECT incident_uid,title,priority_code,status,sla_state FROM incidents "
                          "WHERE status NOT IN ('closed','resolved','Gelöst') AND priority_code='P1' LIMIT 20"):
        add(f"Kritischen Incident {i['incident_uid']} priorisieren",
            f"{i['title']} – Status {i['status']}, SLA {i.get('sla_state') or 'unbekannt'}.",
            "P1-Incident ist weiterhin offen.", "incident", "", "Sofort handeln",
            "Schnellere Eindämmung", "unbekannt", "soc_manager")
    for s in db.rows(con, "SELECT id,name FROM data_sources WHERE enabled=1 AND "
                          "(status='down' OR last_success IS NULL) LIMIT 20"):
        add(f"Datenquelle {s['name']} wiederherstellen",
            f"Quelle {s['id']} ist ausgefallen oder wurde nie kontaktiert.",
            "Fehlende Telemetrie verringert die Aussagekraft aller Bewertungen.",
            "data_source", "", "Hohe Priorität", "Wiederhergestellte Sichtbarkeit", "unbekannt", "soc_admin")
    seen = set()
    created = []
    for r in recs:
        key = (r["title"], r["asset_id"])
        if key in seen:
            continue
        seen.add(key)
        uid = "REC-" + hashlib.sha256((r["title"] + r["asset_id"] + ts).encode()).hexdigest()[:12].upper()
        r["rec_uid"] = uid
        con.execute(
            "INSERT INTO security_recommendations(rec_uid,ts,title,description,rationale,category,asset_id,"
            "risk_id,priority,expected_effect,effort,owner,status,source,created_by,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, ts, r["title"], r["description"], r["rationale"], r["category"], r["asset_id"],
             None, r["priority"], r["expected_effect"], r["effort"], r["owner"], "offen",
             "automatic", actor, ts))
        created.append(r)
    return created


def mitre_coverage(con) -> list[dict]:
    """ATT&CK-Abdeckung: Regel vorhanden/getestet/ausgelöst vs. tatsächliche Erkennung."""
    rows = []
    techniques = db.rows(con, "SELECT code,name,tactic FROM mitre_techniques ORDER BY tactic,code")
    for t in techniques:
        rules = db.rows(con, "SELECT id,name,eval_count,hit_count,status FROM detection_rules "
                             "WHERE mitre LIKE ?", ("%" + t["code"] + "%",))
        events = db.one(con, "SELECT COUNT(*) n FROM events WHERE mitre LIKE ?",
                        ("%" + t["code"] + "%",))["n"] if \
            db.one(con, "SELECT COUNT(*) n FROM pragma_table_info('events') WHERE name='mitre'")["n"] else 0
        if rules:
            status = "regel_vorhanden"
            if any(r.get("hit_count", 0) > 0 for r in rules):
                status = "regel_ausgeloest"
            elif any(r.get("eval_count", 0) > 0 for r in rules):
                status = "regel_getestet"
        elif events:
            status = "durch_ereignisse_bestaetigt"
        else:
            status = "unbekannt"
        con.execute("INSERT OR REPLACE INTO detection_coverage(technique_code,rule_id,status,evidence_ref,"
                    "last_detected,updated_at) VALUES(?,?,?,?,?,?)",
                    (t["code"], ",".join(r["id"] for r in rules[:5]), status,
                     ",".join(r["id"] for r in rules[:5]), db.now(), db.now()))
        rows.append({"code": t["code"], "name": t["name"], "tactic": t["tactic"],
                     "status": status, "rules": [r["id"] for r in rules], "events": events})
    return rows


def correlate(con, window_minutes: int = 60) -> list[dict]:
    """Regelbasierte, nachvollziehbare Korrelationen über echte Daten."""
    results = []
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=window_minutes)).isoformat(timespec="seconds")
    for asset in db.rows(con, "SELECT id,name,ip,mac,criticality FROM assets"):
        vuln = db.one(con, "SELECT COUNT(*) n FROM vulnerabilities WHERE asset_id=? AND closed_at IS NULL "
                           "AND (UPPER(severity)='CRITICAL' OR cvss>=9.0)", (asset["id"],))["n"]
        ioc = _ioc_hits(con, _asset_values(asset))
        net = db.one(con, "SELECT COUNT(*) n FROM network_connections WHERE asset_id=? AND suspicious=1 "
                          "AND ts>=?", (asset["id"], cutoff))["n"]
        inc = db.one(con, "SELECT COUNT(*) n FROM incidents WHERE status NOT IN "
                          "('closed','resolved','Gelöst') AND affected_systems LIKE ?",
                     ("%" + asset["id"] + "%",))["n"]
        factors = [n for n, c in (("kritische_schwachstelle", vuln), ("ioc_treffer", len(ioc)),
                                  ("netzwerkauffaelligkeit", net), ("offener_incident", inc)) if c]
        if len(factors) >= 2:
            confidence = "confirmed" if len(factors) >= 3 else "probable"
            results.append({"rule": "asset_multi_signal", "kind": "asset", "confidence": confidence,
                            "source_module": "assets", "source_ref": asset["id"],
                            "related_module": "vulnerabilities,iocs,network_connections,incidents",
                            "related_ref": ",".join(factors), "asset_id": asset["id"],
                            "evidence": {"factors": factors, "ioc_values": [str(i.get("value")) for i in ioc[:5]],
                                         "window_minutes": window_minutes}})
    for e in results:
        con.execute(
            "INSERT INTO intelligence_correlations(ts,rule,kind,confidence,source_module,source_ref,"
            "related_module,related_ref,asset_id,evidence,window_seconds,created_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (db.now(), e["rule"], e["kind"], e["confidence"], e["source_module"], e["source_ref"],
             e["related_module"], e["related_ref"], e["asset_id"], json.dumps(e["evidence"]),
             window_minutes * 60, "system"))
    return results
