"""Phase 12: Governance, Compliance und Audit aus echten SOC-Daten.

Frameworks und Controls sind Nachweisdefinitionen, keine Zertifizierung. Jede
Bewertung nutzt vorhandene Tabellen (IAM, Audit, SLA, Vulnerabilities, Assets,
Data Sources …). Nicht vorhandene Nachweise führen zu ``unknown`` und werden
als Einschränkung dokumentiert. Es werden keine externen Compliance-Daten
erfunden und keine Konformität behauptet.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone

from . import db

MODEL_VERSION = "1.0"
ASSESSMENT_STATUSES = ("implemented", "partial", "not_implemented", "unknown", "not_applicable")
FINDING_STATUSES = ("offen", "in Analyse", "in Bearbeitung", "behoben", "geschlossen", "akzeptiert")
REMEDIATION_STATUSES = ("offen", "in Bearbeitung", "abgeschlossen", "verworfen")
AUDIT_STATUSES = ("Neu", "Laufend", "Abgeschlossen", "Abgebrochen")
POLICY_STATUSES = ("Entwurf", "In Prüfung", "Genehmigt", "Veraltet")

FRAMEWORKS = (
    ("iso27001", "ISO/IEC 27001", "2022", "ISMS",
     "Annex-A-Schutzziele als Nachweisstruktur; keine Zertifizierung",
     "ISO/IEC 27001:2022 – veröffentlichte Normstruktur"),
    ("bsi-grundschutz", "BSI IT-Grundschutz", "2023", "IT-Grundschutz",
     "Bausteine als Nachweisstruktur; kein BSI-Zertifikat",
     "BSI IT-Grundschutz-Kompendium – veröffentlichte Struktur"),
    ("nist-csf", "NIST Cybersecurity Framework", "2.0", "CSF",
     "Funktionen Identify/Protect/Detect/Respond als Nachweisstruktur",
     "NIST CSF 2.0 – veröffentlichte Struktur"),
    ("cis-controls", "CIS Controls", "v8", "Critical Security Controls",
     "Safeguards als Nachweisstruktur; keine CIS-Zertifizierung",
     "CIS Controls v8 – veröffentlichte Struktur"),
    ("dsgvo", "DSGVO", "2016/679", "Datenschutz",
     "Artikel als Nachweisstruktur; keine Rechtsberatung oder Konformitätsbestätigung",
     "Verordnung (EU) 2016/679 – veröffentlichte Struktur"),
)


def _control(cid, framework, code, title, category, check, owner, days=90, description=""):
    return {"id": cid, "framework_id": framework, "code": code, "title": title,
            "description": description or title, "category": category, "check_key": check,
            "owner": owner, "frequency_days": days}


CONTROLS = [
    _control("ISO-A.5.15", "iso27001", "A.5.15", "Zugriffssteuerung", "Identity", "rbac", "soc_admin"),
    _control("ISO-A.5.17", "iso27001", "A.5.17", "Authentifizierung", "Identity", "mfa", "soc_admin"),
    _control("ISO-A.5.28", "iso27001", "A.5.28", "Schutz von Zugangsdaten", "Identity",
             "password_policy", "soc_admin"),
    _control("ISO-A.8.15", "iso27001", "A.8.15", "Protokollierung", "Logging", "audit_logging", "soc_admin", 30),
    _control("ISO-A.8.16", "iso27001", "A.8.16", "Überwachung", "Monitoring", "monitoring", "soc_manager", 30),
    _control("ISO-A.8.23", "iso27001", "A.8.23", "Netzwerkfilterung", "Network", "network_controls", "soc_admin"),
    _control("ISO-A.8.12", "iso27001", "A.8.12", "Datenschutz auf Endgeräten", "Endpoint",
             "endpoint_controls", "soc_admin"),
    _control("ISO-A.5.24", "iso27001", "A.5.24", "Incident-Management", "Response",
             "incident_management", "soc_manager", 30),
    _control("BSI-CON.8", "bsi-grundschutz", "CON.8", "Benutzer- und Rechteverwaltung", "Identity",
             "rbac", "soc_admin"),
    _control("BSI-APP.3.2", "bsi-grundschutz", "APP.3.2", "Zweifaktor-Authentifizierung", "Identity",
             "mfa", "soc_admin"),
    _control("BSI-CON.2", "bsi-grundschutz", "CON.2", "Protokollierung", "Logging", "audit_logging", "soc_admin", 30),
    _control("BSI-NET.1", "bsi-grundschutz", "NET.1", "Netzwerksicherheit", "Network",
             "network_controls", "soc_admin"),
    _control("BSI-OPS.1", "bsi-grundschutz", "OPS.1", "Schwachstellenmanagement", "Vulnerability",
             "vulnerability_management", "soc_manager"),
    _control("BSI-CON.6", "bsi-grundschutz", "CON.6", "Passwortrichtlinie", "Identity",
             "password_policy", "soc_admin"),
    _control("NIST-PR.AA-01", "nist-csf", "PR.AA-01", "Identitäten und Berechtigungen", "Identity",
             "rbac", "soc_admin"),
    _control("NIST-PR.AA-03", "nist-csf", "PR.AA-03", "Authentifizierung", "Identity", "mfa", "soc_admin"),
    _control("NIST-DE.CM-01", "nist-csf", "DE.CM-01", "Netzwerküberwachung", "Monitoring",
             "monitoring", "soc_manager", 30),
    _control("NIST-DE.AE-03", "nist-csf", "DE.AE-03", "Korrelation und Analyse", "Detection",
             "correlation_analysis", "soc_manager", 30),
    _control("NIST-RS.MA-01", "nist-csf", "RS.MA-01", "Incident-Reaktion", "Response",
             "incident_management", "soc_manager", 30),
    _control("NIST-ID.RA-01", "nist-csf", "ID.RA-01", "Schwachstellenidentifikation", "Vulnerability",
             "vulnerability_management", "soc_manager"),
    _control("CIS-05", "cis-controls", "5", "Kontenverwaltung", "Identity", "rbac", "soc_admin"),
    _control("CIS-06", "cis-controls", "6", "Authentifizierung", "Identity", "mfa", "soc_admin"),
    _control("CIS-08", "cis-controls", "8", "Auditprotokolle", "Logging", "audit_logging", "soc_admin", 30),
    _control("CIS-07", "cis-controls", "7", "Schwachstellenmanagement", "Vulnerability",
             "vulnerability_management", "soc_manager"),
    _control("CIS-13", "cis-controls", "13", "Netzwerküberwachung", "Network",
             "network_controls", "soc_admin", 30),
    _control("DSGVO-32", "dsgvo", "Art. 32", "Sicherheit der Verarbeitung", "Data Protection",
             "secret_protection", "soc_admin"),
    _control("DSGVO-33", "dsgvo", "Art. 33", "Meldung von Datenschutzverletzungen", "Response",
             "incident_management", "soc_manager", 30),
]

_SOURCE_TABLES = {
    "users": "users", "roles": "roles", "role_permissions": "role_permissions",
    "security_policies": "security_policies", "audit_log": "audit_log",
    "data_sources": "data_sources", "firewall_rules": "firewall_rules",
    "assets": "assets", "incidents": "incidents", "sla_policies": "sla_policies",
    "sla_tracking": "sla_tracking", "vulnerabilities": "vulnerabilities",
    "settings": "settings", "integrations": "integrations",
    "detection_rules": "detection_rules", "rule_executions": "rule_executions",
    "correlation_results": "correlation_results", "events": "events",
    "soar_executions": "soar_executions",
}


def _scalar(con, sql, args=()):
    row = db.one(con, sql, args)
    return row["n"] if row else 0


def _evidence(module, ref, title, detail=""):
    return {"source_module": module, "source_ref": str(ref), "title": title, "detail": str(detail)[:300]}


def _result(status, score, metrics, evidence=None, gaps=None, limitations=None):
    return {"status": status, "score": score, "metrics": metrics, "evidence": evidence or [],
            "gaps": gaps or [], "limitations": limitations or []}


def _recent(value, days=30):
    if not value:
        return False
    try:
        ts = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return ts >= datetime.now(timezone.utc) - timedelta(days=days)
    except (ValueError, TypeError):
        return False


def _check_rbac(con):
    users = _scalar(con, "SELECT COUNT(*) n FROM users WHERE status='active' OR active=1")
    roles = _scalar(con, "SELECT COUNT(*) n FROM roles WHERE active=1")
    perms = _scalar(con, "SELECT COUNT(*) n FROM role_permissions")
    missing = _scalar(con, "SELECT COUNT(*) n FROM users u WHERE (u.status='active' OR u.active=1) "
                           "AND u.id NOT IN (SELECT user_id FROM user_roles) AND (u.role='' OR u.role IS NULL)")
    if not users or not roles:
        return _result("unknown", 0, {"users": users, "roles": roles, "permissions": perms},
                       limitations=["Keine aktiven Benutzer oder Rollen vorhanden"])
    evidence = [_evidence("roles", r, "Rolle") for r in
                [x["role_key"] for x in db.rows(con, "SELECT role_key FROM roles WHERE active=1 LIMIT 20")]]
    if missing:
        return _result("partial", 60, {"users": users, "roles": roles, "permissions": perms,
                                       "users_without_role": missing}, evidence,
                       [f"{missing} aktive Benutzer ohne Rollenrollenzuordnung"],
                       ["Rollenverteilung ist unvollständig"])
    return _result("implemented", 100, {"users": users, "roles": roles, "permissions": perms}, evidence)


def _check_mfa(con):
    users = _scalar(con, "SELECT COUNT(*) n FROM users WHERE status='active' OR active=1")
    enabled = _scalar(con, "SELECT COUNT(*) n FROM users WHERE mfa_enabled=1 AND (status='active' OR active=1)")
    if not users:
        return _result("unknown", 0, {"users": 0}, limitations=["Keine aktiven Benutzer vorhanden"])
    refs = [x["username"] for x in db.rows(con, "SELECT username FROM users WHERE mfa_enabled=1 LIMIT 20")]
    evidence = [_evidence("users", r, "MFA aktiviert") for r in refs]
    metrics = {"users": users, "mfa_enabled": enabled}
    if enabled == users:
        return _result("implemented", 100, metrics, evidence)
    if enabled:
        return _result("partial", 60, metrics, evidence,
                       [f"{users - enabled} aktive Benutzer ohne MFA"])
    return _result("not_implemented", 0, metrics, [], ["Für keine aktiven Benutzer ist MFA aktiviert"])


def _check_password_policy(con):
    keys = ("password_min_length", "password_reuse_history", "lockout_threshold", "session_idle_minutes")
    rows = db.rows(con, "SELECT key,value FROM security_policies WHERE key IN (" +
                   ",".join("?" for _ in keys) + ")", keys)
    if not rows:
        return _result("unknown", 0, {}, limitations=["Keine Richtlinienwerte in security_policies vorhanden"])
    values = {r["key"]: r["value"] for r in rows}
    try:
        min_len = int(json.loads(values.get("password_min_length", "0")))
        reuse = int(json.loads(values.get("password_reuse_history", "0")))
        lockout = int(json.loads(values.get("lockout_threshold", "0")))
    except (TypeError, ValueError):
        return _result("unknown", 0, {"keys": len(rows)}, limitations=["Richtlinienwerte nicht auswertbar"])
    metrics = {"password_min_length": min_len, "password_reuse_history": reuse,
               "lockout_threshold": lockout, "keys": len(rows)}
    evidence = [_evidence("security_policies", k, "Richtlinienwert", str(values[k])) for k in sorted(values)]
    gaps = []
    if min_len < 12:
        gaps.append("Mindestpasswortlänge unter 12")
    if reuse < 3:
        gaps.append("Passwort-Wiederverwendungshistorie unter 3")
    if lockout < 3:
        gaps.append("Sperrschwelle unter 3")
    if gaps:
        return _result("partial", 60, metrics, evidence, gaps)
    return _result("implemented", 100, metrics, evidence)


def _check_audit_logging(con):
    total = _scalar(con, "SELECT COUNT(*) n FROM audit_log")
    recent = _scalar(con, "SELECT COUNT(*) n FROM audit_log WHERE ts>=?",
                     ((datetime.now(timezone.utc) - timedelta(days=7)).isoformat(),))
    evidence = [_evidence("audit_log", a["id"], a["action"], a["detail"]) for a in
                db.rows(con, "SELECT id,action,detail FROM audit_log ORDER BY id DESC LIMIT 10")]
    if not total:
        return _result("not_implemented", 0, {"total": 0}, [], ["Keine Audit-Einträge vorhanden"])
    if not recent:
        return _result("partial", 60, {"total": total, "last_7_days": 0}, evidence,
                       ["Keine Audit-Einträge in den letzten 7 Tagen"])
    return _result("implemented", 100, {"total": total, "last_7_days": recent}, evidence)


def _check_monitoring(con):
    enabled = _scalar(con, "SELECT COUNT(*) n FROM data_sources WHERE enabled=1")
    healthy = _scalar(con, "SELECT COUNT(*) n FROM data_sources WHERE enabled=1 AND status NOT IN "
                           "('down','error') AND last_success IS NOT NULL")
    evidence = [_evidence("data_sources", s["id"], s["name"], s["status"]) for s in
                db.rows(con, "SELECT id,name,status FROM data_sources WHERE enabled=1 LIMIT 20")]
    metrics = {"enabled_sources": enabled, "healthy_sources": healthy}
    if not enabled:
        return _result("unknown", 0, metrics, [], ["Keine aktivierten Datenquellen vorhanden"])
    if healthy == enabled:
        return _result("implemented", 100, metrics, evidence)
    return _result("partial", 60, metrics, evidence,
                   [f"{enabled - healthy} aktivierte Datenquellen ohne erfolgreichen Kontakt"])


def _check_network_controls(con):
    rules = _scalar(con, "SELECT COUNT(*) n FROM firewall_rules")
    applied = _scalar(con, "SELECT COUNT(*) n FROM firewall_rules WHERE applied=1")
    suspicious = _scalar(con, "SELECT COUNT(*) n FROM network_connections WHERE suspicious=1")
    evidence = [_evidence("firewall_rules", r["id"], r["action"] or "Regel", r["comment"]) for r in
                db.rows(con, "SELECT id,action,comment FROM firewall_rules ORDER BY id DESC LIMIT 10")]
    metrics = {"firewall_rules": rules, "applied_rules": applied, "suspicious_connections": suspicious}
    if not rules:
        return _result("unknown", 0, metrics, [], ["Keine Firewallregeln im Inventar erfasst"])
    if not applied:
        return _result("partial", 60, metrics, evidence, ["Firewallregeln vorhanden, aber keine angewendet"])
    return _result("implemented", 100, metrics, evidence,
                   [f"{suspicious} auffällige Verbindungen erfasst"] if suspicious else None)


def _check_endpoint_controls(con):
    total = _scalar(con, "SELECT COUNT(*) n FROM assets WHERE type='endpoint' AND is_demo=0")
    healthy = _scalar(con, "SELECT COUNT(*) n FROM assets WHERE type='endpoint' AND is_demo=0 "
                           "AND status IN ('healthy','online','quarantined')")
    evidence = [_evidence("assets", a["id"], a["name"], a["status"]) for a in
                db.rows(con, "SELECT id,name,status FROM assets WHERE type='endpoint' LIMIT 20")]
    metrics = {"endpoints": total, "known_state": healthy}
    if not total:
        return _result("unknown", 0, metrics, [], ["Keine Endpunkte im Inventar erfasst"])
    if healthy == total:
        return _result("implemented", 100, metrics, evidence)
    return _result("partial", 60, metrics, evidence, [f"{total - healthy} Endpunkte mit unbekanntem Status"])


def _check_incident_management(con):
    incidents = _scalar(con, "SELECT COUNT(*) n FROM incidents WHERE is_demo=0")
    policies = _scalar(con, "SELECT COUNT(*) n FROM sla_policies WHERE active=1")
    breaches = _scalar(con, "SELECT COUNT(*) n FROM sla_tracking WHERE state='breached'")
    evidence = [_evidence("incidents", i["incident_uid"], i["title"], i["status"]) for i in
                db.rows(con, "SELECT incident_uid,title,status FROM incidents WHERE is_demo=0 "
                             "ORDER BY id DESC LIMIT 10")]
    metrics = {"incidents": incidents, "sla_policies": policies, "sla_breaches": breaches}
    if not incidents or not policies:
        return _result("unknown", 0, metrics, evidence, ["Keine Incidents oder SLA-Richtlinien vorhanden"])
    gaps = [f"{breaches} SLA-Verletzungen"] if breaches else []
    return _result("partial" if gaps else "implemented", 60 if gaps else 100, metrics, evidence, gaps)


def _check_vulnerability_management(con):
    total = _scalar(con, "SELECT COUNT(*) n FROM vulnerabilities WHERE is_demo=0")
    open_vulns = _scalar(con, "SELECT COUNT(*) n FROM vulnerabilities WHERE is_demo=0 AND closed_at IS NULL")
    evidence = [_evidence("vulnerabilities", v["cve"], v["title"], v["patch_status"]) for v in
                db.rows(con, "SELECT cve,title,patch_status FROM vulnerabilities WHERE is_demo=0 "
                             "ORDER BY id DESC LIMIT 10")]
    metrics = {"vulnerabilities": total, "open": open_vulns}
    if not total:
        return _result("unknown", 0, metrics, [], ["Keine Schwachstellendaten vorhanden"])
    if not open_vulns:
        return _result("implemented", 100, metrics, evidence)
    return _result("partial", 60, metrics, evidence, [f"{open_vulns} offene Schwachstellen"])


def _check_secret_protection(con):
    sensitive = _scalar(con, "SELECT COUNT(*) n FROM settings WHERE (LOWER(key) LIKE '%secret%' "
                             "OR LOWER(key) LIKE '%token%' OR LOWER(key) LIKE '%password%' "
                             "OR LOWER(key) LIKE '%key%') AND encrypted=0")
    encrypted = _scalar(con, "SELECT COUNT(*) n FROM settings WHERE encrypted=1")
    evidence = [_evidence("settings", s["key"], "Verschlüsselungskennzeichen",
                          "encrypted" if s["encrypted"] else "plain") for s in
                db.rows(con, "SELECT key,encrypted FROM settings LIMIT 20")]
    metrics = {"unencrypted_sensitive_settings": sensitive, "encrypted_settings": encrypted}
    if sensitive:
        return _result("partial", 60, metrics, evidence,
                       [f"{sensitive} sensible Einstellungen ohne Verschlüsselungskennzeichen"])
    if not encrypted:
        return _result("unknown", 0, metrics, [], ["Keine verschlüsselten Einstellungen vorhanden"])
    return _result("implemented", 100, metrics, evidence)


def _check_correlation_analysis(con):
    rules = _scalar(con, "SELECT COUNT(*) n FROM detection_rules WHERE enabled=1")
    hits = (_scalar(con, "SELECT COUNT(*) n FROM rule_executions WHERE matched=1") +
            _scalar(con, "SELECT COUNT(*) n FROM correlation_results"))
    evidence = [_evidence("detection_rules", r["id"], r["name"], r["severity"]) for r in
                db.rows(con, "SELECT id,name,severity FROM detection_rules WHERE enabled=1 LIMIT 10")]
    metrics = {"enabled_rules": rules, "matched_executions_or_correlations": hits}
    if not rules:
        return _result("unknown", 0, metrics, [], ["Keine aktivierten Detection Rules vorhanden"])
    if not hits:
        return _result("partial", 60, metrics, evidence, ["Aktive Regeln ohne dokumentierte Treffer"])
    return _result("implemented", 100, metrics, evidence)


CHECKS = {
    "rbac": _check_rbac, "mfa": _check_mfa, "password_policy": _check_password_policy,
    "audit_logging": _check_audit_logging, "monitoring": _check_monitoring,
    "network_controls": _check_network_controls, "endpoint_controls": _check_endpoint_controls,
    "incident_management": _check_incident_management,
    "vulnerability_management": _check_vulnerability_management,
    "secret_protection": _check_secret_protection, "correlation_analysis": _check_correlation_analysis,
}


def seed_catalog(con):
    """Idempotent ableitbare Richtlinien und Crosswalks aus echten Daten."""
    ts = db.now()
    if not db.one(con, "SELECT id FROM compliance_policies WHERE source='security_policies'"):
        policies = {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM security_policies")}
        if policies:
            uid = "POL-" + hashlib.sha256(("security_policies" + ts[:10]).encode()).hexdigest()[:10].upper()
            con.execute(
                "INSERT INTO compliance_policies(policy_uid,title,scope,version,status,owner,content,source,"
                "created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (uid, "SOC-Sicherheitsrichtlinien (aus security_policies)", "IAM", "1.0", "Entwurf",
                 "soc_admin", json.dumps(policies, sort_keys=True), "security_policies", "system", ts, ts))
    grouped = {}
    for c in CONTROLS:
        grouped.setdefault(c["check_key"], []).append(c["id"])
    for check, ids in grouped.items():
        for i, source in enumerate(ids):
            for target in ids[i + 1:]:
                con.execute(
                    "INSERT OR IGNORE INTO control_crosswalks(source_control,target_control,relation,"
                    "rationale,created_by,created_at) VALUES(?,?,?,?,?,?)",
                    (source, target, "equivalent_check",
                     f"Beide Controls nutzen denselben automatisierten Nachweis: {check}", "system", ts))


def evaluate_controls(con, framework_id="", actor="system") -> list[dict]:
    """Bewerte aktive Controls aus realen Daten und historisiere die Ergebnisse."""
    ts = db.now()
    sql = "SELECT * FROM compliance_controls WHERE active=1"
    args = ()
    if framework_id:
        sql += " AND framework_id=?"
        args = (framework_id,)
    results = []
    for control in db.rows(con, sql + " ORDER BY framework_id,code", args):
        check = CHECKS.get(control["check_key"])
        if check:
            outcome = check(con)
            method = f"automatic:{control['check_key']}"
        else:
            outcome = _result("unknown", 0, {},
                              limitations=["Kein automatisierter Nachweis für diesen Control hinterlegt"])
            method = "unavailable"
        uid = "CA-" + uuid.uuid4().hex[:12].upper()
        inserted = 0
        for ev in outcome["evidence"]:
            if not _source_exists(con, ev["source_module"], ev["source_ref"]):
                outcome["limitations"].append(
                    f"Nachweis {ev['source_module']}/{ev['source_ref']} nicht mehr vorhanden")
                continue
            digest = hashlib.sha256((control["id"] + ev["source_module"] +
                                     ev["source_ref"] + ts + uuid.uuid4().hex).encode()).hexdigest()
            con.execute(
                "INSERT INTO control_evidence(evidence_uid,control_id,ts,source_module,source_ref,title,"
                "detail,sha256,actor,created_by) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("EV-" + digest[:14].upper(), control["id"], ts, ev["source_module"], ev["source_ref"],
                 ev["title"], ev["detail"], digest, actor, actor))
            inserted += 1
        con.execute(
            "INSERT INTO control_assessments(assessment_uid,control_id,ts,status,score,evidence_count,gaps,"
            "limitations,source_refs,assessed_by,method) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (uid, control["id"], ts, outcome["status"], outcome["score"], inserted,
             json.dumps(outcome["gaps"]), json.dumps(outcome["limitations"]),
             json.dumps([e["source_ref"] for e in outcome["evidence"]]), actor, method))
        item = {"assessment_uid": uid, "control_id": control["id"], "code": control["code"],
                "framework_id": control["framework_id"], "title": control["title"], **outcome,
                "method": method, "ts": ts}
        results.append(item)
    return results


def _source_exists(con, module, ref):
    table = _SOURCE_TABLES.get(module)
    if not table:
        return False
    key_columns = {
        "roles": "role_key", "users": "username", "security_policies": "key",
        "settings": "key", "incidents": "incident_uid", "data_sources": "id",
    }
    for column in ("id", key_columns.get(table, "id")):
        try:
            if db.one(con, f"SELECT 1 FROM {table} WHERE {column}=? LIMIT 1", (ref,)):
                return True
        except Exception:
            continue
    return False


def compliance_summary(con, framework_id="") -> dict:
    """Aktueller Stand je Control; unbekannt ist ein eigenständiger Status."""
    sql = ("SELECT c.*, a.status,a.score,a.ts AS assessed_at,a.evidence_count FROM compliance_controls c "
           "LEFT JOIN control_assessments a ON a.id=(SELECT MAX(id) FROM control_assessments "
           "WHERE control_id=c.id) WHERE c.active=1")
    args = ()
    if framework_id:
        sql += " AND c.framework_id=?"
        args = (framework_id,)
    items = db.rows(con, sql + " ORDER BY c.framework_id,c.code", args)
    counts = {s: 0 for s in ASSESSMENT_STATUSES}
    for item in items:
        state = item["status"] or "unknown"
        counts[state] = counts.get(state, 0) + 1
        item["gaps"] = []
        item["limitations"] = []
    assessed = [i for i in items if i["status"]]
    score = round(sum(float(i["score"] or 0) for i in assessed) / len(assessed), 1) if assessed else 0.0
    return {"items": items, "counts": counts, "score": score, "total": len(items),
            "assessed": len(assessed), "model_version": MODEL_VERSION,
            "statement": ("Keine Compliance-Bestätigung oder Zertifizierung; Nachweisstatus "
                          "aus lokalen SOC-Daten.")}


def build_calendar(con, actor="system") -> list[dict]:
    """Fälligkeiten aus echten Policies, Audits, Findings und Measures ableiten."""
    ts = db.now()
    entries = []
    def add(title, kind, ref, due, owner=""):
        if not due:
            return
        uid = "CAL-" + hashlib.sha256((kind + str(ref) + str(due)).encode()).hexdigest()[:12].upper()
        entries.append((uid, title, kind, str(ref), str(due), owner or ""))
    for p in db.rows(con, "SELECT policy_uid,title,review_due,owner FROM compliance_policies WHERE review_due IS NOT NULL"):
        add("Richtlinienreview: " + p["title"], "policy", p["policy_uid"], p["review_due"], p["owner"])
    for a in db.rows(con, "SELECT audit_uid,title,due_at,auditor FROM compliance_audits "
                          "WHERE due_at IS NOT NULL AND status NOT IN ('Abgeschlossen','Abgebrochen')"):
        add("Audit: " + a["title"], "audit", a["audit_uid"], a["due_at"], a["auditor"])
    for f in db.rows(con, "SELECT finding_uid,title,due_at,owner FROM audit_findings "
                          "WHERE due_at IS NOT NULL AND status NOT IN ('geschlossen','akzeptiert')"):
        add("Finding: " + f["title"], "finding", f["finding_uid"], f["due_at"], f["owner"])
    for t in db.rows(con, "SELECT task_uid,title,due_at,owner FROM remediation_tasks "
                          "WHERE due_at IS NOT NULL AND status NOT IN ('abgeschlossen','verworfen')"):
        add("Maßnahme: " + t["title"], "remediation", t["task_uid"], t["due_at"], t["owner"])
    for e in entries:
        con.execute(
            "INSERT OR IGNORE INTO compliance_calendar(event_uid,title,event_type,ref_id,due_at,status,"
            "owner,created_by,created_at,updated_at) VALUES(?,?,?,?,?,'offen',?,?,?,?)",
            (e[0], e[1], e[2], e[3], e[4], e[5], actor, ts, ts))
    return [{"event_uid": e[0], "title": e[1], "event_type": e[2], "ref_id": e[3],
             "due_at": e[4], "owner": e[5]} for e in entries]


def refresh_crosswalks(con, actor="system") -> int:
    before = _scalar(con, "SELECT COUNT(*) n FROM control_crosswalks")
    seed_catalog(con)
    return _scalar(con, "SELECT COUNT(*) n FROM control_crosswalks") - before


def run_monitoring(con, framework_id="", actor="system") -> list[dict]:
    results = evaluate_controls(con, framework_id, actor)
    ts = db.now()
    for r in results:
        con.execute(
            "INSERT INTO compliance_monitoring(check_uid,control_id,ts,result,detail,metrics,actor) "
            "VALUES(?,?,?,?,?,?,?)",
            ("CHK-" + uuid.uuid4().hex[:12].upper(), r["control_id"], ts, r["status"],
             "; ".join(r["gaps"] + r["limitations"])[:300], json.dumps(r["metrics"]), actor))
    return results
