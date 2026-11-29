"""P19 – Identity Intelligence & Access Security.

Nur Lesezugriff auf P3-Identitäten, Rollen, Berechtigungen, Sessions und
Anmeldungen. Diese Phase ändert keine Konten, keine Passwörter, keine MFA und
keine Berechtigungen. Empfehlungen und Review-Entscheidungen sind ausdrücklich
nicht ausführende Maßnahmen. Geheimnisse werden nie im Klartext verarbeitet.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta, timezone

from . import config, db, iam_catalog

ALLOWED_SETTINGS = {"identity.dormant_days", "identity.secret_stale_days",
                    "identity.review_days", "identity.risk_high"}
SECRET_PATTERN = re.compile(
    r"(?i)(password|passwd|passphrase|secret|token|cookie|authorization|api[_-]?key)"
    r"[^,;}\]]{0,120}")


def redact(value) -> str:
    text = str(value or "")
    text = SECRET_PATTERN.sub("[REDACTED]", text)
    return text[:1000]


def audit_change(con, actor, client_ip, action, entity, entity_id, old, new,
                 reason="", severity="info", actor_id=None, object_uid="") -> None:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    detail = json.dumps({"ts": db.now(), "old": old or {}, "new": new or {},
                         "reason": redact(reason)}, ensure_ascii=False, sort_keys=True, default=str)
    db.audit(con, actor, action, entity, entity_id, detail,
             actor_id=actor_id, ip=client_ip, severity=severity)
    con.execute("INSERT INTO p19_audit_events(object_uid,action,actor,detail,created_at) "
                "VALUES(?,?,?,?,?)", (object_uid[:120], action[:80], str(actor)[:120], detail, db.now()))


def _settings(con) -> dict[str, str]:
    return {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p19_settings")}


def settings(con) -> dict:
    return {"items": [{"key": k, "value": v} for k, v in sorted(_settings(con).items())],
            "account_changes_allowed": bool(config.IDENTITY_ALLOW_ACCOUNT_CHANGES),
            "note": "P19 ändert keine Konten, MFA, Passwörter oder Berechtigungen"}


def update_settings(con, updates: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    before = _settings(con)
    changes = []
    for key, value in (updates or {}).items():
        if key not in ALLOWED_SETTINGS:
            raise ValueError(f"Einstellung {key} ist nicht änderbar")
        number = int(value)
        if number < 1 or number > 3650:
            raise ValueError("Wert muss zwischen 1 und 3650 liegen")
        con.execute("UPDATE p19_settings SET value=?,updated_at=?,updated_by=? WHERE key=?",
                    (str(number), db.now(), str(actor)[:120], key))
        changes.append({"key": key, "old": before.get(key, ""), "new": str(number)})
    audit_change(con, actor, client_ip, "identity_settings_updated", "p19_settings",
                 ",".join(c["key"] for c in changes), {"items": before}, {"items": changes},
                 reason, actor_id=actor_id, object_uid="settings")
    return settings(con)


def _scalar(con, sql, args=()) -> int:
    return int((db.one(con, sql, args) or {}).get("n") or 0)


def _age_days(ts: str | None) -> int | None:
    if not ts:
        return None
    try:
        value = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - value).days)
    except (ValueError, TypeError):
        return None


def _mask(value: str) -> str:
    if not value:
        return "unbekannt"
    return "MASKED-" + hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:12].upper()


def _user(con, user_id: int) -> dict:
    row = db.one(con, "SELECT id,username,role,full_name,email,mfa_enabled,mfa_required,"
                      "must_change_password,failed_logins,failed_mfa,status,active,iam_version,"
                      "updated_at,archived_at,created_at,last_login FROM users WHERE id=?", (user_id,))
    if not row:
        raise LookupError("Identität nicht gefunden")
    return row


def role_permissions(role_key: str) -> set[str]:
    result = set(iam_catalog.ROLE_PERMISSIONS.get(role_key, set()))
    return {iam_catalog.canonical_permission(p) for p in result}


def effective_permissions(con, user_id: int) -> dict:
    user = _user(con, user_id)
    granted = role_permissions(user["role"])
    for row in db.rows(con, "SELECT permission FROM role_permissions WHERE role_key=?", (user["role"],)):
        granted.add(iam_catalog.canonical_permission(row["permission"]))
    for row in db.rows(con, "SELECT role_key FROM user_roles WHERE user_id=?", (user_id,)):
        granted |= role_permissions(row["role_key"])
        for perm in db.rows(con, "SELECT permission FROM role_permissions WHERE role_key=?",
                            (row["role_key"],)):
            granted.add(iam_catalog.canonical_permission(perm["permission"]))
    direct = []
    for row in db.rows(con, "SELECT permission,effect FROM user_permissions WHERE user_id=?", (user_id,)):
        perm = iam_catalog.canonical_permission(row["permission"])
        if row["effect"] == "deny":
            granted.discard(perm)
            direct.append({"permission": perm, "effect": "deny"})
        else:
            granted.add(perm)
            direct.append({"permission": perm, "effect": "allow"})
    roles = [{"role_key": user["role"], "source": "primary"}]
    roles += [{"role_key": r["role_key"], "source": "additional"} for r in
              db.rows(con, "SELECT role_key FROM user_roles WHERE user_id=? ORDER BY role_key", (user_id,))]
    critical = sorted(granted & set(iam_catalog.CRITICAL_PERMISSIONS))
    return {"user_id": user_id, "username": user["username"], "primary_role": user["role"],
            "roles": roles, "permissions": sorted(granted), "direct_permissions": direct,
            "critical_permissions": critical, "permission_count": len(granted)}


def risk_for_user(con, user: dict, cfg: dict | None = None) -> dict:
    cfg = cfg or _settings(con)
    threshold = int(cfg.get("identity.dormant_days", 90))
    stale_days = int(cfg.get("identity.secret_stale_days", 180))
    perms = effective_permissions(con, user["id"])
    last_login = user["last_login"] or user["updated_at"] or user["created_at"]
    dormant_days = _age_days(last_login)
    factors = []
    score = 10
    if iam_catalog.is_super_role(user["role"]) or len(perms["critical_permissions"]) >= 4:
        score += 25
        factors.append("privileged_role")
    if len(perms["critical_permissions"]) > 6:
        score += 10
        factors.append("many_critical_permissions")
    if user["mfa_required"] and not user["mfa_enabled"]:
        score += 20
        factors.append("mfa_required_but_disabled")
    if user["failed_logins"] >= 3 or user["failed_mfa"] >= 3:
        score += 15
        factors.append("repeated_authentication_failures")
    if dormant_days is not None and dormant_days >= threshold:
        score += 10
        factors.append("dormant_account")
    active_sessions = _scalar(con, "SELECT COUNT(*) n FROM sessions WHERE user_id=? AND revoked=0 "
                                   "AND expires_at>?", (user["id"], db.now()))
    if active_sessions > 3:
        score += 10
        factors.append("many_active_sessions")
    open_findings = _scalar(con, "SELECT COUNT(*) n FROM p19_findings WHERE user_id=? "
                                 "AND status IN ('open','acknowledged') AND severity IN ('high','critical')",
                            (user["id"],))
    if open_findings:
        score += 10
        factors.append("open_high_findings")
    stale_secrets = 0
    for secret in db.rows(con, "SELECT created_at,last_used_at FROM ingest_tokens "
                               "WHERE created_by=? AND revoked=0", (user["username"],)):
        age = _age_days(secret["last_used_at"] or secret["created_at"])
        if age is not None and age >= stale_days:
            stale_secrets += 1
    if stale_secrets:
        score += 10
        factors.append("stale_ingest_tokens")
    score = min(100, score)
    high = int(cfg.get("identity.risk_high", 70))
    level = "critical" if score >= max(90, high + 20) else "high" if score >= high else \
        "medium" if score >= 40 else "low"
    return {"risk_score": score, "risk_level": level, "factors": factors,
            "dormant_days": dormant_days, "active_sessions": active_sessions,
            "critical_permission_count": len(perms["critical_permissions"]),
            "permission_count": perms["permission_count"]}


def overview(con) -> dict:
    cfg = _settings(con)
    risks = [risk_for_user(con, u, cfg) for u in db.rows(con, "SELECT * FROM users LIMIT 1000")]
    high = sum(1 for r in risks if r["risk_level"] in ("high", "critical"))
    return {
        "users_total": _scalar(con, "SELECT COUNT(*) n FROM users"),
        "users_active": _scalar(con, "SELECT COUNT(*) n FROM users WHERE active=1 AND status='active'"),
        "users_inactive": _scalar(con, "SELECT COUNT(*) n FROM users WHERE active=0 OR status!='active'"),
        "roles": _scalar(con, "SELECT COUNT(*) n FROM roles"),
        "permissions_catalog": len(iam_catalog.PERMISSIONS),
        "privileged_users": sum(1 for r in risks if r["critical_permission_count"] >= 4),
        "mfa_enabled": _scalar(con, "SELECT COUNT(*) n FROM users WHERE mfa_enabled=1"),
        "mfa_required_gap": _scalar(con, "SELECT COUNT(*) n FROM users WHERE mfa_required=1 AND mfa_enabled=0"),
        "active_sessions": _scalar(con, "SELECT COUNT(*) n FROM sessions WHERE revoked=0 AND expires_at>?",
                                   (db.now(),)),
        "logins_24h": _scalar(con, "SELECT COUNT(*) n FROM login_history WHERE ts>=?",
                              ((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),)),
        "failed_logins": _scalar(con, "SELECT COUNT(*) n FROM login_history WHERE result!='success'"),
        "systems": _scalar(con, "SELECT COUNT(*) n FROM p19_links"),
        "unverified_systems": _scalar(con, "SELECT COUNT(*) n FROM p19_links WHERE verified=0"),
        "dependencies": _scalar(con, "SELECT COUNT(*) n FROM p19_dependencies"),
        "secrets_tracked": _scalar(con, "SELECT COUNT(*) n FROM ingest_tokens") +
                           _scalar(con, "SELECT COUNT(*) n FROM source_credentials"),
        "findings_open": _scalar(con, "SELECT COUNT(*) n FROM p19_findings WHERE status IN ('open','acknowledged')"),
        "reviews_open": _scalar(con, "SELECT COUNT(*) n FROM p19_reviews WHERE status='open'"),
        "recommendations_open": _scalar(con, "SELECT COUNT(*) n FROM p19_recommendations "
                                             "WHERE status IN ('proposed','accepted')"),
        "high_risk_identities": high,
        "account_changes_allowed": bool(config.IDENTITY_ALLOW_ACCOUNT_CHANGES),
        "generated_at": db.now(),
    }


def identities(con, status: str = "", q: str = "", min_risk: int = 0,
               limit: int = 100, offset: int = 0) -> dict:
    where, args = [], []
    if status:
        where.append("status=?"); args.append(status[:40])
    if q:
        like = "%" + q[:200] + "%"
        where.append("(username LIKE ? OR full_name LIKE ? OR email LIKE ? OR role LIKE ?)")
        args += [like, like, like, like]
    clause = " WHERE " + " AND ".join(where) if where else ""
    rows = db.rows(con, "SELECT * FROM users" + clause + " ORDER BY id LIMIT 2000", tuple(args))
    cfg = _settings(con)
    result = []
    for row in rows:
        item = {k: row[k] for k in ("id", "username", "role", "full_name", "email",
                                    "mfa_enabled", "mfa_required", "must_change_password",
                                    "failed_logins", "status", "active", "last_login",
                                    "created_at", "updated_at")}
        item.update(risk_for_user(con, row, cfg))
        result.append(item)
    result = [r for r in result if r["risk_score"] >= min_risk]
    return {"items": result[offset:offset + limit], "total": len(result),
            "limit": limit, "offset": offset}


def identity_detail(con, user_id: int) -> dict:
    user = _user(con, user_id)
    item = {k: user[k] for k in ("id", "username", "role", "full_name", "email", "mfa_enabled",
                                 "mfa_required", "must_change_password", "failed_logins",
                                 "failed_mfa", "status", "active", "iam_version", "updated_at",
                                 "archived_at", "created_at", "last_login")}
    item.update(risk_for_user(con, user))
    item["access"] = effective_permissions(con, user_id)
    item["systems"] = db.rows(con, "SELECT * FROM p19_links WHERE user_id=? ORDER BY id DESC LIMIT 100",
                              (user_id,))
    item["sessions"] = [{"jti": _mask(s["jti"]), "created_at": s["created_at"],
                         "expires_at": s["expires_at"], "revoked": s["revoked"],
                         "ip": s["ip"], "last_seen_at": s["last_seen_at"]} for s in
                        db.rows(con, "SELECT * FROM sessions WHERE user_id=? ORDER BY created_at DESC LIMIT 100",
                                (user_id,))]
    item["logins"] = db.rows(con, "SELECT ts,result,ip,method,failure_reason FROM login_history "
                                  "WHERE user_id=? ORDER BY id DESC LIMIT 100", (user_id,))
    for login in item["logins"]:
        login["failure_reason"] = redact(login["failure_reason"])
    item["findings"] = db.rows(con, "SELECT * FROM p19_findings WHERE user_id=? "
                                    "ORDER BY id DESC LIMIT 100", (user_id,))
    item["reviews"] = db.rows(con, "SELECT r.*,i.decision,i.reviewer,i.reason FROM p19_review_items i "
                                   "JOIN p19_reviews r ON r.id=i.review_id WHERE i.user_id=? "
                                   "ORDER BY i.id DESC LIMIT 100", (user_id,))
    return item


def roles(con) -> dict:
    items = []
    for row in db.rows(con, "SELECT * FROM roles ORDER BY role_key LIMIT 500"):
        perms = role_permissions(row["role_key"])
        items.append({"role_key": row["role_key"], "label": iam_catalog.ROLE_LABELS.get(
            row["role_key"], row["label"]), "description": row["description"],
            "system_role": row["system_role"], "active": row["active"],
            "permissions": len(perms), "critical_permissions": len(perms & set(iam_catalog.CRITICAL_PERMISSIONS)),
            "users": _scalar(con, "SELECT COUNT(*) n FROM users WHERE role=?", (row["role_key"],)) +
                     _scalar(con, "SELECT COUNT(*) n FROM user_roles WHERE role_key=?", (row["role_key"],))})
    return {"items": items}


def permissions(con, q: str = "", limit: int = 200) -> dict:
    items = []
    for key, label in iam_catalog.PERMISSIONS.items():
        if q and q.lower() not in key.lower() and q.lower() not in label.lower():
            continue
        items.append({"permission": key, "label": label,
                      "critical": key in iam_catalog.CRITICAL_PERMISSIONS,
                      "roles": _scalar(con, "SELECT COUNT(*) n FROM role_permissions WHERE permission=?", (key,))})
    return {"items": items[:limit], "total": len(items)}


def privileged(con) -> dict:
    result = []
    for row in db.rows(con, "SELECT * FROM users LIMIT 1000"):
        access = effective_permissions(con, row["id"])
        if access["critical_permissions"] or iam_catalog.is_super_role(row["role"]):
            result.append({"user_id": row["id"], "username": row["username"], "role": row["role"],
                           "critical_permissions": access["critical_permissions"],
                           "risk": risk_for_user(con, row)["risk_level"]})
    return {"items": result}


def mfa_posture(con) -> dict:
    items = []
    for row in db.rows(con, "SELECT id,username,role,mfa_enabled,mfa_required,must_change_password,"
                            "status FROM users ORDER BY username LIMIT 1000"):
        gap = "required_but_disabled" if row["mfa_required"] and not row["mfa_enabled"] else \
              "optional_disabled" if not row["mfa_enabled"] else "enabled"
        items.append({"user_id": row["id"], "username": row["username"], "role": row["role"],
                      "mfa_enabled": row["mfa_enabled"], "mfa_required": row["mfa_required"],
                      "must_change_password": row["must_change_password"], "status": row["status"],
                      "posture": gap, "secret": "vorhanden" if row["mfa_enabled"] else "nicht gesetzt",
                      "note": "MFA-Werte werden nie angezeigt oder geändert"})
    return {"items": items}


def sessions(con, active_only: bool = False, limit: int = 200) -> dict:
    sql = "SELECT s.*,u.username FROM sessions s LEFT JOIN users u ON u.id=s.user_id"
    if active_only:
        sql += " WHERE s.revoked=0 AND s.expires_at>?"
        args = (db.now(), limit)
    else:
        args = (limit,)
    sql += " ORDER BY s.created_at DESC LIMIT ?"
    rows = db.rows(con, sql, args)
    return {"items": [{"jti": _mask(s["jti"]), "user_id": s["user_id"], "username": s["username"],
                       "created_at": s["created_at"], "expires_at": s["expires_at"],
                       "absolute_expires_at": s["absolute_expires_at"], "revoked": s["revoked"],
                       "revoked_at": s["revoked_at"], "revoke_reason": redact(s["revoke_reason"]),
                       "scope": s["scope"], "ip": s["ip"], "user_agent": redact(s["user_agent"]),
                       "last_seen_at": s["last_seen_at"]} for s in rows]}


def _event_rows(con, table: str, limit: int, result_filter: str = "") -> list[dict]:
    if table not in ("login_history", "auth_events"):
        raise ValueError("unbekannte Ereignisquelle")
    clause = " WHERE result=?" if result_filter else ""
    args = (result_filter[:40], limit) if result_filter else (limit,)
    rows = db.rows(con, f"SELECT * FROM {table} ORDER BY id DESC LIMIT ?" if not result_filter else
                   f"SELECT * FROM {table}" + clause + " ORDER BY id DESC LIMIT ?", args)
    output = []
    for row in rows:
        item = {k: row[k] for k in ("id", "ts", "user_id", "username", "ip", "correlation_id")
                if k in row}
        for key in ("result", "event_type", "method", "failure_reason", "description", "session_id"):
            if key in row:
                item[key] = redact(row[key])
        if "metadata" in row:
            try:
                meta = json.loads(row["metadata"] or "{}")
                item["metadata_keys"] = sorted(str(k) for k in meta if isinstance(meta, dict))
                item["metadata"] = "[REDACTED]"
            except (ValueError, TypeError):
                item["metadata"] = "[REDACTED]"
        output.append(item)
    return output


def login_activity(con, result_filter: str = "", limit: int = 200) -> dict:
    return {"items": _event_rows(con, "login_history", limit, result_filter)}


def auth_events(con, limit: int = 200) -> dict:
    return {"items": _event_rows(con, "auth_events", limit)}


def _system_catalog(con) -> dict[tuple[str, str], dict]:
    catalog = {}
    for row in db.rows(con, "SELECT id,name,type,ip,owner,criticality,status FROM assets LIMIT 2000"):
        catalog[("asset", row["id"])] = {"system_type": "asset", "system_ref": row["id"],
                                          "system_name": row["name"], "ip": row["ip"],
                                          "owner": row["owner"], "criticality": row["criticality"],
                                          "status": row["status"], "verified_source": True}
    for row in db.rows(con, "SELECT ci_uid,name,ip,owner,criticality,status FROM p18_ci LIMIT 2000"):
        catalog[("ci", row["ci_uid"])] = {"system_type": "ci", "system_ref": row["ci_uid"],
                                          "system_name": row["name"], "ip": row["ip"],
                                          "owner": row["owner"], "criticality": row["criticality"],
                                          "status": row["status"], "verified_source": True}
    return catalog


def sync_links(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    catalog = _system_catalog(con)
    by_ip = {}
    for key, value in catalog.items():
        if value["ip"]:
            by_ip.setdefault(value["ip"], key)
    created, skipped = 0, 0
    sources = []
    for row in db.rows(con, "SELECT user_id,ip FROM login_history WHERE ip!='' LIMIT 2000"):
        sources.append((row["user_id"], row["ip"], "login_history"))
    for row in db.rows(con, "SELECT user_id,ip FROM sessions WHERE ip!='' LIMIT 2000"):
        sources.append((row["user_id"], row["ip"], "session"))
    for user_id, address, source in sources:
        key = by_ip.get(address)
        if not key or not user_id:
            skipped += 1
            continue
        existing = db.one(con, "SELECT id FROM p19_links WHERE user_id=? AND system_type=? AND system_ref=?",
                          (user_id, key[0], key[1]))
        if existing:
            skipped += 1
            continue
        uid = "PHASE19-LINK-" + hashlib.sha256(
            f"{user_id}:{key[0]}:{key[1]}:{source}".encode()).hexdigest()[:12].upper()
        con.execute("INSERT OR IGNORE INTO p19_links(link_uid,user_id,system_type,system_ref,"
                    "system_name,access_level,source,evidence,verified,created_by,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (uid, user_id, key[0], key[1], catalog[key]["system_name"], "aus Anmeldung",
                     source, f"IP {address} aus {source} mit lokaler Quelle abgeglichen", 1,
                     str(actor)[:120], db.now()))
        created += 1
    audit_change(con, actor, client_ip, "identity_links_synced", "p19_links", "local",
                 {}, {"created": created, "skipped": skipped}, reason, actor_id=actor_id,
                 object_uid="links")
    return {"created": created, "skipped": skipped}


def links(con, user_id: int = 0, limit: int = 200) -> dict:
    clause = " WHERE user_id=?" if user_id else ""
    args = (user_id, limit) if user_id else (limit,)
    return {"items": db.rows(con, "SELECT l.*,u.username FROM p19_links l "
                                  "LEFT JOIN users u ON u.id=l.user_id" + clause +
                                  " ORDER BY l.id DESC LIMIT ?", args)}


def create_link(con, user_id: int, system_type: str, system_ref: str, access_level: str,
                evidence: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    _user(con, user_id)
    if system_type not in ("asset", "ci", "system"):
        raise ValueError("system_type muss asset, ci oder system sein")
    if not str(system_ref or "").strip():
        raise ValueError("system_ref ist erforderlich")
    existing = db.one(con, "SELECT id FROM p19_links WHERE user_id=? AND system_type=? AND system_ref=?",
                      (user_id, system_type, str(system_ref)[:120]))
    if existing:
        raise ValueError("Systemverknüpfung existiert bereits")
    uid = "PHASE19-LINK-" + uuid.uuid4().hex[:12].upper()
    con.execute("INSERT INTO p19_links(link_uid,user_id,system_type,system_ref,system_name,"
                "access_level,source,evidence,verified,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (uid, user_id, system_type, str(system_ref)[:120], "manuell", access_level[:60],
                 "manual", redact(evidence), 0, str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "identity_link_created", "p19_links", uid, {},
                 {"user_id": user_id, "system_ref": system_ref, "verified": False}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"link_uid": uid, "verified": False}


def dependencies(con, limit: int = 200) -> dict:
    own = db.rows(con, "SELECT * FROM p19_dependencies ORDER BY id DESC LIMIT ?", (limit,))
    system = db.rows(con, "SELECT r.relation_uid dependency_uid,'cmdb' from_type,a.ci_uid from_ref,"
                          "b.ci_uid to_ref,r.relation_type,r.criticality FROM p18_relations r "
                          "JOIN p18_ci a ON a.id=r.from_ci JOIN p18_ci b ON b.id=r.to_ci "
                          "ORDER BY r.id DESC LIMIT ?", (limit,))
    result = [{"source": "identity", **row} for row in own]
    result += [{"source": "cmdb", **row, "description": "aus P18 CMDB"} for row in system]
    return {"items": result[:limit]}


def create_dependency(con, from_type: str, from_ref: str, to_type: str, to_ref: str,
                      relation_type: str, criticality: str, description: str, reason: str,
                      actor, client_ip, actor_id=None) -> dict:
    for value in (from_ref, to_ref, relation_type):
        if not str(value or "").strip():
            raise ValueError("from_ref, to_ref und relation_type sind erforderlich")
    if (from_type, from_ref) == (to_type, to_ref):
        raise ValueError("Selbstabhängigkeit ist nicht zulässig")
    existing = db.one(con, "SELECT id FROM p19_dependencies WHERE from_type=? AND from_ref=? "
                           "AND to_type=? AND to_ref=? AND relation_type=?",
                      (from_type[:40], str(from_ref)[:120], to_type[:40], str(to_ref)[:120],
                       relation_type[:60]))
    if existing:
        raise ValueError("Abhängigkeit existiert bereits")
    uid = "PHASE19-DEP-" + uuid.uuid4().hex[:12].upper()
    con.execute("INSERT INTO p19_dependencies(dependency_uid,from_type,from_ref,to_type,to_ref,"
                "relation_type,criticality,description,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (uid, from_type[:40], str(from_ref)[:120], to_type[:40], str(to_ref)[:120],
                 relation_type[:60], criticality[:20], redact(description), str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "identity_dependency_created", "p19_dependencies", uid,
                 {}, {"from": from_ref, "to": to_ref, "type": relation_type}, reason,
                 actor_id=actor_id, object_uid=uid)
    return {"dependency_uid": uid}


def delete_dependency(con, dependency_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p19_dependencies WHERE dependency_uid=?", (dependency_uid[:120],))
    if not row:
        raise LookupError("Abhängigkeit nicht gefunden")
    con.execute("DELETE FROM p19_dependencies WHERE id=?", (row["id"],))
    audit_change(con, actor, client_ip, "identity_dependency_deleted", "p19_dependencies",
                 dependency_uid, {"relation_type": row["relation_type"]}, {}, reason,
                 actor_id=actor_id, object_uid=dependency_uid)
    return {"deleted": True}


def secrets(con, limit: int = 200) -> dict:
    items = []
    stale = int(_settings(con).get("identity.secret_stale_days", 180))
    for row in db.rows(con, "SELECT id,source_id,label,created_by,created_at,last_used_at,revoked,"
                            "expires_at FROM ingest_tokens ORDER BY id DESC LIMIT ?", (limit,)):
        age = _age_days(row["last_used_at"] or row["created_at"])
        items.append({"secret_uid": "TOKEN-" + _mask(row["id"]), "kind": "ingest_token",
                      "label": redact(row["label"]), "source_id": row["source_id"],
                      "owner": redact(row["created_by"]), "created_at": row["created_at"],
                      "last_used_at": row["last_used_at"], "expires_at": row["expires_at"],
                      "revoked": row["revoked"], "age_days": age,
                      "rotation_state": "unbekannt" if row["revoked"] or age is None else
                      ("veraltet" if age >= stale else "aktuell"),
                      "value": "[NIEMALS IM KLARTEXT]", "hash": "[REDACTED]"})
    for row in db.rows(con, "SELECT id,source_id,label,username,created_at,revoked "
                            "FROM source_credentials ORDER BY id DESC LIMIT ?", (limit,)):
        age = _age_days(row["created_at"])
        items.append({"secret_uid": "CRED-" + _mask(row["id"]), "kind": "source_credential",
                      "label": redact(row["label"]), "source_id": row["source_id"],
                      "owner": redact(row["username"]), "created_at": row["created_at"],
                      "last_used_at": None, "expires_at": None, "revoked": row["revoked"],
                      "age_days": age,
                      "rotation_state": "unbekannt" if row["revoked"] or age is None else
                      ("veraltet" if age >= stale else "aktuell"),
                      "value": "[NIEMALS IM KLARTEXT]", "hash": "[REDACTED]"})
    return {"items": items, "note": "Nur Metadaten; keine Klartextwerte, Hashes oder Salze"}


def rotation(con, limit: int = 200) -> dict:
    items = [s for s in secrets(con, limit)["items"] if not s["revoked"]]
    return {"items": items, "stale": sum(1 for s in items if s["rotation_state"] == "veraltet"),
            "note": "P19 rotiert keine Geheimnisse; es werden nur Metadaten ausgewertet"}


def dormant(con, limit: int = 200) -> dict:
    threshold = int(_settings(con).get("identity.dormant_days", 90))
    items = []
    for row in db.rows(con, "SELECT id,username,role,status,last_login,updated_at,created_at "
                            "FROM users ORDER BY username LIMIT 1000"):
        age = _age_days(row["last_login"] or row["updated_at"] or row["created_at"])
        if age is None or age >= threshold:
            items.append({"user_id": row["id"], "username": row["username"], "role": row["role"],
                          "status": row["status"], "last_login": row["last_login"],
                          "days": age, "classification": "unbekannt" if age is None else "dormant"})
    return {"items": items[:limit], "threshold_days": threshold}


def _finding(con, category, severity, user, title, evidence, reason, actor, client_ip,
             actor_id=None) -> bool:
    existing = db.one(con, "SELECT id FROM p19_findings WHERE category=? AND user_id IS ? "
                           "AND evidence=? AND status IN ('open','acknowledged') LIMIT 1",
                      (category, user["id"], redact(evidence)))
    if existing:
        return False
    uid = "PHASE19-FND-" + uuid.uuid4().hex[:12].upper()
    con.execute("INSERT INTO p19_findings(finding_uid,category,severity,user_id,username,title,"
                "evidence,status,owner,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (uid, category, severity, user["id"], user["username"], title[:200],
                 redact(evidence), "open", "unbekannt", db.now(), db.now()))
    audit_change(con, actor, client_ip, "identity_finding_created", "p19_findings", uid,
                 {}, {"category": category, "severity": severity}, reason, actor_id=actor_id,
                 object_uid=uid)
    return True


def refresh(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    cfg = _settings(con)
    created_findings, snapshots = 0, 0
    for user in db.rows(con, "SELECT * FROM users ORDER BY id LIMIT 1000"):
        risk = risk_for_user(con, user, cfg)
        con.execute("INSERT INTO p19_identities(snapshot_uid,user_id,username,role,status,risk_score,"
                    "risk_level,factors,data_quality,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    ("PHASE19-SNAP-" + uuid.uuid4().hex[:12].upper(), user["id"], user["username"],
                     user["role"], user["status"], risk["risk_score"], risk["risk_level"],
                     json.dumps(risk["factors"], ensure_ascii=False), 1.0, db.now()))
        con.execute("INSERT INTO p19_risk_snapshots(snapshot_uid,user_id,username,risk_score,"
                    "risk_level,factors,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    ("PHASE19-RISK-" + uuid.uuid4().hex[:12].upper(), user["id"], user["username"],
                     risk["risk_score"], risk["risk_level"], json.dumps(risk["factors"], ensure_ascii=False),
                     str(actor)[:120], db.now()))
        snapshots += 1
        if "mfa_required_but_disabled" in risk["factors"]:
            created_findings += _finding(con, "mfa_gap", "critical", user,
                                         "MFA erforderlich, aber nicht aktiv",
                                         "mfa_required=1, mfa_enabled=0", reason, actor,
                                         client_ip, actor_id)
        if "repeated_authentication_failures" in risk["factors"]:
            created_findings += _finding(con, "auth_failures", "high", user,
                                         "Wiederholte Anmeldungsfehler",
                                         f"failed_logins={user['failed_logins']}, failed_mfa={user['failed_mfa']}",
                                         reason, actor, client_ip, actor_id)
        if "dormant_account" in risk["factors"]:
            created_findings += _finding(con, "dormant", "medium", user, "Inaktives Konto",
                                         f"last_login={user['last_login'] or 'unbekannt'}", reason,
                                         actor, client_ip, actor_id)
        if "many_critical_permissions" in risk["factors"]:
            created_findings += _finding(con, "privileged", "high", user, "Privilegiertes Konto",
                                         f"critical_permissions={risk['critical_permission_count']}",
                                         reason, actor, client_ip, actor_id)
    for secret in secrets(con, 1000)["items"]:
        if secret["rotation_state"] == "veraltet":
            fake_user = {"id": None, "username": secret["owner"] or "unbekannt"}
            created_findings += _finding(
                con, "secret_rotation", "medium", fake_user,
                "Veraltetes Geheimnis (nur Metadaten)",
                f"secret_uid={secret['secret_uid']}, age_days={secret['age_days']}",
                reason, actor, client_ip, actor_id)
    audit_change(con, actor, client_ip, "identity_refreshed", "p19_identities", "all",
                 {}, {"snapshots": snapshots, "findings_created": created_findings}, reason,
                 actor_id=actor_id, object_uid="refresh")
    return {"snapshots": snapshots, "findings_created": created_findings,
            "total_findings": _scalar(con, "SELECT COUNT(*) n FROM p19_findings")}


def findings(con, status: str = "", severity: str = "", limit: int = 200) -> dict:
    clauses, args = [], []
    if status:
        clauses.append("status=?"); args.append(status[:40])
    if severity:
        clauses.append("severity=?"); args.append(severity[:40])
    clause = " WHERE " + " AND ".join(clauses) if clauses else ""
    return {"items": db.rows(con, "SELECT * FROM p19_findings" + clause +
                                  " ORDER BY id DESC LIMIT ?", tuple(args) + (limit,))}


def resolve_finding(con, finding_uid: str, status: str, reason: str,
                    actor, client_ip, actor_id=None) -> dict:
    if status not in ("acknowledged", "closed"):
        raise ValueError("status muss acknowledged oder closed sein")
    row = db.one(con, "SELECT * FROM p19_findings WHERE finding_uid=?", (finding_uid[:120],))
    if not row:
        raise LookupError("Finding nicht gefunden")
    if row["status"] == "closed":
        raise ValueError("Finding ist bereits geschlossen")
    con.execute("UPDATE p19_findings SET status=?,owner=?,updated_at=?,resolved_at=?,"
                "resolution_reason=? WHERE id=?",
                (status, str(actor)[:120], db.now(), db.now() if status == "closed" else None,
                 redact(reason), row["id"]))
    audit_change(con, actor, client_ip, "identity_finding_updated", "p19_findings", finding_uid,
                 {"status": row["status"]}, {"status": status}, reason, actor_id=actor_id,
                 object_uid=finding_uid)
    return {"finding_uid": finding_uid, "status": status}


def risk_snapshots(con, limit: int = 200) -> dict:
    return {"items": db.rows(con, "SELECT * FROM p19_risk_snapshots ORDER BY id DESC LIMIT ?", (limit,))}


def identity_snapshots(con, limit: int = 200) -> dict:
    return {"items": db.rows(con, "SELECT * FROM p19_identities ORDER BY id DESC LIMIT ?", (limit,))}


def _scope_users(con, scope: str) -> list[dict]:
    if scope == "all":
        return db.rows(con, "SELECT id,username,role FROM users ORDER BY username LIMIT 1000")
    if scope == "active":
        return db.rows(con, "SELECT id,username,role FROM users WHERE active=1 AND status='active' "
                            "ORDER BY username LIMIT 1000")
    if scope == "inactive":
        return db.rows(con, "SELECT id,username,role FROM users WHERE active=0 OR status!='active' "
                            "ORDER BY username LIMIT 1000")
    if scope == "privileged":
        return [{"id": u["id"], "username": u["username"], "role": u["role"]}
                for u in privileged(con)["items"]]
    if scope == "mfa_gap":
        return db.rows(con, "SELECT id,username,role FROM users WHERE mfa_required=1 AND mfa_enabled=0 "
                            "ORDER BY username LIMIT 1000")
    raise ValueError("unbekannter scope")


def create_review(con, title: str, scope: str, owner: str, due_date: str, reason: str,
                  actor, client_ip, actor_id=None) -> dict:
    users = _scope_users(con, scope)
    limit = config.IDENTITY_MAX_REVIEW_ITEMS
    if len(users) > limit:
        raise ValueError(f"Review-Umfang überschreitet {limit} Identitäten")
    if not str(due_date or "").strip():
        days = int(_settings(con).get("identity.review_days", 90))
        due_date = (datetime.now(timezone.utc) + timedelta(days=days)).date().isoformat()
    uid = "PHASE19-REV-" + uuid.uuid4().hex[:12].upper()
    con.execute("INSERT INTO p19_reviews(review_uid,title,scope,owner,due_date,status,"
                "created_by,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (uid, title[:200], scope, owner[:120], due_date[:40], "open",
                 str(actor)[:120], db.now()))
    review_id = int(con.execute("SELECT last_insert_rowid()").fetchone()[0])
    for user in users:
        con.execute("INSERT INTO p19_review_items(review_item_uid,review_id,user_id,username,role,"
                    "decision,created_at) VALUES(?,?,?,?,?,'pending',?)",
                    ("PHASE19-RVI-" + uuid.uuid4().hex[:12].upper(), review_id, user["id"],
                     user["username"], user["role"], db.now()))
    audit_change(con, actor, client_ip, "identity_review_created", "p19_reviews", uid, {},
                 {"scope": scope, "items": len(users)}, reason, actor_id=actor_id, object_uid=uid)
    return {"review_uid": uid, "items": len(users)}


def reviews(con, status: str = "", limit: int = 100) -> dict:
    clause = " WHERE status=?" if status else ""
    args = (status[:40], limit) if status else (limit,)
    items = db.rows(con, "SELECT * FROM p19_reviews" + clause + " ORDER BY id DESC LIMIT ?", args)
    for review in items:
        review["items_total"] = _scalar(con, "SELECT COUNT(*) n FROM p19_review_items WHERE review_id=?",
                                        (review["id"],))
        review["items_pending"] = _scalar(con, "SELECT COUNT(*) n FROM p19_review_items "
                                               "WHERE review_id=? AND decision='pending'", (review["id"],))
    return {"items": items}


def review_items(con, review_uid: str = "", limit: int = 200) -> dict:
    if review_uid:
        return {"items": db.rows(con, "SELECT i.*,r.review_uid FROM p19_review_items i "
                                      "JOIN p19_reviews r ON r.id=i.review_id "
                                      "WHERE r.review_uid=? ORDER BY i.id LIMIT ?",
                                 (review_uid[:120], limit))}
    return {"items": db.rows(con, "SELECT i.*,r.review_uid FROM p19_review_items i "
                                  "JOIN p19_reviews r ON r.id=i.review_id ORDER BY i.id DESC LIMIT ?",
                             (limit,))}


def decide_review_item(con, review_item_uid: str, decision: str, reason: str,
                       actor, client_ip, actor_id=None) -> dict:
    if decision not in ("keep", "escalate", "propose_revoke"):
        raise ValueError("decision muss keep, escalate oder propose_revoke sein")
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    row = db.one(con, "SELECT * FROM p19_review_items WHERE review_item_uid=?", (review_item_uid[:120],))
    if not row:
        raise LookupError("Review-Eintrag nicht gefunden")
    review = db.one(con, "SELECT * FROM p19_reviews WHERE id=?", (row["review_id"],))
    if not review or review["status"] != "open":
        raise ValueError("Review ist nicht offen")
    if row["decision"] != "pending":
        raise ValueError("Eintrag wurde bereits entschieden")
    con.execute("UPDATE p19_review_items SET decision=?,reviewer=?,reason=?,decided_at=? WHERE id=?",
                (decision, str(actor)[:120], redact(reason), db.now(), row["id"]))
    if decision in ("escalate", "propose_revoke"):
        action = "escalate" if decision == "escalate" else "propose_revoke_identity"
        con.execute("INSERT INTO p19_recommendations(recommendation_uid,finding_uid,user_id,action,"
                    "rationale,status,created_by,created_at) VALUES(?,?,?,?,?,'proposed',?,?)",
                    ("PHASE19-REC-" + uuid.uuid4().hex[:12].upper(), "", row["user_id"], action,
                     redact(reason), str(actor)[:120], db.now()))
    audit_change(con, actor, client_ip, "identity_review_decided", "p19_review_items",
                 review_item_uid, {"decision": "pending"}, {"decision": decision}, reason,
                 actor_id=actor_id, object_uid=review["review_uid"])
    return {"review_item_uid": review_item_uid, "decision": decision}


def close_review(con, review_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    review = db.one(con, "SELECT * FROM p19_reviews WHERE review_uid=?", (review_uid[:120],))
    if not review:
        raise LookupError("Review nicht gefunden")
    if review["status"] != "open":
        raise ValueError("Review ist bereits geschlossen")
    if _scalar(con, "SELECT COUNT(*) n FROM p19_review_items WHERE review_id=? AND decision='pending'",
               (review["id"],)):
        raise ValueError("Es stehen noch Entscheidungen aus")
    con.execute("UPDATE p19_reviews SET status='closed',closed_at=? WHERE id=?", (db.now(), review["id"]))
    audit_change(con, actor, client_ip, "identity_review_closed", "p19_reviews", review_uid,
                 {"status": "open"}, {"status": "closed"}, reason, actor_id=actor_id,
                 object_uid=review_uid)
    return {"review_uid": review_uid, "status": "closed"}


def recommendations(con, status: str = "", limit: int = 200) -> dict:
    clause = " WHERE status=?" if status else ""
    args = (status[:40], limit) if status else (limit,)
    return {"items": db.rows(con, "SELECT * FROM p19_recommendations" + clause +
                                  " ORDER BY id DESC LIMIT ?", args)}


def decide_recommendation(con, recommendation_uid: str, decision: str, reason: str,
                          actor, client_ip, actor_id=None) -> dict:
    if decision not in ("accepted", "rejected"):
        raise ValueError("decision muss accepted oder rejected sein")
    row = db.one(con, "SELECT * FROM p19_recommendations WHERE recommendation_uid=?",
                 (recommendation_uid[:120],))
    if not row:
        raise LookupError("Empfehlung nicht gefunden")
    if row["status"] != "proposed":
        raise ValueError("Empfehlung wurde bereits entschieden")
    con.execute("UPDATE p19_recommendations SET status=?,decided_by=?,decided_at=? WHERE id=?",
                (decision, str(actor)[:120], db.now(), row["id"]))
    audit_change(con, actor, client_ip, "identity_recommendation_decided", "p19_recommendations",
                 recommendation_uid, {"status": "proposed"}, {"status": decision}, reason,
                 actor_id=actor_id, object_uid=recommendation_uid)
    return {"recommendation_uid": recommendation_uid, "status": decision,
            "note": "Es wurden keine Konto-, MFA- oder Berechtigungsänderungen ausgeführt"}


def audit_events(con, limit: int = 200) -> dict:
    return {"items": db.rows(con, "SELECT * FROM p19_audit_events ORDER BY id DESC LIMIT ?", (limit,))}


def _identity_payload(con, user_id: int) -> dict:
    return {"identity": identity_detail(con, user_id), "generated_at": db.now()}


def report(con, user_id: int, fmt: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    if fmt not in ("json", "csv"):
        raise ValueError("format muss json oder csv sein")
    user = _user(con, user_id)
    data = _identity_payload(con, user_id)
    if fmt == "json":
        content = json.dumps(data, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    else:
        lines = ["user_id,username,role,risk,permissions,critical_permissions,mfa_enabled"]
        identity = data["identity"]
        lines.append(",".join(json.dumps(v, ensure_ascii=False) for v in (
            user_id, user["username"], user["role"], identity["risk_level"],
            identity["access"]["permission_count"], len(identity["access"]["critical_permissions"]),
            user["mfa_enabled"])))
        content = ("\n".join(lines) + "\n").encode("utf-8")
    con.execute("INSERT INTO p19_audit_events(object_uid,action,actor,detail,created_at) "
                "VALUES(?,?,?,?,?)",
                (user["username"], "identity_report_created", str(actor)[:120],
                 json.dumps({"format": fmt, "size": len(content), "reason": redact(reason)}),
                 db.now()))
    audit_change(con, actor, client_ip, "identity_report_created", "users", user["username"],
                 {}, {"format": fmt, "size": len(content)}, reason, actor_id=actor_id,
                 object_uid=user["username"])
    return {"format": fmt, "filename": f"PHASE19-{user['username']}.{fmt}",
            "content": content.decode("utf-8", "replace")}
