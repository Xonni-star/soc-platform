"""Sichere Collector-Identitäten, kurzlebige Token und Replay-Schutz.

Der Bootstrap-Secret wird niemals im Klartext gespeichert: die Datenbank enthält
nur einen HMAC-Hash. Aus diesem Secret wird ein kurzlebiges, audiencespezifisches
JWT erzeugt, das bei jeder Rotation durch ``cred_version`` ungültig wird.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone

import jwt

from . import config, db

_AUDIENCE = "soc-collector"
_ISSUER = "soc-collector-local"
_TOKEN_ID = "cti"


def _hash_secret(secret: str) -> str:
    return hmac.new(config.jwt_secret().encode(), secret.encode("utf-8"), hashlib.sha256).hexdigest()


def new_secret() -> str:
    return "csc_" + secrets.token_urlsafe(40)


def register(collector_id: str, name: str, host: str, os_name: str, version: str,
             config_json: str, actor: str) -> tuple[str, dict]:
    """Legt einen Collector an und gibt das Secret genau einmal zurück."""
    secret = new_secret()
    now = db.now()
    with db.session(write=True) as con:
        con.execute(
            "INSERT INTO collectors(id,name,host,os,version,status,enabled,secret_hash,cred_version,"
            "config,created_at,created_by) VALUES(?,?,?,?,?,'connecting',1,?,1,?,?,?)",
            (collector_id, name, host, os_name, version, _hash_secret(secret), config_json, now, actor))
        db.log_connection(con, "collector", collector_id, "registered", "connecting",
                          "Collector registriert; Token noch nicht abgeholt", actor)
        db.audit(con, actor, "collector_registered", "collectors", collector_id,
                 name, severity="warning")
    return secret, get(collector_id)


def verify_secret(collector_id: str, secret: str) -> bool:
    with db.session() as con:
        row = db.one(con, "SELECT secret_hash FROM collectors WHERE id=? AND enabled=1",
                     (collector_id,))
    if not row or not row["secret_hash"]:
        return False
    return hmac.compare_digest(row["secret_hash"], _hash_secret(secret or ""))


def issue_token(collector_id: str, secret: str) -> str:
    if not verify_secret(collector_id, secret):
        raise ValueError("Collector-ID oder Secret ungültig")
    with db.session() as con:
        row = db.one(con, "SELECT cred_version FROM collectors WHERE id=?", (collector_id,))
    now = int(time.time())
    payload = {
        "sub": collector_id, "cv": int(row["cred_version"]), "jti": secrets.token_urlsafe(18),
        "iat": now, "exp": now + config.COLLECTOR_TOKEN_TTL_SECONDS,
        "aud": _AUDIENCE, "iss": _ISSUER,
    }
    return jwt.encode(payload, config.jwt_secret(), algorithm="HS256")


def authenticate(token: str) -> dict:
    """Prüft Signatur, Ablauf, Rotation und Aktivstatus eines Collector-Tokens."""
    payload = jwt.decode(token, config.jwt_secret(), algorithms=["HS256"],
                         audience=_AUDIENCE, issuer=_ISSUER,
                         options={"require": ["exp", "iat", "sub", "cv", "jti"]})
    with db.session() as con:
        row = db.one(con, "SELECT * FROM collectors WHERE id=?", (payload["sub"],))
    if not row or not row["enabled"] or int(row["cred_version"]) != int(payload["cv"]):
        raise ValueError("Collector-Token ungültig oder widerrufen")
    return dict(row)


def consume_nonce(collector_id: str, nonce: str, timestamp: str) -> None:
    """Einmaliger Nonce innerhalb des Zeitfensters; verhindert Replay.

    Die Tabelle wird bei jedem Aufruf von alten Einträgen bereinigt. Ein bereits
    verwendeter Nonce führt zu ValueError und darf nie zur Pipeline gelangen.
    """
    if len(nonce) < 12 or len(nonce) > 120:
        raise ValueError("Nonce ungültig")
    try:
        ts = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ValueError("Zeitstempel ungültig") from exc
    if ts.tzinfo is None:
        raise ValueError("Zeitstempel ohne Zeitzone")
    delta = abs((datetime.now(timezone.utc) - ts).total_seconds())
    if delta > config.COLLECTOR_NONCE_WINDOW_SECONDS:
        raise ValueError("Zeitstempel außerhalb des erlaubten Fensters")
    cutoff = (datetime.now(timezone.utc) - timedelta(
        seconds=config.COLLECTOR_NONCE_WINDOW_SECONDS * 2)).isoformat(timespec="seconds")
    with db.session(write=True) as con:
        con.execute("DELETE FROM collector_nonces WHERE ts<?", (cutoff,))
        try:
            con.execute("INSERT INTO collector_nonces(collector_id,nonce,ts) VALUES(?,?,?)",
                        (collector_id, nonce, timestamp))
        except sqlite3.IntegrityError as exc:
            raise ValueError("Nonce bereits verwendet") from exc
        con.execute("UPDATE collectors SET error_count=0, last_error='' WHERE id=?", (collector_id,))


def heartbeat(collector_id: str, status: str = "connected") -> None:
    with db.session(write=True) as con:
        con.execute("UPDATE collectors SET status=?, last_contact=?, error_count=0, last_error='' "
                    "WHERE id=?", (status[:40], db.now(), collector_id))


def record_error(collector_id: str, message: str) -> None:
    with db.session(write=True) as con:
        con.execute("UPDATE collectors SET error_count=error_count+1, last_error=?, status='error' "
                    "WHERE id=?", (message[:500], collector_id))
        db.log_connection(con, "collector", collector_id, "error", "error", message, "system")


def rotate(collector_id: str, actor: str) -> tuple[str, dict]:
    """Rotiert das Bootstrap-Secret und invalidiert alle bestehenden Tokens."""
    secret = new_secret()
    with db.session(write=True) as con:
        row = db.one(con, "SELECT cred_version FROM collectors WHERE id=?", (collector_id,))
        if not row:
            raise ValueError("Collector nicht gefunden")
        con.execute("UPDATE collectors SET secret_hash=?, cred_version=cred_version+1, "
                    "rotated_at=?, status='connecting' WHERE id=?",
                    (_hash_secret(secret), db.now(), collector_id))
        db.log_connection(con, "collector", collector_id, "rotated", "connecting",
                          "Zugangsdaten rotiert; alte Tokens ungültig", actor)
        db.audit(con, actor, "collector_rotated", "collectors", collector_id,
                 "Secret rotiert, Token-Version erhöht", severity="critical")
    return secret, get(collector_id)


def set_enabled(collector_id: str, enabled: bool, actor: str) -> dict:
    with db.session(write=True) as con:
        con.execute("UPDATE collectors SET enabled=?, status=? WHERE id=?",
                    (int(bool(enabled)), "connected" if enabled else "disabled", collector_id))
        db.log_connection(con, "collector", collector_id,
                          "enabled" if enabled else "disabled",
                          "connected" if enabled else "disabled", "", actor)
        db.audit(con, actor, "collector_enabled" if enabled else "collector_disabled",
                 "collectors", collector_id, "", severity="warning")
    return get(collector_id)


def get(collector_id: str) -> dict:
    with db.session() as con:
        row = db.one(con,
                     "SELECT id,name,host,os,version,status,enabled,cred_version,last_contact,"
                     "events_total,bytes_total,error_count,last_error,config,created_at,created_by,"
                     "rotated_at FROM collectors WHERE id=?", (collector_id,))
    if not row:
        raise ValueError("Collector nicht gefunden")
    row["enabled"] = bool(row["enabled"])
    return row


def rate_allowed(collector_id: str) -> bool:
    since = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat(timespec="seconds")
    with db.session() as con:
        row = db.one(
            con, "SELECT COUNT(*) AS n FROM raw_events WHERE collector_id=? AND received_at>=?",
            (collector_id, since))
    limit = config.COLLECTOR_RATE_LIMIT_PER_MINUTE
    return not row or row["n"] < limit
