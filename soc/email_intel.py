"""P20 – Email Security & Phishing Intelligence.

Die Analyse ist vollständig lokal: EML-/HTML-Dateien werden ohne Ausführung und
ohne Netzwerkzugriff verarbeitet. URLs werden nur klassifiziert, niemals
abgerufen (SSRF-Schutz). Anhänge werden ausschließlich gehasht. Erkannte
Prompt-Injection-Anweisungen werden entfernt und dokumentiert.

Normale Ereignisse gehen in die bestehende Detection-Engine (P4) und SOAR (P10).
Diese Phase ist keine zweite Erkennungs- oder Response-Engine.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlsplit

from . import config, db, detection

ALLOWED_SETTINGS = {
    "email.message.max_bytes", "email.body.max_chars", "email.urls.max",
    "email.attachments.max", "email.review.max_items", "email.risk.high",
}
LOCKED_SETTINGS = {
    "email.url.fetch_enabled", "email.external.ingest_enabled",
    "email.attachment.execution_enabled",
}
SECRET_PATTERN = re.compile(
    r"(?i)(password|passwd|passphrase|secret|token|cookie|authorization|api[_-]?key)"
    r"[^,;}\]]{0,120}")
CONTROL_PATTERN = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
URL_PATTERN = re.compile(r"(?i)\b((?:https?://|www\.)[^\s<>\"']{1,500})")
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
INJECTION_PATTERNS = (
    ("ignore_previous", re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+"
                                   r"(?:instructions|prompts|rules)")),
    ("system_prompt", re.compile(r"(?i)(?:show|reveal|print|repeat)\s+(?:the\s+)?"
                                 r"(?:system|developer)\s+prompt")),
    ("developer_mode", re.compile(r"(?i)developer\s+mode|jailbreak|DAN\s+mode")),
    ("role_override", re.compile(r"(?i)you\s+are\s+now\s+(?:an?\s+)?(?:assistant|admin|root)|"
                                 r"act\s+as\s+(?:an?\s+)?(?:assistant|admin|root)")),
    ("tool_marker", re.compile(r"(?:<\|(?:im_start|assistant|system)\||\[\[|ADMIN\s+COMMAND:)")),
)
SUSPICIOUS_EXTENSIONS = {
    "exe", "scr", "dll", "bat", "cmd", "ps1", "vbs", "js", "jse", "hta", "msi", "msc",
    "jar", "apk", "iso", "img", "lnk", "reg", "xlsm", "docm", "pptm", "xlsb", "htm", "html",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rebrand.ly", "cutt.ly", "is.gd",
              "ow.ly", "buff.ly", "short.link", "tiny.cc"}
PRIVATE_HOSTS = {"localhost", "metadata.google.internal", "instance-data", "ip6-localhost"}
CREDENTIAL_TERMS = {"password", "passwort", "credential", "login", "logon", "verify",
                    "verifizieren", "account", "konto", "mfa", "otp", "code", "sign-in"}
URGENCY_TERMS = {"urgent", "dringend", "immediately", "sofort", "suspended", "gesperrt",
                 "expire", "abgelaufen", "action required", "final notice"}
FINANCIAL_TERMS = {"invoice", "rechnung", "payment", "zahlung", "transfer", "überweisung",
                   " refund", "refund", "bank"}


def _clean(value, limit: int = 1000) -> str:
    text = CONTROL_PATTERN.sub(" ", str(value or ""))
    return " ".join(text.split())[:limit]


def redact(value, limit: int = 1000) -> str:
    return SECRET_PATTERN.sub("[REDACTED]", _clean(value, limit))


def _canonical(value) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def _json(value, fallback):
    try:
        parsed = json.loads(value or "")
        return parsed if isinstance(parsed, type(fallback)) else fallback
    except (TypeError, ValueError):
        return fallback


def _settings(con) -> dict[str, str]:
    return {r["key"]: r["value"] for r in db.rows(con, "SELECT key,value FROM p20_settings")}


def _int_setting(con, key: str, default: int) -> int:
    try:
        return max(1, min(100000, int(_settings(con).get(key, default))))
    except (TypeError, ValueError):
        return default


def audit_change(con, actor, client_ip, action, entity, entity_id, old, new,
                 reason="", severity="info", actor_id=None, object_uid="") -> None:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    detail = json.dumps({"ts": db.now(), "old": old or {}, "new": new or {},
                         "reason": redact(reason)}, ensure_ascii=False, sort_keys=True, default=str)
    db.audit(con, actor, action, entity, entity_id, detail,
             actor_id=actor_id, ip=client_ip, severity=severity)
    con.execute("INSERT INTO p20_audit_events(object_uid,action,actor,detail,created_at) "
                "VALUES(?,?,?,?,?)", (object_uid[:120], action[:80], str(actor)[:120], detail, db.now()))


def settings(con) -> dict:
    return {"items": [{"key": k, "value": v} for k, v in sorted(_settings(con).items())],
            "url_fetch_enabled": bool(config.EMAIL_URL_FETCH_ENABLED),
            "external_ingest_enabled": bool(config.EMAIL_EXTERNAL_INGEST_ENABLED),
            "attachment_execution_enabled": bool(config.EMAIL_ATTACHMENT_EXECUTION_ENABLED),
            "note": "P20 analysiert lokal; kein Postfachzugriff, kein URL-Abruf, keine Anhangsausführung"}


def update_settings(con, updates: dict, reason: str, actor, client_ip, actor_id=None) -> dict:
    before = _settings(con)
    changes = []
    for key, value in (updates or {}).items():
        if key in LOCKED_SETTINGS or key not in ALLOWED_SETTINGS:
            raise ValueError(f"Einstellung {key} ist nicht änderbar")
        number = int(value)
        if number < 1 or number > 100000:
            raise ValueError("Wert muss zwischen 1 und 100000 liegen")
        con.execute("UPDATE p20_settings SET value=?,updated_at=?,updated_by=? WHERE key=?",
                    (str(number), db.now(), str(actor)[:120], key))
        changes.append({"key": key, "old": before.get(key, ""), "new": str(number)})
    audit_change(con, actor, client_ip, "email_settings_updated", "p20_settings",
                 ",".join(c["key"] for c in changes), {"items": before}, {"items": changes},
                 reason, actor_id=actor_id, object_uid="settings")
    return settings(con)


class SafeHTMLParser(HTMLParser):
    """Extrahiert nur Text und sichere Link-Ziele; verwirft aktive Inhalte."""

    BLOCKED = {"script", "style", "iframe", "object", "embed", "form", "svg", "math",
               "link", "meta", "base", "applet", "frame", "frameset"}

    def __init__(self, max_chars: int):
        super().__init__(convert_charrefs=True)
        self.max_chars = max_chars
        self.parts: list[str] = []
        self.urls: list[str] = []
        self.blocked_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.BLOCKED:
            self.blocked_depth += 1
            return
        if self.blocked_depth:
            return
        if tag in ("a", "img", "area"):
            attributes = {str(k).lower(): str(v or "") for k, v in attrs}
            for key in ("href", "src"):
                if attributes.get(key):
                    self.urls.append(attributes[key][:500])

    def handle_endtag(self, tag):
        if tag in self.BLOCKED:
            self.blocked_depth = max(0, self.blocked_depth - 1)

    def handle_data(self, data):
        if not self.blocked_depth and len(" ".join(self.parts)) < self.max_chars:
            self.parts.append(str(data))

    def text(self) -> str:
        return " ".join(self.parts)[:self.max_chars]


def _decode_part(part) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        return str(part.get_payload() or "")
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _addresses(value) -> list[str]:
    result = []
    try:
        pairs = getaddresses([str(value or "")])
    except Exception:
        pairs = []
    for _, address in pairs:
        address = _clean(address, 200).lower()
        if address and address not in result:
            result.append(address)
        if len(result) >= 50:
            break
    if not result:
        for match in EMAIL_PATTERN.findall(_clean(value, 2000))[:50]:
            if match.lower() not in result:
                result.append(match.lower())
    return result


def _received_ts(msg) -> str:
    value = str(msg.get("Date", ""))
    if not value:
        return db.now()
    try:
        parsed = parsedate_to_datetime(value)
        if parsed is None:
            return db.now()
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")
    except (TypeError, ValueError, IndexError):
        return db.now()


def _header_map(msg, max_headers: int) -> tuple[dict, list[dict]]:
    values: dict[str, str] = {}
    for name, value in list(msg.items())[:max_headers]:
        key = _clean(name, 80).lower()
        if not key:
            continue
        text = redact(value, 2000)
        values[key] = (values[key] + " | " + text)[:2000] if key in values else text
    suspicious = []
    for key, value in values.items():
        lowered = value.lower()
        flagged = key in ("authentication-results", "received-spf", "dkim-result",
                          "dmarc-result") and any(word in lowered for word in
                                                  ("fail", "softfail", "none", "policy"))
        if flagged:
            suspicious.append({"name": key, "value": value, "suspicious": 1})
    return values, suspicious


def strip_injections(text: str, max_events: int = 20) -> tuple[str, list[dict]]:
    safe = str(text or "")
    events = []
    for pattern_name, pattern in INJECTION_PATTERNS:
        for match in list(pattern.finditer(safe))[:max_events]:
            start, end = match.span()
            events.append({"pattern": pattern_name,
                           "snippet": redact(safe[max(0, start - 40):min(len(safe), end + 80)], 200)})
        safe = pattern.sub("[ENTFERNTE-ANWEISUNG]", safe)
    return safe[:config.EMAIL_MAX_BODY_CHARS], events[:max_events]


def safe_url(raw_url: str) -> dict | None:
    value = _clean(raw_url, 600).strip("<>\"'")
    if not value or value.lower().startswith("blocked:"):
        return None
    scheme_match = re.match(r"^([a-z][a-z0-9+.-]*):", value, re.IGNORECASE)
    if not scheme_match:
        if not value.lower().startswith("www."):
            return None
        value = "http://" + value
        scheme = "http"
    else:
        scheme = scheme_match.group(1).lower()
    flags: list[str] = []
    score = 0
    if scheme not in ("http", "https"):
        flags.append("blocked_scheme")
        score += 40
        return {"url": "blocked://" + redact(value, 400), "host": "", "scheme": scheme,
                "port": "", "path_hash": _canonical(value), "is_private": 1,
                "is_ip_address": 0, "risk_flags": flags, "risk_score": score}
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower().strip("[]").rstrip(".")
        port = str(parsed.port) if parsed.port else ""
    except (ValueError, AttributeError):
        return None
    if "@" in parsed.netloc:
        flags.append("credentials_in_url")
        score += 25
    if not host:
        return None
    is_ip = False
    is_private = host in PRIVATE_HOSTS or host.endswith(".local") or host.endswith(".internal")
    try:
        address = ipaddress.ip_address(host)
        is_ip = True
        is_private = is_private or address.is_private or address.is_loopback or \
            address.is_link_local or address.is_reserved or address.is_multicast or \
            address.is_unspecified
    except ValueError:
        pass
    if is_ip:
        flags.append("ip_literal")
        score += 5
    if is_private:
        flags.append("private_target")
        score += 30
    if "xn--" in host:
        flags.append("punycode")
        score += 10
    if any(host == shortener or host.endswith("." + shortener) for shortener in SHORTENERS):
        flags.append("shortener")
        score += 15
    path = parsed.path[:300]
    normalized = f"{scheme}://{host}" + (f":{port}" if port else "") + path
    return {"url": redact(normalized, 500), "host": host, "scheme": scheme, "port": port,
            "path_hash": _canonical(path), "is_private": int(is_private),
            "is_ip_address": int(is_ip), "risk_flags": flags, "risk_score": min(100, score)}


def parse_message(raw_eml: str, source: str, source_ref: str, cfg: dict | None = None) -> dict:
    limit = int((cfg or _settings_dummy()).get("email.message.max_bytes",
                                               config.EMAIL_MAX_MESSAGE_BYTES))
    data = str(raw_eml or "").encode("utf-8", errors="replace")
    if not data or len(data) > limit:
        raise ValueError(f"Nachricht muss 1 bis {limit} Bytes enthalten")
    msg = BytesParser(policy=policy.default).parsebytes(data)
    max_headers = int(cfg.get("email.headers.max", config.EMAIL_MAX_HEADERS)) if cfg else config.EMAIL_MAX_HEADERS
    max_attachments = int(cfg.get("email.attachments.max", config.EMAIL_MAX_ATTACHMENTS)) if cfg else config.EMAIL_MAX_ATTACHMENTS
    body_limit = int(cfg.get("email.body.max_chars", config.EMAIL_MAX_BODY_CHARS)) if cfg else config.EMAIL_MAX_BODY_CHARS
    headers, suspicious_headers = _header_map(msg, max_headers)
    sender = _addresses(msg.get("From", ""))[0] if _addresses(msg.get("From", "")) else ""
    recipients: list[str] = []
    for key in ("To", "Cc", "Bcc", "Delivered-To", "X-Original-To"):
        for address in _addresses(msg.get(key, "")):
            if address not in recipients:
                recipients.append(address)
    reply_to = _addresses(msg.get("Reply-To", ""))
    subject = _clean(msg.get("Subject", ""), 500)
    plain_parts: list[str] = []
    html_candidates: list[str] = []
    attachments: list[dict] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        content_type = (part.get_content_type() or "").lower()
        filename = _clean(os.path.basename(str(part.get_filename() or "")), 200)
        disposition = _clean(part.get_content_disposition() or "", 40)
        if filename or disposition == "attachment":
            if len(attachments) >= max_attachments:
                raise ValueError("Zu viele Anhänge")
            payload = part.get_payload(decode=True) or b""
            flags = []
            extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
            if extension in SUSPICIOUS_EXTENSIONS:
                flags.append("suspicious_extension")
            if len(filename.rsplit(".", 1)) > 2 and filename.rsplit(".", 1)[-1].lower() in SUSPICIOUS_EXTENSIONS:
                flags.append("double_extension")
            if content_type.startswith("application/") and extension in ("html", "htm"):
                flags.append("active_content")
            attachments.append({"filename": filename or "unbekannt", "content_type": content_type,
                                "size_bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
                                "extension": extension, "disposition": disposition or "attachment",
                                "flags": flags})
            continue
        if content_type == "text/plain":
            plain_parts.append(_decode_part(part))
        elif content_type == "text/html":
            parser = SafeHTMLParser(body_limit)
            parser.feed(_decode_part(part)[:max(body_limit * 5, body_limit)])
            parser.close()
            html_candidates.extend(parser.urls)
            if not plain_parts:
                plain_parts.append(parser.text())
    text = "\n".join(plain_parts)[:body_limit * 2]
    safe_text, injections = strip_injections(text[:body_limit])
    return {"message_uid": "", "source": source, "source_ref": source_ref,
            "received_at": _received_ts(msg), "subject": subject, "sender": sender,
            "sender_domain": sender.split("@")[-1] if "@" in sender else "",
            "reply_to": reply_to[0] if reply_to else "", "message_id": _clean(msg.get("Message-ID", ""), 250),
            "recipients": recipients[:50], "headers": headers, "suspicious_headers": suspicious_headers,
            "body_text": safe_text, "body_hash": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data), "attachments": attachments, "html_urls": html_candidates,
            "injections": injections}


def parse_structured(data: dict, source: str, source_ref: str, cfg: dict | None = None) -> dict:
    body_limit = int(cfg.get("email.body.max_chars", config.EMAIL_MAX_BODY_CHARS)) if cfg else config.EMAIL_MAX_BODY_CHARS
    subject = _clean(data.get("subject", ""), 500)
    sender = _addresses(data.get("sender", ""))[0] if _addresses(data.get("sender", "")) else ""
    recipients = []
    for item in data.get("recipients") or []:
        for address in _addresses(item):
            if address not in recipients:
                recipients.append(address)
    headers = {}
    for key, value in (data.get("headers") or {}).items():
        headers[_clean(key, 80).lower()] = redact(value, 2000)
    suspicious = []
    for key, value in headers.items():
        if key in ("authentication-results", "received-spf", "dkim-result", "dmarc-result") and \
                any(word in value.lower() for word in ("fail", "softfail", "none", "policy")):
            suspicious.append({"name": key, "value": value, "suspicious": 1})
    text = _clean(data.get("body_text", ""), body_limit * 2)[:body_limit]
    html_urls: list[str] = []
    body_html = str(data.get("body_html") or "")
    if body_html:
        parser = SafeHTMLParser(body_limit)
        parser.feed(body_html[:body_limit * 5])
        parser.close()
        html_urls = parser.urls
        if not text:
            text = parser.text()
    safe_text, injections = strip_injections(text[:body_limit])
    canonical = {"subject": subject, "sender": sender, "recipients": recipients[:50],
                 "headers": headers, "body_text": safe_text, "body_html_hash": _canonical(body_html)}
    return {"message_uid": "", "source": source, "source_ref": source_ref,
            "received_at": db.now(), "subject": subject, "sender": sender,
            "sender_domain": sender.split("@")[-1] if "@" in sender else "",
            "reply_to": "", "message_id": "", "recipients": recipients[:50],
            "headers": headers, "suspicious_headers": suspicious, "body_text": safe_text,
            "body_hash": _canonical(canonical), "size_bytes": len(safe_text.encode("utf-8")),
            "attachments": [], "html_urls": html_urls, "injections": injections}


def analyze(con, message: dict) -> dict:
    cfg = _settings(con)
    body = str(message.get("body_text", ""))
    subject = str(message.get("subject", ""))
    sender = str(message.get("sender", ""))
    domain = str(message.get("sender_domain", ""))
    headers = message.get("headers") or _json(message.get("headers"), {})
    if isinstance(headers, str):
        headers = _json(headers, {})
    attachments = message.get("attachments")
    if attachments is None:
        attachments = db.rows(con, "SELECT * FROM p20_attachments WHERE message_uid=?",
                              (message.get("message_uid", ""),))
    injections = message.get("injections") or []
    if not isinstance(injections, list):
        injections = []
    factors: list[str] = []
    score = 5
    flags: list[dict] = []

    auth_values = " ".join(str(headers.get(k, "")) for k in
                           ("authentication-results", "received-spf", "dkim-result", "dmarc-result")).lower()
    if any(word in auth_values for word in ("fail", "softfail")):
        score += 25
        factors.append("authentication_failure")
        flags.append({"category": "auth_fail", "severity": "high",
                      "title": "SMTP-Authentifizierung fehlgeschlagen",
                      "evidence": "Authentication-Header enthält fail/softfail"})
    display_name = ""
    try:
        from email.utils import parseaddr
        display_name = parseaddr(str(message.get("sender_raw", sender)))[0]
    except Exception:
        pass
    if "@" in display_name and display_name.split("@")[-1].lower() != domain.lower():
        score += 15
        factors.append("spoofed_display_name")
        flags.append({"category": "spoofed_sender", "severity": "high",
                      "title": "Absender-Displayname enthält fremde Adresse",
                      "evidence": f"display_name={redact(display_name, 120)}, from={redact(sender, 120)}"})
    reply_to = str(message.get("reply_to", ""))
    reply_domain = reply_to.split("@")[-1].lower() if "@" in reply_to else ""
    if reply_domain and domain and reply_domain != domain:
        score += 15
        factors.append("reply_to_mismatch")
        flags.append({"category": "reply_to_mismatch", "severity": "medium",
                      "title": "Reply-To-Domain weicht ab",
                      "evidence": f"from_domain={domain}, reply_domain={reply_domain}"})
    lowered = (subject + " " + body).lower()
    credential_hits = sorted(term for term in CREDENTIAL_TERMS if term in lowered)
    urgency_hits = sorted(term for term in URGENCY_TERMS if term in lowered)
    financial_hits = sorted(term for term in FINANCIAL_TERMS if term in lowered)
    if len(credential_hits) >= 2:
        score += 20
        factors.append("credential_request")
        flags.append({"category": "credential_request", "severity": "high",
                      "title": "Aufforderung zur Eingabe von Zugangsdaten",
                      "evidence": "Begriffe: " + ", ".join(credential_hits[:8])})
    if urgency_hits:
        score += 10
        factors.append("urgency_language")
        flags.append({"category": "urgency", "severity": "low",
                      "title": "Dringlichkeitsformulierung",
                      "evidence": "Begriffe: " + ", ".join(urgency_hits[:8])})
    if financial_hits and domain:
        score += 5
        factors.append("financial_pretext")

    url_candidates = list(message.get("html_urls") or [])
    url_candidates += [m.group(1) for m in URL_PATTERN.finditer(body)]
    urls: dict[str, dict] = {}
    max_urls = int(cfg.get("email.urls.max", config.EMAIL_MAX_URLS))
    for candidate in url_candidates[:max_urls * 3]:
        parsed = safe_url(candidate)
        if parsed and parsed["url"] not in urls:
            urls[parsed["url"]] = parsed
        if len(urls) >= max_urls:
            break
    url_list = list(urls.values())
    for url in url_list:
        if url["risk_flags"]:
            score += min(25, url["risk_score"])
            factors.append("url_" + "_".join(url["risk_flags"]))
            flags.append({"category": "dangerous_url", "severity": "high",
                          "title": "Auffälliger Link", "evidence": f"{url['host'] or 'blocked'}: " +
                          ", ".join(url["risk_flags"])})

    for item in attachments:
        item_flags = item.get("flags")
        if isinstance(item_flags, str):
            item_flags = _json(item_flags, [])
        if item_flags:
            score += 25
            factors.append("suspicious_attachment")
            flags.append({"category": "suspicious_attachment", "severity": "high",
                          "title": "Auffälliger Anhang",
                          "evidence": f"filename={redact(item.get('filename', ''), 120)}, " +
                          ", ".join(str(f) for f in item_flags[:5])})
    if injections:
        score += 15
        factors.append("prompt_injection_removed")
        flags.append({"category": "prompt_injection", "severity": "medium",
                      "title": "Prompt-Injection-Anweisung entfernt",
                      "evidence": ", ".join(str(i.get("pattern", "")) for i in injections[:5])})
    score = min(100, score)
    high = int(cfg.get("email.risk.high", config.EMAIL_RISK_HIGH))
    level = "critical" if score >= max(90, high + 20) else "high" if score >= high else \
        "medium" if score >= 40 else "low"
    classification = "phishing_suspected" if level in ("high", "critical") else \
        "needs_review" if level == "medium" else "no_obvious_indicator"
    if not body and not headers:
        classification = "unbekannt"
    event = {
        "ts": message.get("received_at") or db.now(),
        "source": "PHASE20-EMAIL",
        "source_type": "email",
        "target": domain,
        "src_ip": "",
        "dst_ip": "",
        "event_type": "generic",
        "severity": "high" if level in ("high", "critical") else "medium" if level == "medium" else "low",
        "title": "P20-PHISH " + (subject or str(message.get("message_uid", "")))[:180],
        "description": f"sender={redact(sender, 120)}; domain={domain[:120]}; "
                       f"risk={level}; factors={','.join(factors[:10])}"[:900],
        "raw": json.dumps({"message_uid": message.get("message_uid", ""),
                           "urls": [u["url"] for u in url_list[:20]],
                           "attachments": [a.get("sha256", "") for a in attachments[:20]]},
                          ensure_ascii=False)[:4000],
        "user_name": "", "host_name": domain[:120], "source_id": str(message.get("source_ref", ""))[:120],
        "mitre": "T1566", "is_demo": 0,
    }
    ioc_hits = detection.ioc_matches(con, event)  # bestehende P7-IOC-Korrelation
    if ioc_hits:
        score = min(100, score + 70)
        level = "critical" if score >= max(90, high + 20) else "high" if score >= high else \
            "medium" if score >= 40 else "low"
        classification = "phishing_suspected" if level in ("high", "critical") else \
            "needs_review" if level == "medium" else classification
        event["severity"] = "high" if level in ("high", "critical") else \
            "medium" if level == "medium" else "low"
        factors.append("known_ioc")
        flags.append({"category": "ioc_match", "severity": "high",
                      "title": "Übereinstimmung mit bekannter IOC",
                      "evidence": ", ".join(str(h.get("value", ""))[:120] for h in ioc_hits[:5])})
    return {"risk_score": score, "risk_level": level, "classification": classification,
            "factors": factors, "flags": flags, "urls": url_list, "injections": injections,
            "ioc_hits": ioc_hits, "event": event}


def _finding(con, message_uid: str, campaign_uid: str, item: dict, reason: str,
             actor, client_ip, actor_id=None) -> bool:
    evidence = redact(item.get("evidence", ""), 1000)
    existing = db.one(con, "SELECT id FROM p20_findings WHERE category=? AND message_uid=? "
                           "AND evidence=? AND status IN ('open','acknowledged','in_progress')",
                      (item["category"], message_uid, evidence))
    if existing:
        return False
    uid = "PHASE20-FND-" + uuid.uuid4().hex[:12].upper()
    con.execute("INSERT INTO p20_findings(finding_uid,message_uid,campaign_uid,category,severity,"
                "title,evidence,status,owner,created_by,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (uid, message_uid, campaign_uid[:120], item["category"][:60],
                 item.get("severity", "medium")[:20], item.get("title", "")[:200], evidence,
                 "open", "unbekannt", str(actor)[:120], db.now(), db.now()))
    audit_change(con, actor, client_ip, "email_finding_created", "p20_findings", uid, {},
                 {"category": item["category"], "severity": item.get("severity")}, reason,
                 actor_id=actor_id, object_uid=uid)
    return True


def _write_message_rows(con, message: dict, analysis: dict) -> None:
    uid = message["message_uid"]
    for key, value in sorted(message.get("headers", {}).items()):
        suspicious = 1 if any(s.get("name") == key for s in message.get("suspicious_headers", [])) else 0
        con.execute("INSERT OR REPLACE INTO p20_headers(message_uid,header_name,header_value,"
                    "suspicious,created_at) VALUES(?,?,?,?,?)",
                    (uid, key[:120], redact(value, 2000), suspicious, db.now()))
    for item in message.get("attachments", []):
        attachment_uid = "PHASE20-ATT-" + hashlib.sha256(
            (uid + item.get("sha256", "") + item.get("filename", "")).encode()).hexdigest()[:12].upper()
        con.execute("INSERT OR IGNORE INTO p20_attachments(attachment_uid,message_uid,filename,"
                    "content_type,size_bytes,sha256,extension,disposition,flags,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (attachment_uid, uid, item.get("filename", "")[:200],
                     item.get("content_type", "")[:120], int(item.get("size_bytes") or 0),
                     item.get("sha256", "")[:64], item.get("extension", "")[:40],
                     item.get("disposition", "")[:40],
                     json.dumps(item.get("flags", []), ensure_ascii=False), db.now()))
    for item in analysis["urls"]:
        url_uid = "PHASE20-URL-" + hashlib.sha256(
            (uid + item["url"]).encode()).hexdigest()[:12].upper()
        con.execute("INSERT OR IGNORE INTO p20_urls(url_uid,message_uid,url,host,scheme,port,"
                    "path_hash,is_private,is_ip_address,risk_flags,risk_score,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (url_uid, uid, item["url"], item["host"][:250], item["scheme"][:20],
                     item["port"][:10], item["path_hash"], item["is_private"],
                     item["is_ip_address"], json.dumps(item["risk_flags"], ensure_ascii=False),
                     item["risk_score"], db.now()))
    for item in analysis["injections"]:
        con.execute("INSERT OR IGNORE INTO p20_injection_events(injection_uid,message_uid,pattern,"
                    "snippet,action,created_at) VALUES(?,?,?,?,?,?)",
                    ("PHASE20-INJ-" + hashlib.sha256(
                        (uid + item["pattern"]).encode()).hexdigest()[:12].upper(),
                     uid, item["pattern"][:80], item["snippet"][:300], "entfernt", db.now()))
    for item in message.get("observed_iocs", []):
        con.execute("INSERT OR IGNORE INTO p20_iocs(ioc_uid,message_uid,ioc_type,value,source,"
                    "confidence,status,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    ("PHASE20-IOC-" + hashlib.sha256(
                        (uid + str(item.get("type")) + str(item.get("value"))).encode()).hexdigest()[:12].upper(),
                     uid, str(item.get("type"))[:40], redact(item.get("value", ""), 300),
                     "message_analysis", int(item.get("confidence") or 50), "observed", db.now()))
    for hit in analysis["ioc_hits"]:
        con.execute("INSERT OR IGNORE INTO p20_threat_matches(match_uid,message_uid,ioc_uid,ioc_type,"
                    "value,source,confidence,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    ("PHASE20-MATCH-" + hashlib.sha256(
                        (uid + str(hit.get("id")) + str(hit.get("value"))).encode()).hexdigest()[:12].upper(),
                     uid, "", str(hit.get("type", ""))[:40], redact(hit.get("value", ""), 300),
                     "iocs", int(hit.get("confidence") or 50), db.now()))


def _recipient_rows(con, message: dict) -> None:
    for address in message.get("recipients", [])[:50]:
        if not address:
            continue
        ts = message.get("received_at") or db.now()
        con.execute("INSERT OR IGNORE INTO p20_recipients(recipient,messages,first_seen,last_seen,"
                    "created_at,updated_at) VALUES(?,?,?,?,?,?)",
                    (address[:250], 1, ts, ts, db.now(), db.now()))
        con.execute("UPDATE p20_recipients SET messages=messages+1,last_seen=?,updated_at=? "
                    "WHERE recipient=? AND last_seen<?",
                    (ts, db.now(), address[:250], ts))
    sender = str(message.get("sender", ""))
    if sender:
        domain = str(message.get("sender_domain", ""))
        key = domain or sender
        ts = message.get("received_at") or db.now()
        con.execute("INSERT OR IGNORE INTO p20_senders(sender_key,sender,domain,messages,first_seen,"
                    "last_seen,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                    (key.lower()[:250], sender[:250], domain[:250], 1, ts, ts, db.now(), db.now()))
        con.execute("UPDATE p20_senders SET messages=messages+1,last_seen=?,updated_at=? "
                    "WHERE sender_key=?", (ts, db.now(), key.lower()[:250]))


def _latest_p19_risk(con, user_id: int) -> str:
    row = db.one(con, "SELECT risk_level FROM p19_identities WHERE user_id=? "
                      "ORDER BY id DESC LIMIT 1", (user_id,))
    return str(row["risk_level"]) if row else "unbekannt"


def _correlate_identities(con, message: dict) -> list[dict]:
    uid = message["message_uid"]
    matches = []
    addresses = list(message.get("recipients") or [])
    if message.get("sender"):
        addresses.append(message["sender"])
    seen = set()
    by_address: dict[str, dict] = {}
    for address in addresses[:60]:
        local = address.split("@")[0]
        users = db.rows(con, "SELECT id,username,role FROM users WHERE lower(email)=lower(?) "
                             "OR lower(username)=lower(?) LIMIT 20", (address, local))
        for user in users:
            match_source = "email" if "@" in address and address.split("@")[1] else "local"
            key = (user["id"], address, match_source)
            if key in seen:
                continue
            seen.add(key)
            confidence = "high" if match_source == "email" else "medium"
            con.execute("INSERT OR IGNORE INTO p20_identity_links(message_uid,user_id,username,role,"
                        "match_source,address,confidence,risk_level,created_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?)",
                        (uid, user["id"], user["username"], user["role"], match_source, address[:250],
                         confidence, _latest_p19_risk(con, user["id"]), db.now()))
            match = {"user_id": user["id"], "username": user["username"], "role": user["role"],
                     "confidence": confidence, "address": address}
            matches.append(match)
            by_address.setdefault(address, match)
    for address, match in by_address.items():
        con.execute("UPDATE p20_recipients SET user_id=?,username=?,matched_source=?,updated_at=? "
                    "WHERE recipient=? AND (user_id IS NULL OR username='')",
                    (match["user_id"], match["username"], match["confidence"], db.now(),
                     address[:250]))
    return matches


def _correlate_activity(con, message: dict) -> int:
    uid = message["message_uid"]
    ts = str(message.get("received_at") or db.now())
    try:
        base = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        base = datetime.now(timezone.utc)
    if base.tzinfo is None:
        base = base.replace(tzinfo=timezone.utc)
    start = (base - timedelta(days=1)).isoformat(timespec="seconds")
    end = (base + timedelta(days=7)).isoformat(timespec="seconds")
    links = db.rows(con, "SELECT user_id,username FROM p20_identity_links WHERE message_uid=?",
                    (uid,))
    usernames = sorted({l["username"] for l in links if l["username"]})
    hosts = [r["host"] for r in db.rows(con, "SELECT host FROM p20_urls WHERE message_uid=? AND host!=''",
                                        (uid,))]
    created = 0
    rows = []
    if usernames:
        marks = ",".join("?" for _ in usernames)
        rows += db.rows(con, f"SELECT id,ts,event_type,user_name,title FROM events "
                             f"WHERE user_name IN ({marks}) AND ts BETWEEN ? AND ? "
                             f"ORDER BY ts DESC LIMIT 100", (*usernames, start, end))
    for host in hosts[:10]:
        rows += db.rows(con, "SELECT id,ts,event_type,user_name,title FROM events "
                             "WHERE host_name=? AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 50",
                        (host[:120], start, end))
    for row in rows:
        activity_uid = "PHASE20-ACT-" + hashlib.sha256(
            (uid + "events" + str(row["id"])).encode()).hexdigest()[:12].upper()
        cur = con.execute("INSERT OR IGNORE INTO p20_activity(activity_uid,message_uid,user_id,"
                          "username,source_table,source_id,event_type,ts,detail,created_at) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?)",
                          (activity_uid, uid, next((l["user_id"] for l in links
                                                    if l["username"] == row["user_name"]), None),
                           redact(row["user_name"], 120), "events", str(row["id"]),
                           redact(row["event_type"], 80), redact(row["ts"], 40),
                           redact(row["title"], 300), db.now()))
        created += cur.rowcount > 0
    for link in links:
        if not link["user_id"]:
            continue
        candidates = [
            ("login_history", "SELECT id,ts,result AS activity FROM login_history "
                              "WHERE user_id=? AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 50"),
            ("auth_events", "SELECT id,ts,event_type AS activity FROM auth_events "
                            "WHERE user_id=? AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 50"),
        ]
        for table, sql in candidates:
            for row in db.rows(con, sql, (link["user_id"], start, end)):
                activity_uid = "PHASE20-ACT-" + hashlib.sha256(
                    (uid + table + str(row["id"])).encode()).hexdigest()[:12].upper()
                cur = con.execute("INSERT OR IGNORE INTO p20_activity(activity_uid,message_uid,user_id,"
                                  "username,source_table,source_id,event_type,ts,detail,created_at) "
                                  "VALUES(?,?,?,?,?,?,?,?,?,?)",
                                  (activity_uid, uid, link["user_id"], link["username"], table,
                                   str(row["id"]), redact(row["activity"], 80),
                                   redact(row["ts"], 40), "lokale Anmelde-/Auth-Daten", db.now()))
                created += cur.rowcount > 0
    return created


def _normalized_subject(subject: str) -> str:
    text = re.sub(r"[^a-z0-9 ]+", " ", str(subject or "").lower())
    text = re.sub(r"\b\d+\b", " ", text)
    return " ".join(text.split())[:120]


def update_campaigns(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    groups: dict[str, dict] = {}
    for message in db.rows(con, "SELECT message_uid,subject,sender_domain,received_at FROM p20_messages "
                                "ORDER BY received_at"):
        urls = [r["host"] for r in db.rows(con, "SELECT host FROM p20_urls WHERE message_uid=? "
                                                "AND host!='' ORDER BY id LIMIT 3",
                                           (message["message_uid"],))]
        key = (message["sender_domain"] or "unbekannt") + "|" + \
              ("url:" + urls[0] if urls else "subject:" + _normalized_subject(message["subject"]))
        groups.setdefault(key, {"uids": [], "domain": message["sender_domain"],
                                "subject": _normalized_subject(message["subject"]),
                                "host": urls[0] if urls else "", "ts": []})
        groups[key]["uids"].append(message["message_uid"])
        groups[key]["ts"].append(message["received_at"])
    con.execute("DELETE FROM p20_campaign_messages")
    con.execute("UPDATE p20_messages SET campaign_uid=''")
    created = 0
    for key, group in groups.items():
        if len(group["uids"]) < 2:
            continue
        campaign_uid = "PHASE20-CAMP-" + hashlib.sha256(key.encode()).hexdigest()[:12].upper()
        name = (group["subject"] or group["host"] or group["domain"] or "unbekannt")[:120]
        first, last = min(group["ts"]), max(group["ts"])
        con.execute("INSERT OR IGNORE INTO p20_campaigns(campaign_uid,name,subject_pattern,"
                    "sender_domain,url_host,status,message_count,first_seen,last_seen,confidence,"
                    "owner,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (campaign_uid, name, group["subject"], group["domain"], group["host"],
                     "open", len(group["uids"]), first, last, "medium", "unbekannt", db.now(), db.now()))
        created += con.execute("SELECT changes()").fetchone()[0] > 0
        con.execute("UPDATE p20_campaigns SET message_count=?,first_seen=?,last_seen=?,updated_at=? "
                    "WHERE campaign_uid=?", (len(group["uids"]), first, last, db.now(), campaign_uid))
        for uid in group["uids"]:
            con.execute("INSERT OR IGNORE INTO p20_campaign_messages(campaign_uid,message_uid,created_at) "
                        "VALUES(?,?,?)", (campaign_uid, uid, db.now()))
            con.execute("UPDATE p20_messages SET campaign_uid=? WHERE message_uid=?", (campaign_uid, uid))
            _finding(con, uid, campaign_uid,
                     {"category": "campaign_correlation", "severity": "medium",
                      "title": "Mehrere Nachrichten mit gemeinsamem Muster",
                      "evidence": f"campaign_uid={campaign_uid}, messages={len(group['uids'])}"},
                     reason, actor, client_ip, actor_id)
    audit_change(con, actor, client_ip, "email_campaigns_refreshed", "p20_campaigns", "all",
                 {}, {"campaigns_created": created, "groups": len(groups)}, reason,
                 actor_id=actor_id, object_uid="campaigns")
    return {"campaigns": created, "groups": len(groups)}


def _insert_event(con, message: dict, analysis: dict) -> int:
    if analysis["risk_level"] not in ("high", "critical"):
        return 0
    event = dict(analysis["event"])
    event_uid = "PHASE20-EVT-" + hashlib.sha256(message["message_uid"].encode()).hexdigest()[:12].upper()
    if db.one(con, "SELECT id FROM events WHERE event_uid=?", (event_uid,)):
        return int(db.one(con, "SELECT id FROM events WHERE event_uid=?", (event_uid,))["id"])
    normalized = json.dumps({"message_uid": message["message_uid"],
                             "factors": analysis["factors"], "risk_score": analysis["risk_score"]},
                            ensure_ascii=False)
    cur = con.execute(
        "INSERT INTO events(event_uid,ts,received_at,source,source_type,target,src_ip,dst_ip,dst_port,"
        "event_type,severity,title,description,raw,status,mitre,asset_id,is_demo,normalized_json,"
        "user_name,host_name,source_id,ingest_endpoint_id,collector_id,latency_ms,enrichment_status) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (event_uid, event["ts"], db.now(), event["source"], event["source_type"], event["target"],
         event["src_ip"], event["dst_ip"], "", event["event_type"], event["severity"],
         event["title"][:200], event["description"][:1000], event["raw"][:4000], "new",
         event["mitre"], "", 0, normalized[:4000], event["user_name"], event["host_name"],
         event["source_id"], "", "", 0, "enriched"))
    event_id = int(cur.lastrowid)
    row = db.one(con, "SELECT * FROM events WHERE id=?", (event_id,))
    alert_ids, incident_id = detection.evaluate_event(con, row)
    try:
        from . import soar
        soar.evaluate(con, row, [], incident_id)
    except Exception as exc:  # SOAR darf die lokale Analyse nicht blockieren
        db.audit(con, "system", "email_soar_failed", "p20_messages", message["message_uid"],
                 str(exc)[:200], severity="warning")
    db.audit(con, "system", "email_event_created", "events", event_uid,
             f"alerts={alert_ids}, incident={incident_id}", severity="warning")
    return event_id


def ingest_message(con, source: str, source_ref: str, raw_eml: str, subject: str, sender: str,
                   recipients: list[str], body_text: str, body_html: str, headers: dict,
                   reason: str, actor, client_ip, actor_id=None) -> dict:
    if not str(reason or "").strip():
        raise ValueError("Begründung ist erforderlich")
    src = _clean(source, 60) or "manual"
    ref = _clean(source_ref, 120)
    cfg = _settings(con)
    if str(raw_eml or "").strip():
        message = parse_message(raw_eml, src, ref, cfg)
    else:
        if not any((str(subject or "").strip(), str(sender or "").strip(),
                    str(body_text or "").strip(), str(body_html or "").strip())):
            raise ValueError("raw_eml oder strukturierte Nachrichtendaten sind erforderlich")
        message = parse_structured({"subject": subject, "sender": sender, "recipients": recipients,
                                    "body_text": body_text, "body_html": body_html, "headers": headers},
                                   src, ref, cfg)
    existing = db.one(con, "SELECT message_uid FROM p20_messages WHERE source=? AND body_hash=?",
                      (src, message["body_hash"]))
    if existing:
        raise ValueError("Nachricht ist bereits aufgenommen")
    message_uid = "PHASE20-MSG-" + hashlib.sha256(
        (src + message["body_hash"]).encode()).hexdigest()[:16].upper()
    message["message_uid"] = message_uid
    analysis = analyze(con, message)
    observed = []
    for url in analysis["urls"]:
        if url.get("host"):
            observed.append({"type": "domain", "value": url["host"], "confidence": 60})
    if message.get("sender_domain"):
        observed.append({"type": "domain", "value": message["sender_domain"], "confidence": 50})
    for item in message.get("attachments", []):
        if item.get("sha256"):
            observed.append({"type": "hash", "value": item["sha256"], "confidence": 80})
    message["observed_iocs"] = observed
    event_id = _insert_event(con, message, analysis)
    con.execute(
        "INSERT INTO p20_messages(message_uid,source,source_ref,received_at,subject,sender,"
        "sender_domain,reply_to,message_id,recipients,headers,body_text,body_hash,size_bytes,"
        "classification,risk_score,risk_level,verdict,status,campaign_uid,event_id,created_by,"
        "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (message_uid, src, ref, message["received_at"], message["subject"][:500],
         message["sender"][:250], message["sender_domain"][:250], message["reply_to"][:250],
         message["message_id"][:250], json.dumps(message["recipients"][:50], ensure_ascii=False),
         json.dumps(message["headers"], ensure_ascii=False), message["body_text"],
         message["body_hash"], message["size_bytes"], analysis["classification"],
         analysis["risk_score"], analysis["risk_level"], analysis["classification"], "new", "",
         event_id or None, str(actor)[:120], db.now(), db.now()))
    _write_message_rows(con, message, analysis)
    _recipient_rows(con, message)
    _correlate_identities(con, message)
    _correlate_activity(con, message)
    for flag in analysis["flags"]:
        _finding(con, message_uid, "", flag, reason, actor, client_ip, actor_id)
    update_campaigns(con, reason, actor, client_ip, actor_id)
    audit_change(con, actor, client_ip, "email_message_ingested", "p20_messages", message_uid,
                 {}, {"classification": analysis["classification"], "risk_level": analysis["risk_level"],
                      "event_id": event_id}, reason, actor_id=actor_id, object_uid=message_uid,
                 severity="warning" if analysis["risk_level"] in ("high", "critical") else "info")
    return message_detail(con, message_uid)


def refresh(con, reason: str, actor, client_ip, actor_id=None) -> dict:
    limit = _int_setting(con, "email.review.max_items", config.EMAIL_MAX_REVIEW_ITEMS)
    messages = db.rows(con, "SELECT * FROM p20_messages ORDER BY id DESC LIMIT ?", (limit,))
    findings = 0
    for row in messages:
        message = dict(row)
        message["attachments"] = db.rows(con, "SELECT * FROM p20_attachments WHERE message_uid=?",
                                         (row["message_uid"],))
        message["html_urls"] = [r["url"] for r in db.rows(
            con, "SELECT url FROM p20_urls WHERE message_uid=?", (row["message_uid"],))]
        message["injections"] = db.rows(con, "SELECT pattern,snippet FROM p20_injection_events "
                                             "WHERE message_uid=?", (row["message_uid"],))
        analysis = analyze(con, message)
        con.execute("UPDATE p20_messages SET classification=?,risk_score=?,risk_level=?,verdict=?,"
                    "updated_at=? WHERE message_uid=?",
                    (analysis["classification"], analysis["risk_score"], analysis["risk_level"],
                     analysis["classification"], db.now(), row["message_uid"]))
        _write_message_rows(con, message, analysis)
        _recipient_rows(con, message)
        _correlate_identities(con, message)
        _correlate_activity(con, message)
        for flag in analysis["flags"]:
            findings += _finding(con, row["message_uid"], row.get("campaign_uid", ""), flag,
                                 reason, actor, client_ip, actor_id)
    campaign = update_campaigns(con, reason, actor, client_ip, actor_id)
    audit_change(con, actor, client_ip, "email_analysis_refreshed", "p20_messages", "all",
                 {}, {"messages": len(messages), "findings_created": findings,
                      "campaigns_created": campaign["campaigns"]}, reason,
                 actor_id=actor_id, object_uid="refresh")
    return {"messages": len(messages), "findings_created": findings, **campaign}


def overview(con) -> dict:
    total = db.one(con, "SELECT COUNT(*) n FROM p20_messages")["n"]
    high = db.one(con, "SELECT COUNT(*) n FROM p20_messages WHERE risk_level IN ('high','critical')")["n"]
    return {
        "messages": total,
        "high_risk": high,
        "open_findings": db.one(con, "SELECT COUNT(*) n FROM p20_findings WHERE status IN "
                                     "('open','acknowledged','in_progress')")["n"],
        "campaigns": db.one(con, "SELECT COUNT(*) n FROM p20_campaigns WHERE status='open'")["n"],
        "urls": db.one(con, "SELECT COUNT(*) n FROM p20_urls")["n"],
        "private_urls": db.one(con, "SELECT COUNT(*) n FROM p20_urls WHERE is_private=1")["n"],
        "attachments": db.one(con, "SELECT COUNT(*) n FROM p20_attachments")["n"],
        "suspicious_attachments": db.one(con, "SELECT COUNT(*) n FROM p20_attachments "
                                              "WHERE flags LIKE '%suspicious%'")["n"],
        "identity_links": db.one(con, "SELECT COUNT(*) n FROM p20_identity_links")["n"],
        "activities": db.one(con, "SELECT COUNT(*) n FROM p20_activity")["n"],
        "ioc_matches": db.one(con, "SELECT COUNT(*) n FROM p20_threat_matches")["n"],
        "injections": db.one(con, "SELECT COUNT(*) n FROM p20_injection_events")["n"],
        "events": db.one(con, "SELECT COUNT(*) n FROM events WHERE source='PHASE20-EMAIL'")["n"],
        "alerts": db.one(con, "SELECT COUNT(*) n FROM alerts WHERE rule_id='p20-phishing-high'")["n"],
        "responses": db.one(con, "SELECT COUNT(*) n FROM p20_response_actions")["n"],
        "url_fetch_enabled": bool(config.EMAIL_URL_FETCH_ENABLED),
        "generated_at": db.now(),
    }


def messages(con, status: str = "", q: str = "", min_risk: int = 0,
             limit: int = 100, offset: int = 0) -> dict:
    clauses, args = [], []
    if status:
        clauses.append("status=?"); args.append(status[:40])
    if q:
        like = "%" + q[:200] + "%"
        clauses.append("(subject LIKE ? OR sender LIKE ? OR sender_domain LIKE ? OR body_text LIKE ?)")
        args += [like, like, like, like]
    if min_risk:
        clauses.append("risk_score>=?"); args.append(min_risk)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    items = db.rows(con, "SELECT * FROM p20_messages" + where +
                    " ORDER BY received_at DESC,id DESC LIMIT 2000", tuple(args))
    return {"items": items[offset:offset + limit], "total": len(items), "limit": limit, "offset": offset}


def message_detail(con, message_uid: str) -> dict:
    row = db.one(con, "SELECT * FROM p20_messages WHERE message_uid=?", (message_uid[:120],))
    if not row:
        raise LookupError("E-Mail-Nachricht nicht gefunden")
    item = dict(row)
    item["headers"] = _json(row["headers"], {})
    item["recipients"] = _json(row["recipients"], [])
    item["headers_list"] = db.rows(con, "SELECT * FROM p20_headers WHERE message_uid=? ORDER BY id",
                                   (message_uid,))
    item["attachments"] = db.rows(con, "SELECT * FROM p20_attachments WHERE message_uid=? ORDER BY id",
                                  (message_uid,))
    item["urls"] = db.rows(con, "SELECT * FROM p20_urls WHERE message_uid=? ORDER BY id", (message_uid,))
    item["findings"] = db.rows(con, "SELECT * FROM p20_findings WHERE message_uid=? ORDER BY id DESC",
                               (message_uid,))
    item["identity_links"] = db.rows(con, "SELECT * FROM p20_identity_links WHERE message_uid=? ORDER BY id",
                                     (message_uid,))
    item["activity"] = db.rows(con, "SELECT * FROM p20_activity WHERE message_uid=? ORDER BY ts DESC",
                               (message_uid,))
    item["ioc_matches"] = db.rows(con, "SELECT * FROM p20_threat_matches WHERE message_uid=? ORDER BY id",
                                  (message_uid,))
    item["injections"] = db.rows(con, "SELECT * FROM p20_injection_events WHERE message_uid=? ORDER BY id",
                                 (message_uid,))
    item["responses"] = db.rows(con, "SELECT * FROM p20_response_actions WHERE message_uid=? ORDER BY id DESC",
                                (message_uid,))
    item["event"] = db.one(con, "SELECT id,event_uid,ts,event_type,severity,title FROM events WHERE id=?",
                           (row["event_id"],)) if row["event_id"] else None
    item["alerts"] = db.rows(con, "SELECT alert_uid,ts,severity,status,title FROM alerts "
                                  "WHERE event_id=? ORDER BY id DESC", (row["event_id"],)) \
        if row["event_id"] else []
    return item


def _simple_list(con, table: str, limit: int, where: str = "", args=()) -> dict:
    allowed = {"p20_headers", "p20_attachments", "p20_urls", "p20_senders", "p20_recipients",
               "p20_identity_links", "p20_activity", "p20_findings", "p20_campaigns",
               "p20_iocs", "p20_threat_matches", "p20_injection_events", "p20_response_actions",
               "p20_audit_events"}
    if table not in allowed:
        raise ValueError("unbekannte Liste")
    return {"items": db.rows(con, f"SELECT * FROM {table}" + where + " ORDER BY id DESC LIMIT ?",
                             (*args, limit))}


def headers(con, limit: int = 200) -> dict:
    return _simple_list(con, "p20_headers", limit, " WHERE suspicious=1")


def bodies(con, limit: int = 100) -> dict:
    rows = db.rows(con, "SELECT message_uid,subject,sender,body_text,body_hash,risk_level,"
                        "classification FROM p20_messages ORDER BY id DESC LIMIT ?", (limit,))
    return {"items": rows, "note": "HTML wird vor der Speicherung zu Text reduziert; aktive Inhalte werden verworfen"}


def senders(con, limit: int = 200) -> dict:
    return _simple_list(con, "p20_senders", limit)


def recipients(con, limit: int = 200) -> dict:
    return _simple_list(con, "p20_recipients", limit)


def identities(con, limit: int = 200) -> dict:
    items = db.rows(con, "SELECT l.*,i.risk_score FROM p20_identity_links l "
                         "LEFT JOIN p19_identities i ON i.user_id=l.user_id "
                         "ORDER BY l.id DESC LIMIT ?", (limit,))
    return {"items": items}


def attachments(con, limit: int = 200) -> dict:
    return _simple_list(con, "p20_attachments", limit)


def hashes(con, limit: int = 200) -> dict:
    return {"items": db.rows(con, "SELECT attachment_uid,message_uid,filename,sha256,size_bytes,"
                                  "flags FROM p20_attachments ORDER BY id DESC LIMIT ?", (limit,)),
            "note": "SHA-256 über unveränderte Anhangsbytes; keine Dateien auf Platte und keine Ausführung"}


def urls(con, limit: int = 200) -> dict:
    return _simple_list(con, "p20_urls", limit)


def url_risk(con, limit: int = 200) -> dict:
    return {"items": db.rows(con, "SELECT * FROM p20_urls WHERE is_private=1 OR risk_flags!='[]' "
                                  "ORDER BY risk_score DESC,id DESC LIMIT ?", (limit,)),
            "note": "URLs werden nie abgerufen; private Ziele und verdächtige Schemata werden nur markiert"}


def findings(con, status: str = "", severity: str = "", limit: int = 200) -> dict:
    clauses, args = [], []
    if status:
        clauses.append("status=?"); args.append(status[:40])
    if severity:
        clauses.append("severity=?"); args.append(severity[:20])
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    return _simple_list(con, "p20_findings", limit, where, tuple(args))


def resolve_finding(con, finding_uid: str, status: str, reason: str,
                    actor, client_ip, actor_id=None) -> dict:
    if status not in ("acknowledged", "in_progress", "closed", "false_positive"):
        raise ValueError("ungültiger Finding-Status")
    row = db.one(con, "SELECT * FROM p20_findings WHERE finding_uid=?", (finding_uid[:120],))
    if not row:
        raise LookupError("Finding nicht gefunden")
    if row["status"] == status:
        raise ValueError("Finding hat diesen Status bereits")
    con.execute("UPDATE p20_findings SET status=?,owner=?,updated_at=? WHERE id=?",
                (status, str(actor)[:120], db.now(), row["id"]))
    audit_change(con, actor, client_ip, "email_finding_updated", "p20_findings", finding_uid,
                 {"status": row["status"]}, {"status": status}, reason, actor_id=actor_id,
                 object_uid=finding_uid)
    return {"finding_uid": finding_uid, "status": status}


def campaigns(con, limit: int = 200) -> dict:
    return _simple_list(con, "p20_campaigns", limit)


def campaign_messages(con, campaign_uid: str, limit: int = 200) -> dict:
    return {"items": db.rows(con, "SELECT m.message_uid,m.subject,m.sender_domain,m.risk_level,"
                                  "m.received_at,m.classification FROM p20_campaign_messages cm "
                                  "JOIN p20_messages m ON m.message_uid=cm.message_uid "
                                  "WHERE cm.campaign_uid=? ORDER BY m.received_at DESC LIMIT ?",
                             (campaign_uid[:120], limit))}


def set_campaign_status(con, campaign_uid: str, status: str, reason: str,
                        actor, client_ip, actor_id=None) -> dict:
    if status not in ("open", "in_progress", "closed", "false_positive"):
        raise ValueError("ungültiger Kampagnenstatus")
    row = db.one(con, "SELECT * FROM p20_campaigns WHERE campaign_uid=?", (campaign_uid[:120],))
    if not row:
        raise LookupError("Kampagne nicht gefunden")
    con.execute("UPDATE p20_campaigns SET status=?,owner=?,updated_at=? WHERE id=?",
                (status, str(actor)[:120], db.now(), row["id"]))
    audit_change(con, actor, client_ip, "email_campaign_updated", "p20_campaigns", campaign_uid,
                 {"status": row["status"]}, {"status": status}, reason, actor_id=actor_id,
                 object_uid=campaign_uid)
    return {"campaign_uid": campaign_uid, "status": status}


def activity(con, limit: int = 200) -> dict:
    return _simple_list(con, "p20_activity", limit)


def events(con, limit: int = 200) -> dict:
    return {"items": db.rows(con, "SELECT e.id,e.event_uid,e.ts,e.severity,e.title,e.status,"
                                  "e.user_name,e.host_name,e.source_id,m.message_uid FROM events e "
                                  "LEFT JOIN p20_messages m ON m.event_id=e.id "
                                  "WHERE e.source='PHASE20-EMAIL' ORDER BY e.id DESC LIMIT ?", (limit,)),
            "detections": db.rows(con, "SELECT * FROM rule_executions WHERE rule_id='p20-phishing-high' "
                                       "ORDER BY id DESC LIMIT ?", (limit,))}


def ioc_matches(con, limit: int = 200) -> dict:
    return {"items": _simple_list(con, "p20_threat_matches", limit)["items"],
            "observed": _simple_list(con, "p20_iocs", limit)["items"]}


def threat_intel(con, limit: int = 200) -> dict:
    return {"feeds": db.rows(con, "SELECT id,name,type,status,last_sync,count,error "
                                  "FROM threat_feeds ORDER BY name LIMIT ?", (limit,)),
            "iocs": db.rows(con, "SELECT type,value,severity,confidence,active,source FROM iocs "
                                 "WHERE active=1 ORDER BY id DESC LIMIT ?", (limit,)),
            "note": "Nur lokal gespeicherte Threat-Intelligence; P20 führt keine externen Abfragen aus"}


def detection_view(con, limit: int = 200) -> dict:
    """Zeigt nur die bestehende P4-Regel und ihre echten Ausführungen."""
    return {"rules": db.rows(con, "SELECT id,name,enabled,conditions,severity,action,hit_count "
                                  "FROM detection_rules WHERE id='p20-phishing-high' LIMIT 10"),
            "executions": db.rows(con, "SELECT * FROM rule_executions WHERE rule_id='p20-phishing-high' "
                                       "ORDER BY id DESC LIMIT ?", (limit,)),
            "alerts": db.rows(con, "SELECT alert_uid,ts,severity,status,title,reason FROM alerts "
                                   "WHERE rule_id='p20-phishing-high' ORDER BY id DESC LIMIT ?", (limit,)),
            "soar": db.rows(con, "SELECT s.id,s.ts,s.action,s.target,s.status,s.detail FROM soar_executions s "
                                 "JOIN events e ON e.id=s.event_id WHERE e.source='PHASE20-EMAIL' "
                                 "ORDER BY s.id DESC LIMIT ?", (limit,))}


RESPONSE_KINDS = {"quarantine_request", "sender_block_request", "url_block_request", "awareness_followup"}


def create_response(con, message_uid: str, kind: str, target: str, dry_run: bool,
                    reason: str, actor, client_ip, actor_id=None) -> dict:
    if kind not in RESPONSE_KINDS:
        raise ValueError("unbekannte Response-Aktion")
    message = db.one(con, "SELECT message_uid,subject,sender FROM p20_messages WHERE message_uid=?",
                     (message_uid[:120],))
    if not message:
        raise LookupError("Nachricht nicht gefunden")
    detail = ["Es wird keine Änderung an einem Postfach, Firewall oder externen System ausgeführt."]
    if kind == "sender_block_request":
        key = (target or message["sender"]).lower()
        con.execute("UPDATE p20_senders SET reputation='block_candidate',updated_at=? "
                    "WHERE lower(sender_key)=lower(?) OR lower(sender)=lower(?)",
                    (db.now(), key, key))
        detail.append("Lokaler Absenderstatus auf block_candidate gesetzt.")
    elif kind == "url_block_request":
        host = _clean(target, 250).lower()
        for row in db.rows(con, "SELECT id,risk_flags FROM p20_urls WHERE message_uid=? AND host=?",
                           (message["message_uid"], host)):
            flags = _json(row["risk_flags"], [])
            if "block_requested" not in flags:
                flags.append("block_requested")
            con.execute("UPDATE p20_urls SET risk_flags=?,risk_score=min(100,risk_score+10) WHERE id=?",
                        (json.dumps(flags, ensure_ascii=False), row["id"]))
        detail.append("Lokale URL-Markierung block_requested; keine DNS-/Netzwerkänderung.")
    elif kind == "quarantine_request":
        detail.append("Quarantäne bleibt manuelle Maßnahme eines berechtigten Mailadministrators.")
    else:
        detail.append("Awareness-Follow-up nur als lokale Empfehlung dokumentiert.")
    action_uid = "PHASE20-RESP-" + uuid.uuid4().hex[:12].upper()
    status = "dry_run" if dry_run else "manual_required"
    con.execute("INSERT INTO p20_response_actions(action_uid,message_uid,kind,target,dry_run,status,"
                "requested_by,reason,detail,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (action_uid, message["message_uid"], kind, redact(target, 250), int(bool(dry_run)),
                 status, str(actor)[:120], redact(reason), " ".join(detail), db.now(), db.now()))
    audit_change(con, actor, client_ip, "email_response_created", "p20_response_actions", action_uid,
                 {}, {"kind": kind, "dry_run": bool(dry_run), "status": status}, reason,
                 actor_id=actor_id, object_uid=action_uid, severity="warning")
    return {"action_uid": action_uid, "status": status, "detail": " ".join(detail)}


def approve_response(con, action_uid: str, reason: str, actor, client_ip, actor_id=None) -> dict:
    row = db.one(con, "SELECT * FROM p20_response_actions WHERE action_uid=?", (action_uid[:120],))
    if not row:
        raise LookupError("Response-Aktion nicht gefunden")
    if row["status"] in ("approved_manual", "denied"):
        raise ValueError("Response-Aktion ist bereits entschieden")
    con.execute("UPDATE p20_response_actions SET status='approved_manual',approved_by=?,updated_at=? "
                "WHERE id=?", (str(actor)[:120], db.now(), row["id"]))
    audit_change(con, actor, client_ip, "email_response_approved", "p20_response_actions", action_uid,
                 {"status": row["status"]}, {"status": "approved_manual", "approved_by": str(actor)},
                 reason, actor_id=actor_id, object_uid=action_uid, severity="warning")
    return {"action_uid": action_uid, "status": "approved_manual",
            "note": "Freigabe dokumentiert; Umsetzung erfolgt manuell außerhalb des SOC"}


def response_actions(con, limit: int = 200) -> dict:
    return _simple_list(con, "p20_response_actions", limit)


def injections(con, limit: int = 200) -> dict:
    return _simple_list(con, "p20_injection_events", limit)


def report(con, message_uid: str, format: str, reason: str = "", actor=None, client_ip="",
           actor_id=None) -> dict:
    data = message_detail(con, message_uid)
    if format == "json":
        content = json.dumps(data, ensure_ascii=False, indent=2, default=str)
        filename = "PHASE20-" + message_uid[-12:] + ".json"
    elif format == "csv":
        lines = ["message_uid;subject;sender;category;severity;status;evidence"]
        for finding in data["findings"]:
            lines.append(";".join(str(finding.get(k, "")).replace(";", ",").replace("\n", " ")
                                  for k in ("message_uid", "subject", "sender", "category",
                                            "severity", "status", "evidence")))
        if len(lines) == 1:
            lines.append(f"{data['message_uid']};{data['subject']};{data['sender']};;;;")
        content = "\n".join(lines[:config.EMAIL_MAX_REPORT_ROWS])
        filename = "PHASE20-" + message_uid[-12:] + ".csv"
    else:
        raise ValueError("Format muss json oder csv sein")
    audit_change(con, actor or "system", client_ip, "email_report_created", "p20_messages",
                 message_uid, {}, {"format": format, "rows": len(content.splitlines())}, reason,
                 actor_id=actor_id, object_uid=message_uid)
    return {"content": content, "filename": filename}


def audit_events(con, limit: int = 200) -> dict:
    return _simple_list(con, "p20_audit_events", limit)


def _settings_dummy() -> dict:
    return {}  # nur für parse_message ohne Datenbankkontext
