"""Tests für Normalisierung, Passwort-Hashing, MFA und RBAC."""
from __future__ import annotations

from soc import normalization, security


def test_json_normalization_extracts_ip_severity_and_mitre():
    payload = ('{"message":"Failed password for invalid user admin from 203.0.113.9",'
               '"severity":"critical","src_ip":"203.0.113.9","mitre":"T1110"}')
    event = normalization.normalize(payload, "test-agent", "json")
    assert event["event_type"] == "auth_failed"
    assert event["severity"] == "critical"
    assert event["src_ip"] == "203.0.113.9"
    assert event["mitre"] == "T1110"
    assert event["source"] == "test-agent"


def test_cef_leef_and_syslog_formats():
    cef = normalization.normalize(
        "CEF:0|Vendor|Product|1.0|SIG|Malware detected|10|src=198.51.100.7 dst=192.0.2.8",
        "cef-agent")
    assert cef["format"] if "format" in cef else cef["source_type"] == "cef"
    assert cef["severity"] == "critical"
    assert cef["src_ip"] == "198.51.100.7"

    leef = normalization.normalize(
        "LEEF:2.0|Vendor|Product|1.0|SCAN\tsrc=203.0.113.5\tdst_port=22",
        "leef-agent")
    assert leef["event_type"] == "network_scan" or "scan" in leef["title"].lower()

    syslog = normalization.normalize(
        "<34>Nov 28 10:12:11 firewall kernel: Firewall blocked 192.0.2.44", "syslog")
    assert syslog["source_type"] == "syslog"
    assert syslog["src_ip"] == "192.0.2.44"


def test_password_hashing_and_totp():
    salt, digest = security.hash_password("CorrectHorseBatteryStaple")
    assert security.verify_password("CorrectHorseBatteryStaple", salt, digest)
    assert not security.verify_password("wrong-password", salt, digest)
    secret = security.new_totp_secret()
    import time
    import hmac
    import hashlib
    import struct
    import base64
    counter = int(time.time()) // 30
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    pos = mac[-1] & 0x0F
    code = f"{(struct.unpack('>I', mac[pos:pos + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"
    assert security.verify_totp(secret, code)


def test_role_permissions_are_separated():
    assert security.has_permission("admin", "admin.config")
    assert not security.has_permission("read_only", "admin.config")
    assert not security.has_permission("analyst_l1", "soar.approve")
    assert security.has_permission("analyst_l3", "soar.approve")
    assert security.has_permission("auditor", "audit.read")
    assert not security.has_permission("auditor", "alerts.manage")
