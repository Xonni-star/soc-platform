"""P33 - Tests für SQLite-Backup-/Restore-System.

Alle Tests laufen isoliert mit SOC_DATA_DIR=tmp_path. Keine app/db.init_db,
keine Produktionsdatenbank, keine Secrets im Quellcode.
"""
from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest

from cryptography.fernet import Fernet


def _make_db(path: Path, *, schema_version: int = 33, rows: int = 3) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path))
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("CREATE TABLE schema_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        con.execute("INSERT INTO schema_meta(key,value) VALUES('version',?)", (str(schema_version),))
        con.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT NOT NULL, qty INTEGER NOT NULL)")
        for i in range(rows):
            con.execute("INSERT INTO items(name,qty) VALUES(?,?)", (f"item-{i}", i + 1))
        con.commit()
    finally:
        con.close()
    return path


def _read_items(db_path: Path) -> list[tuple]:
    con = sqlite3.connect(str(db_path))
    try:
        return con.execute("SELECT id,name,qty FROM items ORDER BY id").fetchall()
    finally:
        con.close()


def _set_env(monkeypatch, tmp_path: Path, *, key: str | None = None):
    monkeypatch.setenv("SOC_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SOC_BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("SOC_BACKUP_AUDIT_LOG", str(tmp_path / "backups" / "audit.jsonl"))
    monkeypatch.setenv("SOC_BACKUP_ENABLED", "1")
    monkeypatch.setenv("SOC_BACKUP_RETENTION_DAYS", "30")
    monkeypatch.setenv("SOC_BACKUP_ENCRYPTION", "1")
    monkeypatch.setenv("SOC_BACKUP_OFFSITE_DIR", "")
    monkeypatch.setenv("SOC_BACKUP_RESTORE_PRODUCTION_ENABLED", "0")
    monkeypatch.delenv("SOC_BACKUP_RESTORE_APPROVAL_TOKEN", raising=False)
    if key is None:
        monkeypatch.delenv("SOC_FERNET_KEY", raising=False)
    else:
        monkeypatch.setenv("SOC_FERNET_KEY", key)
    # Prevent config.fernet_key() from reading/creating real files unexpectedly
    monkeypatch.setenv("SOC_FERNET_KEY_PATH", str(tmp_path / "fernet.key"))


def _load_backup_module():
    # Import after env is set; module reads env at call time.
    import importlib
    import soc.backup as backup
    return importlib.reload(backup)


def test_create_backup_manifest_and_restore_content(tmp_path, monkeypatch):
    key = Fernet.generate_key().decode()
    _set_env(monkeypatch, tmp_path, key=key)
    backup = _load_backup_module()

    db_path = _make_db(tmp_path / "soc.sqlite3", schema_version=33, rows=4)
    original = _read_items(db_path)

    manifest = backup.create_backup(db_path, reason="unit-test")

    assert manifest["status"] == "valid"
    assert manifest["valid"] is True
    assert manifest["encryption"] == "fernet"
    assert manifest["schema_version"] == 33
    assert manifest["table_count"] >= 2
    assert manifest["integrity_check"] is True
    assert manifest["foreign_key_check"] is True
    assert manifest["plaintext_sha256"]
    assert manifest["stored_sha256"]
    assert manifest["size"] > 0
    assert manifest["offsite_copy"]["status"] == "disabled"
    assert "backup_id" in manifest

    backup_file = Path(tmp_path / "backups" / manifest["file"])
    assert backup_file.exists()
    assert oct(backup_file.stat().st_mode & 0o777) == "0o600"
    manifest_file = Path(tmp_path / "backups" / f"{manifest['backup_id']}.manifest.json")
    assert manifest_file.exists()
    saved = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert saved["db_path"] == "soc.sqlite3"
    assert saved["encryption"] == "fernet"

    # Verify decryption/content by restoring to isolated dir
    target = tmp_path / "restore"
    result = backup.restore_backup(manifest["backup_id"], target_dir=target, production=False)
    assert result["status"] == "restored"
    assert result["production"] is False
    restored_db = Path(result["target"])
    assert restored_db.exists()
    assert _read_items(restored_db) == original
    app_test = result["application_test"]
    assert app_test["ok"] is True
    assert app_test["integrity_check"] == ["ok"]
    assert app_test["foreign_key_violations"] == 0
    assert str(app_test["schema_meta_version"]) == "33"


def test_unencrypted_backup_when_key_missing(tmp_path, monkeypatch):
    _set_env(monkeypatch, tmp_path, key=None)
    # ensure no fernet key file exists and config cannot find/create one
    monkeypatch.delenv("SOC_FERNET_KEY", raising=False)
    (tmp_path / "fernet.key").unlink(missing_ok=True)
    import soc.config as soc_config
    monkeypatch.setattr(soc_config, "fernet_key", lambda: (_ for _ in ()).throw(RuntimeError("no key")))
    backup = _load_backup_module()

    db_path = _make_db(tmp_path / "soc.sqlite3")
    manifest = backup.create_backup(db_path, reason="no-key")

    assert manifest["status"] == "valid"
    assert manifest["encryption"] == "none"
    assert manifest["file"].endswith(".sqlite3")
    # File should be a readable sqlite db, not fernet token
    backup_file = Path(tmp_path / "backups" / manifest["file"])
    con = sqlite3.connect(str(backup_file))
    try:
        assert con.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 3
    finally:
        con.close()


def test_verify_detects_tampering(tmp_path, monkeypatch):
    key = Fernet.generate_key().decode()
    _set_env(monkeypatch, tmp_path, key=key)
    backup = _load_backup_module()
    db_path = _make_db(tmp_path / "soc.sqlite3")
    manifest = backup.create_backup(db_path, reason="tamper")
    assert manifest["status"] == "valid"

    backup_file = Path(tmp_path / "backups" / manifest["file"])
    data = bytearray(backup_file.read_bytes())
    data[-10] ^= 0x01
    backup_file.write_bytes(bytes(data))

    result = backup.verify_backup(manifest["backup_id"])
    assert result["status"] == "invalid"
    assert result["stored_sha_ok"] is False or "error" in result


def test_restore_refuses_schema_mismatch(tmp_path, monkeypatch):
    key = Fernet.generate_key().decode()
    _set_env(monkeypatch, tmp_path, key=key)
    backup = _load_backup_module()
    db_path = _make_db(tmp_path / "soc.sqlite3", schema_version=33)
    manifest = backup.create_backup(db_path, reason="schema")
    assert manifest["status"] == "valid"

    # Tamper manifest schema_version to force mismatch
    manifest_path = Path(tmp_path / "backups" / f"{manifest['backup_id']}.manifest.json")
    saved = json.loads(manifest_path.read_text(encoding="utf-8"))
    saved["schema_version"] = 999
    manifest_path.write_text(json.dumps(saved), encoding="utf-8")

    target = tmp_path / "restore"
    result = backup.restore_backup(manifest["backup_id"], target_dir=target, production=False)
    assert result["status"] == "refused"
    assert "schema" in result.get("reason", "").lower()
    # target should not contain restored db
    restored = list(target.glob("*.sqlite3"))
    assert restored == []


def test_production_restore_requires_approval_and_preserves_target(tmp_path, monkeypatch):
    key = Fernet.generate_key().decode()
    _set_env(monkeypatch, tmp_path, key=key)
    backup = _load_backup_module()
    db_path = _make_db(tmp_path / "soc.sqlite3", rows=2)
    manifest = backup.create_backup(db_path, reason="prod")
    assert manifest["status"] == "valid"

    target_dir = tmp_path / "prod"
    target_db = _make_db(target_dir / "soc.sqlite3", schema_version=33, rows=1)
    # change content to detect preservation
    con = sqlite3.connect(str(target_db))
    try:
        con.execute("INSERT INTO items(name,qty) VALUES('sentinel',99)")
        con.commit()
    finally:
        con.close()
    before = _read_items(target_db)
    before_bytes = target_db.read_bytes()

    # disabled by default
    result = backup.restore_backup(manifest["backup_id"], target_dir=target_dir, production=True, approval_token="wrong")
    assert result["status"] == "refused"
    assert _read_items(target_db) == before
    assert target_db.read_bytes() == before_bytes

    # enabled but wrong token
    monkeypatch.setenv("SOC_BACKUP_RESTORE_PRODUCTION_ENABLED", "1")
    monkeypatch.setenv("SOC_BACKUP_RESTORE_APPROVAL_TOKEN", "secret-token")
    backup = _load_backup_module()
    result = backup.restore_backup(manifest["backup_id"], target_dir=target_dir, production=True, approval_token="wrong")
    assert result["status"] == "refused"
    assert _read_items(target_db) == before

    # correct token restores and creates pre-restore backup
    result = backup.restore_backup(manifest["backup_id"], target_dir=target_dir, production=True, approval_token="secret-token")
    assert result["status"] == "restored"
    assert result["production"] is True
    assert Path(result["pre_restore_backup"]).exists()
    # restored content matches backup source (2 rows), not sentinel
    rows = _read_items(target_db)
    assert all(name != "sentinel" for _, name, _ in rows)
    assert len(rows) == 2


def test_rotation_keeps_newest_valid_and_deletes_old(tmp_path, monkeypatch):
    key = Fernet.generate_key().decode()
    _set_env(monkeypatch, tmp_path, key=key)
    monkeypatch.setenv("SOC_BACKUP_RETENTION_DAYS", "1")
    backup = _load_backup_module()
    db_path = _make_db(tmp_path / "soc.sqlite3")

    old = backup.create_backup(db_path, reason="old")
    assert old["status"] == "valid"
    mid = backup.create_backup(db_path, reason="mid")
    assert mid["status"] == "valid"
    newest = backup.create_backup(db_path, reason="newest")
    assert newest["status"] == "valid"

    # Age old and mid manifests beyond retention
    for bid, days in ((old["backup_id"], 10), (mid["backup_id"], 5)):
        mp = Path(tmp_path / "backups" / f"{bid}.manifest.json")
        data = json.loads(mp.read_text(encoding="utf-8"))
        data["created_at"] = "2020-01-01T00:00:00Z"
        mp.write_text(json.dumps(data), encoding="utf-8")

    # Trigger rotation via new backup
    trigger = backup.create_backup(db_path, reason="trigger")
    assert trigger["status"] == "valid"

    ids = {b["backup_id"] for b in backup.list_backups()}
    assert newest["backup_id"] in ids
    assert trigger["backup_id"] in ids
    # old/mid should be rotated away (both older than retention and not newest)
    assert old["backup_id"] not in ids
    assert mid["backup_id"] not in ids

    # Newest valid must never be deleted even if old; ensure it still exists
    assert (Path(tmp_path / "backups" / f"{newest['backup_id']}.manifest.json")).exists()


def test_audit_log_contains_events_and_no_secrets(tmp_path, monkeypatch):
    key = Fernet.generate_key().decode()
    token = "super-secret-approval-token"
    _set_env(monkeypatch, tmp_path, key=key)
    monkeypatch.setenv("SOC_BACKUP_RESTORE_PRODUCTION_ENABLED", "1")
    monkeypatch.setenv("SOC_BACKUP_RESTORE_APPROVAL_TOKEN", token)
    backup = _load_backup_module()
    db_path = _make_db(tmp_path / "soc.sqlite3")
    manifest = backup.create_backup(db_path, reason="audit")
    backup.verify_backup(manifest["backup_id"])
    target = tmp_path / "restore"
    # refusal with wrong token
    backup.restore_backup(manifest["backup_id"], target_dir=target, production=True, approval_token="wrong")
    # success
    backup.restore_backup(manifest["backup_id"], target_dir=target, production=True, approval_token=token)

    audit_path = Path(tmp_path / "backups" / "audit.jsonl")
    assert audit_path.exists()
    lines = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    events = [l.get("event") for l in lines]
    assert "created" in events
    assert "verify" in events
    assert "restore_refused" in events
    assert "restore_completed" in events
    # no secrets in audit log
    raw = audit_path.read_text(encoding="utf-8")
    assert token not in raw
    assert key not in raw
    assert "SOC_FERNET_KEY" not in raw
