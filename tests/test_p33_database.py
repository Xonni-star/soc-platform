"""P33: echte Datenbank-Härtung, Integrität, Migration und Health-Probes."""
from __future__ import annotations

import os
import sqlite3
import stat
from pathlib import Path

import pytest

from soc import config, db, db_hardening


def test_configure_connection_sets_hardening_pragmas(tmp_path):
    path = tmp_path / "connection.sqlite3"
    con = sqlite3.connect(path)
    try:
        db_hardening.configure_connection(con)
        assert con.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert con.execute("PRAGMA busy_timeout").fetchone()[0] == 30000
        # SQLite: 0=OFF, 1=NORMAL, 2=FULL, 3=EXTRA
        assert con.execute("PRAGMA synchronous").fetchone()[0] == 2
        assert con.execute("PRAGMA secure_delete").fetchone()[0] == 1
        assert con.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert con.execute("PRAGMA wal_autocheckpoint").fetchone()[0] == 1000
        assert con.execute("PRAGMA journal_size_limit").fetchone()[0] == 67108864

        # Idempotent: wiederholter Aufruf ändert die Werte nicht.
        db_hardening.configure_connection(con)
        assert con.execute("PRAGMA secure_delete").fetchone()[0] == 1
        assert con.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"

        ro = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            db_hardening.configure_connection(ro, read_only=True)
            assert ro.execute("PRAGMA foreign_keys").fetchone()[0] == 1
            assert ro.execute("PRAGMA busy_timeout").fetchone()[0] == 30000
        finally:
            ro.close()
    finally:
        con.close()


def test_prepare_data_directory_fixes_modes(tmp_path):
    data_dir = tmp_path / "data"
    nested = data_dir / "nested"
    nested.mkdir(parents=True)
    files = {"soc.sqlite3": "db"} | {name: "secret" for name in db_hardening.SECRET_FILE_NAMES}
    for name, content in files.items():
        (data_dir / name).write_text(content)

    os.chmod(data_dir, 0o755)
    os.chmod(nested, 0o777)
    for name in files:
        os.chmod(data_dir / name, 0o644)

    changed = db_hardening.prepare_data_directory(data_dir)

    assert stat.S_IMODE(data_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(nested.stat().st_mode) == 0o700
    for name in files:
        assert stat.S_IMODE((data_dir / name).stat().st_mode) == 0o600
    assert str(data_dir) in changed
    assert str(nested) in changed
    assert str(data_dir / "soc.sqlite3") in changed
    for name in db_hardening.SECRET_FILE_NAMES:
        assert str(data_dir / name) in changed
    # Es wurden keine neuen Secrets erzeugt.
    assert not (data_dir / "unexpected.secret").exists()


def test_integrity_report_detects_corrupted_index(tmp_path):
    path = tmp_path / "corrupt.sqlite3"
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
    con.execute("CREATE INDEX idx_t_v ON t(v)")
    con.executemany("INSERT INTO t(v) VALUES(?)", [(f"v{i}",) for i in range(200)])
    con.commit()
    rootpage = con.execute(
        "SELECT rootpage FROM sqlite_master WHERE type='index' AND name=?", ("idx_t_v",)
    ).fetchone()[0]
    page_size = con.execute("PRAGMA page_size").fetchone()[0]
    con.close()

    # Gezielte, direkte Beschädigung einer Index-Seite der Testdatei.
    with open(path, "r+b") as handle:
        handle.seek((rootpage - 1) * page_size + 200)
        handle.write(b"\x00" * 80)

    con = sqlite3.connect(path)
    try:
        report = db_hardening.integrity_report(con)
    finally:
        con.close()
    assert report["ok"] is False
    assert report["integrity_check"] != "ok"
    assert "missing from index" in report["integrity_check"]
    assert report["foreign_key_check"] == []


def test_verify_and_migrate_fresh_database(tmp_path, monkeypatch):
    db_path = tmp_path / "fresh.sqlite3"
    monkeypatch.setattr(config, "DB_PATH", db_path)

    result = db_hardening.verify_and_migrate(
        db_path, db.init_db, expected_version=db.SCHEMA_VERSION)

    assert result["before"] is None
    assert result["backup_path"] is None
    assert result["restored"] is False
    assert result["after"]["ok"] is True
    con = sqlite3.connect(db_path)
    try:
        version = con.execute("SELECT value FROM schema_meta WHERE key=?", ("version",)).fetchone()[0]
        assert version == str(db.SCHEMA_VERSION)
        assert con.execute("SELECT count(*) FROM users").fetchone()[0] >= 1
    finally:
        con.close()


def test_verify_and_migrate_creates_and_keeps_backup(tmp_path, monkeypatch):
    db_path = tmp_path / "old.sqlite3"
    con = sqlite3.connect(db_path)
    con.execute("CREATE TABLE schema_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    con.execute("INSERT INTO schema_meta(key,value) VALUES(?,?)", ("version", "3"))
    con.execute("CREATE TABLE sentinel(id INTEGER PRIMARY KEY, value TEXT)")
    con.execute("INSERT INTO sentinel(value) VALUES(?)", ("original",))
    con.commit()
    con.close()
    monkeypatch.setattr(config, "DB_PATH", db_path)

    def migrate():
        with db.session(write=True) as migration_con:
            migration_con.execute("INSERT INTO sentinel(value) VALUES(?)", ("migrated",))
            migration_con.execute(
                "INSERT OR REPLACE INTO schema_meta(key,value) VALUES(?,?)",
                ("version", str(db.SCHEMA_VERSION)))

    result = db_hardening.verify_and_migrate(
        db_path, migrate, expected_version=db.SCHEMA_VERSION,
        backup_dir=tmp_path / "backups")

    assert result["before"]["ok"] is True
    assert result["after"]["ok"] is True
    assert result["restored"] is False
    backup = Path(result["backup_path"])
    assert backup.exists()
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert backup.name.startswith("pre-migration-")
    with sqlite3.connect(backup) as backup_con:
        assert backup_con.execute(
            "SELECT value FROM schema_meta WHERE key=?", ("version",)).fetchone()[0] == "3"
        assert backup_con.execute("SELECT value FROM sentinel").fetchall() == [("original",)]
    with sqlite3.connect(db_path) as migrated_con:
        assert migrated_con.execute(
            "SELECT value FROM schema_meta WHERE key=?", ("version",)).fetchone()[0] == str(db.SCHEMA_VERSION)
        assert migrated_con.execute("SELECT value FROM sentinel ORDER BY id").fetchall() == [
            ("original",), ("migrated",)]


def test_verify_and_migrate_restores_original_on_failure(tmp_path, monkeypatch):
    db_path = tmp_path / "failing.sqlite3"
    con = sqlite3.connect(db_path)
    con.execute("CREATE TABLE schema_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    con.execute("INSERT INTO schema_meta(key,value) VALUES(?,?)", ("version", "3"))
    con.execute("CREATE TABLE sentinel(id INTEGER PRIMARY KEY, value TEXT)")
    con.execute("INSERT INTO sentinel(value) VALUES(?)", ("original",))
    con.commit()
    con.close()
    monkeypatch.setattr(config, "DB_PATH", db_path)

    def failing_migration():
        with sqlite3.connect(db_path) as migration_con:
            migration_con.execute("UPDATE sentinel SET value=?", ("broken",))
            migration_con.commit()
        raise RuntimeError("simulierter Migrationsfehler")

    with pytest.raises(RuntimeError, match="Migration fehlgeschlagen") as exc_info:
        db_hardening.verify_and_migrate(
            db_path, failing_migration, expected_version=db.SCHEMA_VERSION,
            backup_dir=tmp_path / "backups")

    assert exc_info.value.restored is True
    assert exc_info.value.result["restored"] is True
    with sqlite3.connect(db_path) as restored_con:
        assert restored_con.execute("SELECT value FROM sentinel").fetchall() == [("original",)]
        assert restored_con.execute(
            "SELECT value FROM schema_meta WHERE key=?", ("version",)).fetchone()[0] == "3"


def test_health_probe_endpoints(client):
    live = client.get("/api/health/live")
    assert live.status_code == 200
    assert live.json() == {"status": "ok"}

    ready = client.get("/api/health/ready")
    assert ready.status_code == 200, ready.text
    assert ready.json() == {"status": "ready", "integrity": "ok"}
