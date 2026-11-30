"""P33: SQLite-Härtung, Integritätsprüfung und transportsichere Migrationen.

Dieses Modul importiert bewusst nicht ``soc.db``; ``soc.db`` importiert dieses
Modul, um ``connect()`` zu härten. Die Applikations-Schema-Version wird deshalb
immer als Parameter übergeben.
"""
from __future__ import annotations

import os
import secrets
import sqlite3
import stat
from datetime import datetime, timezone
from pathlib import Path

DATA_DIR_MODE = 0o700
FILE_MODE = 0o600
DB_FILE_NAMES = ("soc.sqlite3", "soc.sqlite3-wal", "soc.sqlite3-shm")
SECRET_FILE_NAMES = ("jwt.secret", "fernet.key", "ingest-token.txt", "emergency-code.txt")
CHECKPOINT_MODES = ("PASSIVE", "FULL", "RESTART", "TRUNCATE")


class MigrationError(RuntimeError):
    """Migration fehlgeschlagen; das Ergebnis inklusive Restore-Status hängt am Fehler."""

    def __init__(self, message: str, result: dict):
        super().__init__(message)
        self.result = result
        self.restored = bool(result.get("restored"))


def _ensure_mode(path: Path, mode: int) -> bool:
    if stat.S_IMODE(path.stat().st_mode) == mode:
        return False
    os.chmod(path, mode)
    return True


def prepare_data_directory(path):
    """Korrigiert Modi rekursiv: Verzeichnisse 0700, DB/Secrets 0600.

    Es werden keine Dateien und keine Secrets angelegt. Rückgabe ist ein Dict
    ``{Pfad: Modus}`` mit tatsächlich geänderten Pfaden.
    """
    root = Path(path).resolve()
    changed: dict[str, str] = {}
    if not root.exists():
        root.mkdir(parents=True, exist_ok=True)
        changed[str(root)] = "0700"

    for dirpath, _dirnames, _filenames in os.walk(root, followlinks=False):
        directory = Path(dirpath)
        if directory.is_symlink():
            continue
        if _ensure_mode(directory, DATA_DIR_MODE):
            changed[str(directory)] = "0700"

    for name in DB_FILE_NAMES + SECRET_FILE_NAMES:
        candidate = root / name
        if candidate.is_file() and not candidate.is_symlink():
            if _ensure_mode(candidate, FILE_MODE):
                changed[str(candidate)] = "0600"
    return changed


def configure_connection(con, *, read_only: bool = False) -> None:
    """Setzt die Sicherheits-PRAGMAs; bei ``read_only`` ohne Schreib-PRAGMAs.

    Alle Werte werden direkt über SQLite gesetzt. SQLite ignoriert unbekannte
    PRAGMAs selbst; echte Fehler (z. B. ``journal_mode=WAL`` auf read-only)
    werden nicht durch einen broad except verschleiert, sondern vermieden.
    """
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=30000")
    con.execute("PRAGMA synchronous=FULL")
    con.execute("PRAGMA secure_delete=ON")
    if read_only:
        return
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=1000")
    con.execute("PRAGMA journal_size_limit=67108864")


def integrity_report(con) -> dict:
    """Echte SQLite-Prüfungen; niemals erfundene oder zwischengespeicherte Werte."""
    checks_ok = True
    try:
        rows = con.execute("PRAGMA integrity_check").fetchall()
        integrity_check = "\n".join(str(row[0]) for row in rows) if rows else "no result"
        if integrity_check != "ok":
            checks_ok = False
    except sqlite3.DatabaseError as exc:
        integrity_check = f"error: {exc}"
        checks_ok = False

    try:
        foreign_key_check = [tuple(row) for row in con.execute("PRAGMA foreign_key_check").fetchall()]
        if foreign_key_check:
            checks_ok = False
    except sqlite3.DatabaseError as exc:
        foreign_key_check = [("error", str(exc))]
        checks_ok = False

    try:
        row = con.execute("PRAGMA schema_version").fetchone()
        schema_version = int(row[0]) if row is not None else None
    except (sqlite3.DatabaseError, TypeError, ValueError):
        schema_version = None

    return {
        "integrity_check": integrity_check,
        "foreign_key_check": foreign_key_check,
        "schema_version": schema_version,
        "ok": checks_ok,
    }


def checkpoint(con, mode: str = "TRUNCATE"):
    """Führt ``PRAGMA wal_checkpoint(<modus>)`` aus und liefert das Ergebnis."""
    normalized = str(mode).upper()
    if normalized not in CHECKPOINT_MODES:
        raise ValueError(f"Ungueltiger Checkpoint-Modus: {mode!r}")
    row = con.execute(f"PRAGMA wal_checkpoint({normalized})").fetchone()
    return tuple(row) if row is not None else None


def _connect_read_only(db_path: Path) -> sqlite3.Connection:
    # URI statt SQL-Interpolation oder Datei-Kopie; mode=ro verhindert Neuanlage.
    return sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=30)


def _application_version(con) -> int:
    try:
        row = con.execute("SELECT value FROM schema_meta WHERE key = ?", ("version",)).fetchone()
    except sqlite3.DatabaseError:
        return 0
    if not row:
        return 0
    try:
        return int(row[0])
    except (TypeError, ValueError):
        return 0


def _report_for_path(db_path: Path) -> dict:
    con = _connect_read_only(db_path)
    try:
        configure_connection(con, read_only=True)
        return integrity_report(con)
    finally:
        con.close()


def pre_migration_backup(db_path, backup_dir=None) -> Path:
    """Online-Backup via sqlite3.Connection.backup(); Zieldatei entsteht mit 0600."""
    source_path = Path(db_path).resolve()
    if not source_path.is_file():
        raise FileNotFoundError(f"Datenbank existiert nicht: {source_path}")
    target_dir = Path(backup_dir).resolve() if backup_dir else source_path.parent / "backups"
    target_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(target_dir, DATA_DIR_MODE)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = target_dir / f"pre-migration-{timestamp}-{secrets.token_hex(6)}.sqlite3"
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, FILE_MODE)
    os.close(fd)

    source = _connect_read_only(source_path)
    destination = sqlite3.connect(str(target), timeout=30)
    try:
        configure_connection(source, read_only=True)
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    os.chmod(target, FILE_MODE)
    return target


def _restore_from_backup(backup_path: Path, db_path: Path) -> None:
    """Atomare Wiederherstellung: Backup -> temporäre Datei -> os.replace()."""
    backup_path = Path(backup_path)
    db_path = Path(db_path)
    temporary = db_path.with_name(db_path.name + ".restore-" + secrets.token_hex(4))
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, FILE_MODE)
    os.close(fd)
    source = sqlite3.connect(str(backup_path), timeout=30)
    destination = sqlite3.connect(str(temporary), timeout=30)
    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()
    # Veraltete WAL/SHM-Dateien einer fehlgeschlagenen Migration dürfen nicht auf
    # die wiederhergestellte Datenbank angewendet werden.
    for suffix in ("-wal", "-shm"):
        stale = Path(str(db_path) + suffix)
        try:
            stale.unlink()
        except FileNotFoundError:
            pass
    os.replace(temporary, db_path)
    os.chmod(db_path, FILE_MODE)


def verify_and_migrate(db_path, migrate_fn, *, expected_version, allow_migration=True,
                       backup_dir=None, require_integrity=None, backup_before_init=None) -> dict:
    """Prüft Integrität/Version, sichert bei Bedarf und führt ``migrate_fn`` aus.

    ``expected_version`` ist die Version des Codes (z. B. ``db.SCHEMA_VERSION``);
    dieses Modul importiert ``db`` nicht, um Importzyklen zu vermeiden.
    """
    if require_integrity is None:
        require_integrity = os.getenv("SOC_DB_REQUIRE_INTEGRITY", "1") == "1"
    if backup_before_init is None:
        backup_before_init = os.getenv("SOC_DB_BACKUP_BEFORE_INIT", "1") == "1"

    path = Path(db_path)
    expected = int(expected_version)
    result: dict = {"backup_path": None, "before": None, "after": None, "restored": False}

    if not path.exists():
        migrate_fn()
        result["after"] = _report_for_path(path)
        if not result["after"]["ok"]:
            raise MigrationError("Frische Datenbank ist integritätsfehlerhaft", result)
        return result

    try:
        result["before"] = _report_for_path(path)
        con = _connect_read_only(path)
        try:
            configure_connection(con, read_only=True)
            version = _application_version(con)
        finally:
            con.close()
    except sqlite3.DatabaseError as exc:
        result["before"] = {
            "integrity_check": f"error: {exc}",
            "foreign_key_check": [],
            "schema_version": None,
            "ok": False,
        }
        version = 0

    if not result["before"]["ok"]:
        if require_integrity:
            raise MigrationError(
                f"Integritätsprüfung vor der Migration fehlgeschlagen: "
                f"{result['before']['integrity_check']}", result)
        result["after"] = result["before"]
        return result

    if version > expected:
        # Keine Rückmigration einer jüngeren Datenbank.
        result["after"] = result["before"]
        return result

    needs_migration = version < expected
    if needs_migration and not allow_migration:
        result["after"] = result["before"]
        return result

    should_backup = needs_migration or bool(allow_migration and backup_before_init)
    if should_backup:
        result["backup_path"] = pre_migration_backup(path, backup_dir=backup_dir)

    try:
        migrate_fn()
        result["after"] = _report_for_path(path)
        if not result["after"]["ok"]:
            raise RuntimeError(
                f"Integritätsprüfung nach der Migration fehlgeschlagen: "
                f"{result['after']['integrity_check']}")
    except Exception as exc:
        if result["backup_path"] is not None:
            _restore_from_backup(result["backup_path"], path)
            result["restored"] = True
            message = (f"Migration fehlgeschlagen ({exc}); "
                       f"Originaldatenbank aus Backup wiederhergestellt")
        else:
            message = f"Migration fehlgeschlagen ({exc})"
        raise MigrationError(message, result) from exc

    return result
