"""P33 - SQLite-Backup-/Restore-System.

Eigenständiges Modul ohne Import von soc.db/app. Nutzt ausschließlich
sqlite3, pathlib, hashlib, json, os, datetime, tempfile, shutil,
cryptography.fernet und die Konfiguration aus Environment/config.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from . import config

MANIFEST_VERSION = 1


class BackupError(RuntimeError):
    """Fehler im Backup-/Restore-Ablauf."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _ts(dt: datetime | None = None) -> str:
    return (dt or _utcnow()).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ts_id(dt: datetime | None = None) -> str:
    dt = dt or _utcnow()
    return dt.strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)


def _parse_ts(value: str) -> datetime:
    value = str(value or "").strip()
    if not value:
        return datetime.min.replace(tzinfo=timezone.utc)
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _data_dir() -> Path:
    raw = os.getenv("SOC_DATA_DIR")
    if raw:
        return Path(raw).resolve()
    return Path(config.DATA_DIR).resolve()


def backup_dir() -> Path:
    raw = os.getenv("SOC_BACKUP_DIR")
    path = Path(raw).resolve() if raw else (_data_dir() / "backups")
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def backup_enabled() -> bool:
    return _env_bool("SOC_BACKUP_ENABLED", True)


def retention_days() -> int:
    return max(0, _env_int("SOC_BACKUP_RETENTION_DAYS", 30))


def encryption_enabled() -> bool:
    return _env_bool("SOC_BACKUP_ENCRYPTION", True)


def offsite_dir() -> Path | None:
    raw = os.getenv("SOC_BACKUP_OFFSITE_DIR", "").strip()
    if not raw:
        return None
    path = Path(raw).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


def restore_production_enabled() -> bool:
    return _env_bool("SOC_BACKUP_RESTORE_PRODUCTION_ENABLED", False)


def restore_approval_token() -> str:
    return os.getenv("SOC_BACKUP_RESTORE_APPROVAL_TOKEN", "")


def audit_log_path() -> Path:
    raw = os.getenv("SOC_BACKUP_AUDIT_LOG", "").strip()
    if raw:
        path = Path(raw).resolve()
    else:
        path = backup_dir() / "backup-audit.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _chmod_0600(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        _chmod_0600(path)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _atomic_write_json(path: Path, payload: dict) -> None:
    _atomic_write_bytes(path, (json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"))


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _audit(event: str, backup_id: str = "", status: str = "", detail: dict | None = None) -> None:
    payload = {
        "ts": _ts(),
        "event": str(event),
        "backup_id": str(backup_id or ""),
        "status": str(status or ""),
        "detail": detail or {},
    }
    path = audit_log_path()
    line = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    fd = os.open(str(path), os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        _chmod_0600(path)


def _fernet_key() -> str | None:
    configured = os.getenv("SOC_FERNET_KEY", "").strip()
    if configured:
        return configured
    key_path_raw = os.getenv("SOC_FERNET_KEY_PATH", "").strip()
    if key_path_raw:
        key_path = Path(key_path_raw)
    else:
        key_path = _data_dir() / "fernet.key"
    if key_path.exists():
        value = key_path.read_text(encoding="utf-8").strip()
        if value:
            return value
    try:
        return config.fernet_key()
    except Exception:
        return None


def _get_fernet() -> Fernet | None:
    key = _fernet_key()
    if not key:
        return None
    try:
        return Fernet(key.encode("utf-8") if isinstance(key, str) else key)
    except Exception as exc:
        raise BackupError(f"Ungültiger Fernet-Key: {exc}") from exc


def _manifest_path(backup_id: str, directory: Path | None = None) -> Path:
    return (directory or backup_dir()) / f"{backup_id}.manifest.json"


def _backup_file_path(manifest: dict, directory: Path | None = None) -> Path:
    directory = directory or backup_dir()
    name = str(manifest.get("file") or "")
    if not name:
        bid = str(manifest.get("backup_id") or "")
        enc = manifest.get("encryption")
        suffix = ".sqlite3.enc" if enc == "fernet" else ".sqlite3"
        name = bid + suffix
    return directory / name


def _db_info(db_path: Path) -> dict:
    con = sqlite3.connect(str(db_path))
    try:
        integrity = [row[0] for row in con.execute("PRAGMA integrity_check").fetchall()]
        fk = con.execute("PRAGMA foreign_key_check").fetchall()
        table_count = con.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
        schema_version = None
        has_schema_meta = con.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_meta'"
        ).fetchone()
        if has_schema_meta:
            row = con.execute("SELECT value FROM schema_meta WHERE key='version'").fetchone()
            if row and row[0] is not None:
                raw = str(row[0])
                try:
                    schema_version = int(raw)
                except ValueError:
                    schema_version = raw
        return {
            "integrity_ok": integrity == ["ok"],
            "integrity_check": integrity,
            "foreign_key_ok": len(fk) == 0,
            "foreign_key_violations": len(fk),
            "table_count": int(table_count),
            "schema_version": schema_version,
        }
    finally:
        con.close()


def _sqlite_online_backup(src_path: Path, dest_path: Path) -> None:
    src = sqlite3.connect(str(src_path))
    try:
        try:
            src.execute("PRAGMA wal_checkpoint(PASSIVE)")
        except sqlite3.DatabaseError:
            pass
        dest = sqlite3.connect(str(dest_path))
        try:
            src.backup(dest)
            dest.commit()
        finally:
            dest.close()
    finally:
        src.close()


def _encrypt_file(src: Path, dest: Path, fernet: Fernet) -> None:
    data = src.read_bytes()
    token = fernet.encrypt(data)
    _atomic_write_bytes(dest, token)


def _decrypt_file(src: Path, dest: Path, fernet: Fernet) -> None:
    token = src.read_bytes()
    try:
        data = fernet.decrypt(token)
    except InvalidToken as exc:
        raise BackupError("Entschlüsselung fehlgeschlagen: ungültiger Key oder beschädigte Datei") from exc
    _atomic_write_bytes(dest, data)


def _copy_offsite(path: Path) -> dict:
    target_dir = offsite_dir()
    if target_dir is None:
        return {"status": "disabled"}
    try:
        target = target_dir / path.name
        tmp = target.with_name(target.name + ".tmp-" + secrets.token_hex(4))
        shutil.copy2(path, tmp)
        _chmod_0600(tmp)
        os.replace(tmp, target)
        _chmod_0600(target)
        return {"status": "copied", "path": str(target)}
    except Exception as exc:
        return {"status": "failed", "error": str(exc)[:300]}


def _manifest_status(manifest: dict) -> str:
    status = str(manifest.get("status") or "").lower()
    if status:
        return status
    return "valid" if manifest.get("valid") else "invalid"


def _load_manifests(directory: Path | None = None) -> list[dict]:
    directory = directory or backup_dir()
    manifests = []
    for path in sorted(directory.glob("*.manifest.json")):
        try:
            manifest = _read_json(path)
            manifest.setdefault("_manifest_file", path.name)
            manifests.append(manifest)
        except Exception as exc:
            manifests.append({
                "backup_id": path.name.replace(".manifest.json", ""),
                "status": "invalid",
                "valid": False,
                "error": f"Manifest unlesbar: {exc}",
                "_manifest_file": path.name,
            })
    manifests.sort(key=lambda m: (_parse_ts(str(m.get("created_at", ""))), str(m.get("backup_id", ""))), reverse=True)
    return manifests


def list_backups() -> list[dict]:
    items = []
    for manifest in _load_manifests():
        item = dict(manifest)
        item.pop("_manifest_file", None)
        item["status"] = _manifest_status(item)
        items.append(item)
    return items


def _find_manifest(backup_id: str, directory: Path | None = None) -> dict:
    path = _manifest_path(backup_id, directory)
    if not path.exists():
        raise BackupError(f"Backup nicht gefunden: {backup_id}")
    manifest = _read_json(path)
    manifest["_manifest_file"] = path.name
    manifest["status"] = _manifest_status(manifest)
    return manifest


def _write_manifest(manifest: dict, directory: Path | None = None) -> Path:
    backup_id = str(manifest.get("backup_id") or "")
    if not backup_id:
        raise BackupError("Manifest ohne backup_id")
    path = _manifest_path(backup_id, directory)
    clean = {k: v for k, v in manifest.items() if not k.startswith("_")}
    _atomic_write_json(path, clean)
    return path


def _mark_invalid(manifest: dict, reason: str, directory: Path | None = None) -> dict:
    manifest["status"] = "invalid"
    manifest["valid"] = False
    manifest["invalid_reason"] = str(reason)[:500]
    manifest["updated_at"] = _ts()
    _write_manifest(manifest, directory)
    _audit("invalid", str(manifest.get("backup_id", "")), "invalid", {"reason": str(reason)[:500]})
    return manifest


def _verify_plaintext_db(db_path: Path, expected_sha256: str | None = None) -> dict:
    actual_sha = _sha256_file(db_path)
    info = _db_info(db_path)
    sha_ok = actual_sha == expected_sha256 if expected_sha256 else True
    status = "valid" if sha_ok and info["integrity_ok"] and info["foreign_key_ok"] else "invalid"
    return {
        "status": status,
        "plaintext_sha256": actual_sha,
        "sha_ok": sha_ok,
        **info,
    }


def verify_backup(backup_id: str) -> dict:
    directory = backup_dir()
    try:
        manifest = _find_manifest(backup_id, directory)
    except Exception as exc:
        result = {"backup_id": backup_id, "status": "invalid", "error": str(exc)}
        _audit("verify", backup_id, "invalid", {"error": str(exc)[:300]})
        return result

    backup_path = _backup_file_path(manifest, directory)
    result = {
        "backup_id": backup_id,
        "status": "invalid",
        "file_exists": backup_path.exists(),
        "manifest_status": _manifest_status(manifest),
        "encryption": manifest.get("encryption", "none"),
    }
    if not backup_path.exists():
        result["error"] = "Backup-Datei fehlt"
        _audit("verify", backup_id, "invalid", {"error": "missing_file"})
        return result

    stored_sha = _sha256_file(backup_path)
    result["stored_sha256"] = stored_sha
    result["stored_sha_ok"] = stored_sha == manifest.get("stored_sha256")
    if not result["stored_sha_ok"]:
        result["error"] = "stored_sha256 stimmt nicht"
        _audit("verify", backup_id, "invalid", {"error": "stored_sha_mismatch"})
        return result

    fd, tmp_name = tempfile.mkstemp(prefix="verify-" + backup_id + "-", suffix=".sqlite3", dir=str(directory))
    os.close(fd)
    tmp_plain = Path(tmp_name)
    try:
        _chmod_0600(tmp_plain)
        if manifest.get("encryption") == "fernet":
            fernet = _get_fernet()
            if fernet is None:
                result["error"] = "Fernet-Key nicht verfügbar"
                _audit("verify", backup_id, "invalid", {"error": "missing_key"})
                return result
            _decrypt_file(backup_path, tmp_plain, fernet)
        elif manifest.get("encryption") in (None, "none"):
            shutil.copy2(backup_path, tmp_plain)
            _chmod_0600(tmp_plain)
        else:
            result["error"] = f"Unbekannte Verschlüsselung: {manifest.get('encryption')}"
            _audit("verify", backup_id, "invalid", {"error": "unknown_encryption"})
            return result

        checks = _verify_plaintext_db(tmp_plain, expected_sha256=str(manifest.get("plaintext_sha256") or ""))
        result.update(checks)
        if result["status"] == "valid":
            result.pop("error", None)
        elif "error" not in result:
            reasons = []
            if not checks.get("sha_ok", True):
                reasons.append("plaintext_sha256 mismatch")
            if not checks.get("integrity_ok"):
                reasons.append("integrity_check failed")
            if not checks.get("foreign_key_ok"):
                reasons.append("foreign_key_check failed")
            result["error"] = "; ".join(reasons) or "verify failed"
        _audit("verify", backup_id, result["status"], {
            "file_exists": True,
            "stored_sha_ok": result["stored_sha_ok"],
            "sha_ok": result.get("sha_ok"),
            "integrity_ok": result.get("integrity_ok"),
            "foreign_key_ok": result.get("foreign_key_ok"),
        })
        return result
    except Exception as exc:
        result["error"] = str(exc)[:300]
        _audit("verify", backup_id, "invalid", {"error": str(exc)[:300]})
        return result
    finally:
        try:
            tmp_plain.unlink()
        except OSError:
            pass


def _eligible_for_rotation(manifest: dict, cutoff: datetime) -> bool:
    if _manifest_status(manifest) != "valid":
        return False
    created = _parse_ts(str(manifest.get("created_at", "")))
    return created < cutoff


def _rotate_old_backups(directory: Path, keep_backup_id: str) -> list[dict]:
    days = retention_days()
    if days <= 0:
        return []
    cutoff = _utcnow() - timedelta(days=days)
    manifests = _load_manifests(directory)
    valid = [m for m in manifests if _manifest_status(m) == "valid"]
    valid_sorted = sorted(valid, key=lambda m: (_parse_ts(str(m.get("created_at", ""))), str(m.get("backup_id", ""))), reverse=True)
    newest_valid_id = valid_sorted[0].get("backup_id") if valid_sorted else keep_backup_id
    deleted = []
    for manifest in manifests:
        bid = str(manifest.get("backup_id") or "")
        if not bid or bid == newest_valid_id or bid == keep_backup_id:
            continue
        if not _eligible_for_rotation(manifest, cutoff):
            continue
        backup_path = _backup_file_path(manifest, directory)
        manifest_path = _manifest_path(bid, directory)
        try:
            if backup_path.exists():
                backup_path.unlink()
            if manifest_path.exists():
                manifest_path.unlink()
            _audit("rotated", bid, "deleted", {"reason": "retention", "retention_days": days})
            deleted.append({"backup_id": bid, "status": "deleted"})
        except Exception as exc:
            _audit("rotated", bid, "failed", {"reason": "retention", "error": str(exc)[:300]})
            deleted.append({"backup_id": bid, "status": "failed", "error": str(exc)[:300]})
    return deleted


def create_backup(db_path: str | Path, *, reason: str = "manual", encrypt: bool | None = None) -> dict:
    if not backup_enabled():
        raise BackupError("Backups sind durch SOC_BACKUP_ENABLED=0 deaktiviert")
    src = Path(db_path).resolve()
    if not src.exists():
        raise BackupError(f"Datenbank nicht gefunden: {src}")
    directory = backup_dir()
    created_at = _utcnow()
    backup_id = _ts_id(created_at)

    do_encrypt = encryption_enabled() if encrypt is None else bool(encrypt)
    fernet = _get_fernet() if do_encrypt else None
    encryption = "fernet" if fernet is not None else "none"

    fd, tmp_name = tempfile.mkstemp(prefix="backup-" + backup_id + "-", suffix=".tmp.sqlite3", dir=str(directory))
    os.close(fd)
    tmp_plain = Path(tmp_name)
    tmp_stored = None
    try:
        _chmod_0600(tmp_plain)
        _sqlite_online_backup(src, tmp_plain)
        checks = _verify_plaintext_db(tmp_plain)
        plaintext_sha = checks["plaintext_sha256"]
        info = {
            "schema_version": checks.get("schema_version"),
            "table_count": checks.get("table_count"),
            "integrity_check": checks.get("integrity_ok"),
            "integrity_details": checks.get("integrity_check"),
            "foreign_key_check": checks.get("foreign_key_ok"),
            "foreign_key_violations": checks.get("foreign_key_violations"),
        }
        if not checks["integrity_ok"] or not checks["foreign_key_ok"]:
            manifest = {
                "manifest_version": MANIFEST_VERSION,
                "backup_id": backup_id,
                "created_at": _ts(created_at),
                "reason": str(reason)[:200],
                "db_path": src.name,
                "status": "invalid",
                "valid": False,
                "encryption": encryption,
                "plaintext_sha256": plaintext_sha,
                **info,
            }
            manifest_path = _write_manifest(manifest, directory)
            _audit("invalid", backup_id, "invalid", {
                "reason": "integrity_or_fk_failed",
                "manifest": manifest_path.name,
            })
            return {**manifest, "manifest_file": manifest_path.name}

        suffix = ".sqlite3.enc" if encryption == "fernet" else ".sqlite3"
        final_path = directory / f"{backup_id}{suffix}"
        if encryption == "fernet":
            fd2, tmp_stored_name = tempfile.mkstemp(prefix="stored-" + backup_id + "-", suffix=".tmp.enc", dir=str(directory))
            os.close(fd2)
            tmp_stored = Path(tmp_stored_name)
            _chmod_0600(tmp_stored)
            _encrypt_file(tmp_plain, tmp_stored, fernet)
            os.replace(tmp_stored, final_path)
            tmp_stored = None
        else:
            os.replace(tmp_plain, final_path)
            tmp_plain = None
        _chmod_0600(final_path)

        stored_sha = _sha256_file(final_path)
        offsite = _copy_offsite(final_path)
        manifest = {
            "manifest_version": MANIFEST_VERSION,
            "backup_id": backup_id,
            "created_at": _ts(created_at),
            "reason": str(reason)[:200],
            "db_path": src.name,
            "schema_version": info["schema_version"],
            "table_count": info["table_count"],
            "integrity_check": info["integrity_check"],
            "foreign_key_check": info["foreign_key_check"],
            "plaintext_sha256": plaintext_sha,
            "stored_sha256": stored_sha,
            "size": final_path.stat().st_size,
            "encryption": encryption,
            "file": final_path.name,
            "status": "valid",
            "valid": True,
            "offsite_copy": offsite,
        }
        manifest_path = _write_manifest(manifest, directory)
        _audit("created", backup_id, "valid", {
            "file": final_path.name,
            "encryption": encryption,
            "stored_sha256": stored_sha,
            "offsite": offsite.get("status"),
        })

        rotated = _rotate_old_backups(directory, keep_backup_id=backup_id)
        manifest["rotated"] = rotated
        manifest["manifest_file"] = manifest_path.name
        return manifest
    except Exception as exc:
        _audit("failed", backup_id, "failed", {"reason": str(exc)[:300]})
        raise
    finally:
        for p in (tmp_plain, tmp_stored):
            if p and p.exists():
                try:
                    p.unlink()
                except OSError:
                    pass


def _read_schema_version(db_path: Path) -> int | str | None:
    con = sqlite3.connect(str(db_path))
    try:
        has = con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_meta'").fetchone()
        if not has:
            return None
        row = con.execute("SELECT value FROM schema_meta WHERE key='version'").fetchone()
        if not row or row[0] is None:
            return None
        raw = str(row[0])
        try:
            return int(raw)
        except ValueError:
            return raw
    finally:
        con.close()


def _application_test(db_path: Path) -> dict:
    con = sqlite3.connect(str(db_path))
    try:
        integrity = [row[0] for row in con.execute("PRAGMA integrity_check").fetchall()]
        fk = con.execute("PRAGMA foreign_key_check").fetchall()
        version = _read_schema_version(db_path)
        has_schema = con.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_meta'"
        ).fetchone() is not None
        schema_value = None
        if has_schema:
            row = con.execute("SELECT value FROM schema_meta WHERE key='version'").fetchone()
            schema_value = row[0] if row else None
        ok = integrity == ["ok"] and len(fk) == 0 and has_schema
        return {
            "ok": ok,
            "integrity_check": integrity,
            "foreign_key_violations": len(fk),
            "schema_meta_present": has_schema,
            "schema_meta_version": schema_value,
            "schema_version": version,
        }
    finally:
        con.close()


def restore_backup(backup_id: str, *, target_dir: str | Path, production: bool = False,
                   approval_token: str | None = None) -> dict:
    directory = backup_dir()
    manifest = _find_manifest(backup_id, directory)
    if _manifest_status(manifest) != "valid":
        raise BackupError(f"Backup ist nicht als gültig markiert: {backup_id}")

    target_dir = Path(target_dir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    if production:
        if not restore_production_enabled():
            result = {"backup_id": backup_id, "status": "refused", "reason": "production restore disabled"}
            _audit("restore_refused", backup_id, "refused", {"reason": "production_disabled"})
            return result
        expected = restore_approval_token()
        if not expected or approval_token != expected:
            result = {"backup_id": backup_id, "status": "refused", "reason": "invalid approval token"}
            _audit("restore_refused", backup_id, "refused", {"reason": "invalid_approval_token"})
            return result

    verification = verify_backup(backup_id)
    if verification.get("status") != "valid":
        _audit("restore_refused", backup_id, "refused", {"reason": "verification_failed"})
        return {"backup_id": backup_id, "status": "refused", "reason": "verification failed", "verification": verification}

    backup_path = _backup_file_path(manifest, directory)
    db_name = str(manifest.get("db_path") or "soc.sqlite3")
    target_db = target_dir / db_name

    if not production:
        # Isolated restore: never touch outside target dir; refuse to overwrite existing target unless empty path? safer to write new file.
        out_name = f"{Path(db_name).stem}.restore-{backup_id}{Path(db_name).suffix or '.sqlite3'}"
        target_db = target_dir / out_name

    fd, tmp_name = tempfile.mkstemp(prefix="restore-" + backup_id + "-", suffix=".sqlite3", dir=str(target_dir))
    os.close(fd)
    tmp_plain = Path(tmp_name)
    pre_restore = None
    replaced = False
    try:
        _chmod_0600(tmp_plain)
        if manifest.get("encryption") == "fernet":
            fernet = _get_fernet()
            if fernet is None:
                raise BackupError("Fernet-Key nicht verfügbar für Restore")
            _decrypt_file(backup_path, tmp_plain, fernet)
        else:
            shutil.copy2(backup_path, tmp_plain)
            _chmod_0600(tmp_plain)

        restored_version = _read_schema_version(tmp_plain)
        manifest_version = manifest.get("schema_version")
        if manifest_version is not None and restored_version != manifest_version:
            _audit("restore_refused", backup_id, "refused", {
                "reason": "schema_version_mismatch",
                "manifest_version": manifest_version,
                "restored_version": restored_version,
            })
            return {
                "backup_id": backup_id,
                "status": "refused",
                "reason": "schema version mismatch",
                "manifest_schema_version": manifest_version,
                "restored_schema_version": restored_version,
            }

        app_test = _application_test(tmp_plain)
        if not app_test["ok"]:
            _audit("restore_failed", backup_id, "failed", {"reason": "application_test_failed", "phase": "pre_replace"})
            return {"backup_id": backup_id, "status": "failed", "reason": "application test failed", "application_test": app_test}

        if production:
            if target_db.exists():
                pre_restore = target_db.with_name(
                    target_db.name + ".pre-restore-" + _ts_id().replace(":", "").replace("-", "")
                )
                shutil.copy2(target_db, pre_restore)
                _chmod_0600(pre_restore)
            os.replace(tmp_plain, target_db)
            replaced = True
            tmp_plain = None
            _chmod_0600(target_db)
            post_test = _application_test(target_db)
            if not post_test["ok"]:
                raise BackupError("Post-Restore-Anwendungstest fehlgeschlagen")
            result = {
                "backup_id": backup_id,
                "status": "restored",
                "production": True,
                "target": str(target_db),
                "pre_restore_backup": str(pre_restore) if pre_restore else None,
                "application_test": post_test,
                "verification": verification,
            }
            _audit("restore_completed", backup_id, "restored", {
                "production": True,
                "target": target_db.name,
                "pre_restore": pre_restore.name if pre_restore else None,
            })
            return result

        os.replace(tmp_plain, target_db)
        tmp_plain = None
        _chmod_0600(target_db)
        post_test = _application_test(target_db)
        if not post_test["ok"]:
            try:
                target_db.unlink()
            except OSError:
                pass
            _audit("restore_failed", backup_id, "failed", {"reason": "post_test_failed", "production": False})
            return {"backup_id": backup_id, "status": "failed", "reason": "application test failed", "application_test": post_test}
        result = {
            "backup_id": backup_id,
            "status": "restored",
            "production": False,
            "target": str(target_db),
            "application_test": post_test,
            "verification": verification,
        }
        _audit("restore_completed", backup_id, "restored", {"production": False, "target": target_db.name})
        return result
    except Exception as exc:
        if production and replaced and pre_restore and pre_restore.exists():
            try:
                shutil.copy2(pre_restore, target_db)
                _chmod_0600(target_db)
            except Exception:
                pass
        _audit("restore_failed", backup_id, "failed", {"reason": str(exc)[:300], "production": bool(production)})
        if production:
            return {"backup_id": backup_id, "status": "failed", "reason": str(exc)[:300], "pre_restore_backup": str(pre_restore) if pre_restore else None}
        raise
    finally:
        if tmp_plain and tmp_plain.exists():
            try:
                tmp_plain.unlink()
            except OSError:
                pass


def _cli_create(args: argparse.Namespace) -> int:
    manifest = create_backup(args.db, reason=args.reason, encrypt=None if args.encrypt is None else bool(args.encrypt))
    print(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if manifest.get("status") == "valid" else 1


def _cli_list(_args: argparse.Namespace) -> int:
    print(json.dumps(list_backups(), ensure_ascii=False, indent=2, sort_keys=True))
    return 0


def _cli_verify(args: argparse.Namespace) -> int:
    result = verify_backup(args.verify)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if result.get("status") == "valid" else 1


def _cli_restore(args: argparse.Namespace) -> int:
    result = restore_backup(
        args.restore,
        target_dir=args.target,
        production=bool(args.production),
        approval_token=args.approval_token,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if result.get("status") == "restored" else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="P33 SQLite Backup/Restore")
    parser.add_argument("--db", default=str(_data_dir() / "soc.sqlite3"), help="Pfad zur SQLite-Datenbank")
    parser.add_argument("--create", action="store_true", help="Backup erstellen")
    parser.add_argument("--reason", default="manual", help="Grund für Backup")
    parser.add_argument("--encrypt", choices=["1", "0"], default=None, help="Verschlüsselung erzwingen/deaktivieren")
    parser.add_argument("--list", action="store_true", help="Backups auflisten")
    parser.add_argument("--verify", metavar="ID", help="Backup verifizieren")
    parser.add_argument("--restore", metavar="ID", help="Backup wiederherstellen")
    parser.add_argument("--target", help="Zielverzeichnis für Restore")
    parser.add_argument("--production", action="store_true", help="Produktions-Restore (erfordert Freigabe)")
    parser.add_argument("--approval-token", default=None, help="Approval-Token für Produktions-Restore")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.encrypt is not None:
        args.encrypt = args.encrypt == "1"

    selected = [bool(args.create), bool(args.list), bool(args.verify), bool(args.restore)]
    if sum(1 for x in selected if x) != 1:
        parser.error("Genau eine Aktion wählen: --create, --list, --verify oder --restore")

    if args.create:
        return _cli_create(args)
    if args.list:
        return _cli_list(args)
    if args.verify:
        return _cli_verify(args)
    if args.restore:
        if not args.target:
            parser.error("--restore erfordert --target")
        return _cli_restore(args)
    parser.error("Keine Aktion gewählt")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
