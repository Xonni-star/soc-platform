# P33 – Backup-/Restore-System (SQLite)

## Status
- **Branch:** `feature/p33-production-hardening-enterprise-readiness`
- **Basis:** `main` @ `54c1f12`
- **Datum der Ausführung:** 2026-11-30 (lokale Arbeitsumgebung)
- **Scope dieses Berichts:** nur `soc/backup.py`, `tests/test_p33_backup.py`, `P33_BACKUP_RESTORE_REPORT.md`

## Baseline (vor P33)
- Laut `docs/P32_BACKUP_RECOVERY.md` gab es **keine** geprüfte Backup-/Restore-Implementierung für die Produktivdatenbank `data/soc.sqlite3`.
- Im Repo wurden keine dedizierten Datenbank-Backups gefunden; `data/soc.sqlite3` ist nicht versioniert und ein Git-Remote ist kein Datenbank-Backup.
- P25 enthielt Backup-/Restore-Domänenmodelle/Metadaten, aber keinen nachweisbaren, getesteten Datei-Backup-/Restore-Pfad für die SQLite-Produktivdatei.
- Für diesen P33-Lauf wurde **keine** Produktionsdatenbank gelesen oder verändert.

## Implementierung

### Neue Dateien
- `soc/backup.py` – eigenständiges Backup-/Restore-Modul (kein Import von `soc.db`/`soc.app`).
- `tests/test_p33_backup.py` – isolierte Pytest-Tests mit `tmp_path`/`monkeypatch` und `SOC_DATA_DIR` auf Temp-Pfad.
- `P33_BACKUP_RESTORE_REPORT.md` – dieser Bericht.

### `soc/backup.py` – Design/Verhalten
- **Abhängigkeiten:** nur `sqlite3`, `pathlib`, `hashlib`, `json`, `os`, `datetime`, `tempfile`, `shutil`, `argparse`, `secrets`, `cryptography.fernet`; Konfiguration über Environment und `soc.config` nur für Key-/Data-Dir-Fallback.
- **Backup-Erstellung (`create_backup`)**:
  - WAL-sicher über `sqlite3.Connection.backup()` in temporäre Datei im Backup-Verzeichnis.
  - Vorher optional `PRAGMA wal_checkpoint(PASSIVE)` (best effort), nicht als alleinige Konsistenzgrundlage.
  - Temporäre Dateien mit Modus `0600`; Backup-Verzeichnis mit `0700`; finale Datei atomar via `os.replace`.
  - Integritätsprüfung vor Freigabe: `PRAGMA integrity_check == ok` und `foreign_key_check` leer. Bei Fehler wird das Manifest als `invalid` markiert, kein gültiges Backup freigegeben, keine Rotation ausgelöst.
  - Manifest (`.manifest.json`, `0600`) enthält: `manifest_version`, `backup_id` (UTC-Zeitstempel + Zufall), `created_at`, `reason`, `db_path` (nur Dateiname), `schema_version` (aus `schema_meta`), `table_count`, `integrity_check`, `foreign_key_check`, `plaintext_sha256`, `stored_sha256`, `size`, `encryption` (`fernet`/`none`), `file`, `status`, `valid`, `offsite_copy`.
  - Verschlüsselung: nutzt `SOC_FERNET_KEY` oder `SOC_FERNET_KEY_PATH` bzw. `SOC_DATA_DIR/fernet.key`/`config.fernet_key()` falls verfügbar. Wenn kein Key verfügbar ist: Backup wird **unverschlüsselt** angelegt, Manifest markiert `encryption=none`; es wird nicht als verschlüsselt behauptet.
  - Offsite-Kopie optional in `SOC_BACKUP_OFFSITE_DIR`; Status wird als `disabled`, `copied` oder `failed` mit Fehlertext im Manifest protokolliert, niemals stillschweigend als Erfolg.
  - Retention: löscht nur freigegebene (`status=valid`) Backups älter als `SOC_BACKUP_RETENTION_DAYS`; **neueste gültige** Sicherung wird nie gelöscht; Löschungen werden im Audit-Log protokolliert.
  - Audit-Log JSONL (`0600`), eine Zeile pro Ereignis mit `ts`, `event`, `backup_id`, `status`, `detail`; keine Passwörter/Tokens/PII/Secrets.

- **Auflisten (`list_backups`)**: liefert Manifeste inkl. ungültiger Backups mit Status.

- **Verifikation (`verify_backup`)**:
  - Prüft Dateiexistenz, `stored_sha256`, entschlüsselt bei Bedarf in temporäre Kopie, prüft `plaintext_sha256`, führt erneut `integrity_check` und `foreign_key_check` auf temporärer Kopie aus.
  - Liefert `status` `valid`/`invalid` mit Details; überschreibt niemals das Original.

- **Restore (`restore_backup`)**:
  - Standard: nur in isoliertes Zielverzeichnis (`production=False`), schreibt eine Restore-Datei im Zielverzeichnis; modifiziert keine Dateien außerhalb des Zielpfads.
  - `production=True` nur mit `SOC_BACKUP_RESTORE_PRODUCTION_ENABLED=1` **und** übereinstimmendem `SOC_BACKUP_RESTORE_APPROVAL_TOKEN`; sonst `status=refused`.
  - Vor Freigabe: `verify_backup` + Schema-Version aus Backup gegen Manifest prüfen; bei Mismatch oder Integritätsfehler Abbruch ohne Zielmodifikation.
  - Anwendungstest nach Wiederherstellung: `PRAGMA integrity_check`, `foreign_key_check`, `schema_meta` vorhanden, `schema_meta.version` lesbar.
  - Bei `production=True`: vorhandene Ziel-DB vor Ersetzung als `.pre-restore-...` sichern; nach erfolgreichem Test atomar `os.replace`; bei Fehler Wiederherstellung der gesicherten Originaldatei. Kein fehlerhaftes Backup überschreibt das letzte funktionierende Backup.
  - Restore-Ereignisse im Audit-Log (`restore_refused`/`restore_failed`/`restore_completed`).

- **CLI** (`python -m soc.backup`): `--create --reason ...`, `--list`, `--verify ID`, `--restore ID --target DIR [--production --approval-token ...]`. Keine Produktions-Defaults für Freigaben.

## Environment-Variablen

| Variable | Default | Wirkung |
|---|---|---|
| `SOC_BACKUP_DIR` | `$SOC_DATA_DIR/backups` | Speicherort für Backup-Dateien und Manifeste |
| `SOC_BACKUP_ENABLED` | `1` | Deaktiviert Backup-Erstellung bei `0` |
| `SOC_BACKUP_RETENTION_DAYS` | `30` | Löscht gültige Backups älter als N Tage; neuestes gültiges bleibt erhalten |
| `SOC_BACKUP_ENCRYPTION` | `1` | Aktiviert Fernet-Verschlüsselung, wenn Key verfügbar |
| `SOC_BACKUP_OFFSITE_DIR` | leer | Optionales Offsite-Zielverzeichnis; leer = deaktiviert |
| `SOC_BACKUP_RESTORE_PRODUCTION_ENABLED` | `0` | Produktions-Restore nur bei explizit `1` |
| `SOC_BACKUP_RESTORE_APPROVAL_TOKEN` | leer | Erforderliches Token für Produktions-Restore |
| `SOC_BACKUP_AUDIT_LOG` | `$SOC_BACKUP_DIR/backup-audit.jsonl` | Optionaler Pfad für Audit-JSONL |
| `SOC_DATA_DIR` | aus `soc.config` | Basis für Default-Backup-/Key-Pfade |
| `SOC_FERNET_KEY` | leer | Optionaler Fernet-Key; kein fester Secret im Code |
| `SOC_FERNET_KEY_PATH` | `$SOC_DATA_DIR/fernet.key` | Optionaler Key-Dateipfad |

## Befehle

```bash
# Tests (isoliert)
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p33-backup-tests python -m pytest -q tests/test_p33_backup.py

# CLI Beispiele (keine Produktionsfreigabe voreingestellt)
PYTHONPATH=. python -m soc.backup --create --reason "manual"
PYTHONPATH=. python -m soc.backup --list
PYTHONPATH=. python -m soc.backup --verify <BACKUP_ID>
PYTHONPATH=. python -m soc.backup --restore <BACKUP_ID> --target /tmp/restore-test
# Produktion nur explizit:
# SOC_BACKUP_RESTORE_PRODUCTION_ENABLED=1 SOC_BACKUP_RESTORE_APPROVAL_TOKEN=<TOKEN> \
#   PYTHONPATH=. python -m soc.backup --restore <BACKUP_ID> --target /pfad/zum/datenverzeichnis --production --approval-token <TOKEN>
```

## Testergebnisse (exakt ausgeführt)

Ausgeführt im Worktree `/home/alexander1981/soc-platform-p33`:

```text
$ PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p33-backup-tests python -m pytest -q tests/test_p33_backup.py
.......                                                                  [100%]
=============================== warnings summary ===============================
../.local/lib/python3.11/site-packages/fastapi/testclient.py:1
  /home/alexander1981/.local/lib/python3.11/site-packages/fastapi/testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
7 passed, 1 warning in 0.47s
```

## RPO/RTO

- **RPO:** nicht produktiv gemessen.  
- **RTO:** nicht produktiv gemessen.  
- **Begründung:** Es wurde kein produktiver Restore durchgeführt und keine Produktionsdatenbank verwendet. Die isolierten Tests prüfen nur Korrektheit/Integrität, nicht produktive Wiederanlaufzeit.
- **Messmethode (für spätere produktionsnahe Messung):** In isolierter Staging-Umgebung mit repräsentativer DB-Größe Backup-Zeitpunkt (`created_at`) und erfolgreichem Restore-Abschluss inkl. Anwendungstest protokollieren; RPO = Zeit zwischen letztem gültigen Backup und Ausfallzeitpunkt, RTO = Zeit vom Restore-Start bis erfolgreichem Anwendungstest. Werte erst nach realer Messung berichten.

## Einschränkungen / Risiken
- **Kein Offsite-Backup ohne Konfiguration:** Ohne `SOC_BACKUP_OFFSITE_DIR` bleibt Offsite-Status `disabled`; kein externer Schutz gegen Host-/Datenträgerverlust.
- **Keine produktive Freigabe ohne Token/Flag:** Produktions-Restore ist standardmäßig verweigert (`SOC_BACKUP_RESTORE_PRODUCTION_ENABLED=0`).
- **Kein automatischer Scheduler:** Das Modul stellt Erstellung/Verifikation/Restore bereit; regelmäßige Ausführung muss extern geplant werden.
- **Key-Management extern:** Verschlüsselung ist nur so sicher wie der Fernet-Key-Schutz; bei fehlendem Key wird bewusst unverschlüsselt gesichert und im Manifest markiert.
- **Keine Produktions-DB-Mutation im Test:** Tests nutzen nur temporäre SQLite-Dateien.
- **Audit-Log ist lokal:** JSONL bietet Nachvollziehbarkeit, aber keine Manipulationssicherheit gegen privilegierten Host-Zugriff.
