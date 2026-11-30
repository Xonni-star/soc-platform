# P33 – Datenbank-Härtung, Integritäts-Gates und Health-Probes

## Baseline (vor dieser Änderung)

- Dateimodi: Datenverzeichnis `0755`, Datenbankdatei und Secret-Dateien `0644`. Es gab keine rekursive Korrektur und keine Modus-Prüfung beim Start.
- Schema: `schema_meta.version = 3` in der bestehenden Installation, während der Code `SCHEMA_VERSION = 29` erwartet. Ein Startup prüfte diese Differenz nicht.
- Integrität: Es gab weder `PRAGMA integrity_check` noch `PRAGMA foreign_key_check` beim Start. Eine beschädigte Datenbank wurde einfach geöffnet.
- Migration: `init_db()` lief direkt aus dem Lifespan, ohne Vorab-Backup und ohne Wiederherstellung bei Fehlern.
- Verbindung: `connect()` setzte nur `foreign_keys=ON`, `journal_mode=WAL` und `busy_timeout=30000`. `synchronous`, `secure_delete`, `wal_autocheckpoint`, `journal_size_limit` und ein Checkpoint fehlten.
- Health: nur `/api/health` mit statischem `{"status": "ok", "version": "1.1.0"}`; keine Trennung von Liveness und Readiness, kein Datenbankzugriff in der Readiness.

## Implementierung

Neu: `soc/db_hardening.py` (importiert bewusst **nicht** `soc.db`, um Zyklen zu vermeiden).

- `prepare_data_directory(path)`: korrigiert das Datenverzeichnis und alle Unterverzeichnisse rekursiv auf `0700`, die vorhandene Datenbank (`soc.sqlite3` inkl. `-wal`/`-shm`) sowie `jwt.secret`, `fernet.key`, `ingest-token.txt` und `emergency-code.txt` auf `0600`. Es werden keine Dateien und keine Secrets angelegt. Rückgabe: Dict `{Pfad: Modus}` nur für tatsächlich geänderte Pfade.
- `configure_connection(con, read_only=False)`: setzt `foreign_keys=ON`, `busy_timeout=30000`, `synchronous=FULL`, `secure_delete=ON` sowie für schreibende Verbindungen `journal_mode=WAL`, `wal_autocheckpoint=1000` und `journal_size_limit=67108864`. Idempotent. Bei `read_only=True` werden die Schreib-PRAGMAs ausgelassen, statt einen `OperationalError` zu provozieren. Unbekannte PRAGMAs ignoriert SQLite selbst; Fehler werden nicht durch einen breiten `except` verschleiert.
- `integrity_report(con)`: führt echte `PRAGMA integrity_check`, `PRAGMA foreign_key_check` und `PRAGMA schema_version` aus und liefert `{integrity_check, foreign_key_check, schema_version, ok}`. Bei einer nicht lesbaren Seite wird der echte SQLite-Fehlertext zurückgegeben, nicht ein erfundener Wert.
- `checkpoint(con, mode="TRUNCATE")`: erlaubt nur `PASSIVE`, `FULL`, `RESTART`, `TRUNCATE` und gibt das echte Ergebnis von `PRAGMA wal_checkpoint(...)` zurück. Der Modus ist eine Whitelist, keine SQL-Interpolation.
- `pre_migration_backup(db_path, backup_dir=None)`: nutzt die Online-Backup-API `sqlite3.Connection.backup()` über eine read-only-URI. Ziel: `pre-migration-<UTC-Zeitstempel>-<Zufall>.sqlite3` mit `0600` im Unterverzeichnis `backups`. Es wird keine Datei kopiert, solange ein Writer aktiv ist; die Quelle wird nicht stillgelegt.
- `verify_and_migrate(db_path, migrate_fn, *, expected_version, allow_migration=True, backup_dir=None, require_integrity=None, backup_before_init=None)`:
  - frische DB: `migrate_fn()` ohne Backup, danach Integritätsprüfung; bei Fehler Exception;
  - vorhandene DB: Integritätsprüfung vor jeder Migration. Bei ungültiger DB wird nicht migriert und – wenn `DB_REQUIRE_INTEGRITY=1` – mit klarer Meldung abgebrochen;
  - `schema_meta.version` fehlt => `0`. Bei `version < expected_version` und erlaubter Migration: Online-Backup, `migrate_fn()`, erneute Integritätsprüfung. Bei Fehler wird das Backup per temporärer Kopie und `os.replace()` atomar zurückgespielt (`restored=True`) und eine `MigrationError` mit ursprünglicher Ursache geworfen. Das Backup wird nie vor der erfolgreichen Prüfung gelöscht;
  - bei `version == expected_version` wird `migrate_fn()` weiterhin ausgeführt (idempotente Schemata/Seeds), mit Backup nur, wenn Migration erlaubt und `SOC_DB_BACKUP_BEFORE_INIT=1` gilt;
  - bei `version > expected_version` wird nicht rückmigriert.
  - Pfade werden ausschließlich über `sqlite3.connect()`/URI und SQL-Parameter übergeben; nirgends werden Pfade in SQL-Strings interpoliert.

Integration:

- `soc/db.py::connect()` ruft zusätzlich `db_hardening.configure_connection(con)`.
- `soc/db.py::init_db()` führt nach den Seeds `PRAGMA optimize` in der bestehenden Transaktion und – erst nach dem Commit auf einer eigenen Verbindung – `PRAGMA wal_checkpoint(TRUNCATE)` aus. Der Checkpoint innerhalb der offenen Schreibtransaktion würde sonst `database table is locked` liefern.
- `soc/app.py::lifespan` ruft `prepare_data_directory()` und `verify_and_migrate(...)` mit `db.init_db`, `db.SCHEMA_VERSION` und den drei neuen Konfigurationsschaltern; `db.init_db()` wird nicht zusätzlich direkt aufgerufen.
- Neue Endpunkte: `/api/health/live` liefert ohne jeden Datenbankzugriff `{"status": "ok"}`; `/api/health/ready` öffnet eine echte DB-Verbindung und führt `integrity_report()` aus. Antwort `{"status": "ready", "integrity": "ok"}` oder HTTP 503 mit `{"status": "unavailable", "integrity": "failed"|"unavailable"}`. Keine Auth, keine Secrets, keine externen Dienste.

## Environment-Variablen

| Variable | Default | Wirkung |
| --- | --- | --- |
| `SOC_DB_MIGRATION_ENABLED` | `1` | Erlaubt Migration bei `schema_meta.version < SCHEMA_VERSION` und das Backup bei `init_db()`. |
| `SOC_DB_BACKUP_BEFORE_INIT` | `1` | Erzeugt vor dem idempotenten `init_db()` ein Online-Backup, sofern die DB-Datei bereits existiert. |
| `SOC_DB_REQUIRE_INTEGRITY` | `1` | Bricht den Start bei fehlgeschlagener Integritätsprüfung ab. Bei `0` startet die Anwendung weiter, migriert aber weiterhin nicht. |

Die Variablen werden am Ende von `soc/config.py` zu `DB_MIGRATION_ENABLED`, `DB_BACKUP_BEFORE_INIT` und `DB_REQUIRE_INTEGRITY` ausgelesen.

## Reale Testergebnisse

Ausgeführt im Branch `feature/p33-production-hardening-enterprise-readiness` auf Basis `54c1f12`, ohne Netzwerkzugriff und ohne Berührung der Produktivdatenbank.

### P33-Datenbanktests

Befehl:

```
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p33-db-tests python -m pytest -q tests/test_p33_database.py
```

Ausgabe (exakt):

```
.......                                                                  [100%]
=============================== warnings summary ===============================
../.local/lib/python3.11/site-packages/fastapi/testclient.py:1
  /home/alexander1981/.local/lib/python3.11/site-packages/fastapi/testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
7 passed, 1 warning in 13.73s
```

### API-Regressions-Smoke-Test

Befehl:

```
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p33-smoke python -m pytest -q tests/test_api.py
```

Ausgabe (exakt):

```
........                                                                 [100%]
=============================== warnings summary ===============================
../.local/lib/python3.11/site-packages/fastapi/testclient.py:1
  /home/alexander1981/.local/lib/python3.11/site-packages/fastapi/testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
8 passed, 1 warning in 12.10s
```

### Vollständige Suite (zusätzliche Regressionprüfung)

Befehl:

```
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p33-full python -m pytest -q
```

Ausgabe (exakt):

```
........................................................................ [ 12%]
........................................................................ [ 25%]
........................................................................ [ 37%]
........................................................................ [ 50%]
........................................................................ [ 62%]
........................................................................ [ 75%]
........................................................................ [ 87%]
.....................................................................    [100%]
=============================== warnings summary ===============================
../.local/lib/python3.11/site-packages/fastapi/testclient.py:1
  /home/alexander1981/.local/lib/python3.11/site-packages/fastapi/testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
573 passed, 1 warning in 714.21s (0:11:54)
```

Die einzige Warnung ist die bereits in der Baseline vorhandene Starlette-Warnung. Es gibt keine `skip`- oder `xfail`-Markierungen.

## Betriebsempfehlungen

- `SOC_DB_REQUIRE_INTEGRITY=1` und `SOC_DB_BACKUP_BEFORE_INIT=1` in Produktion belassen. Ein Abbruch beim Start ist bevorzugt gegenüber dem Betrieb auf einer beschädigten Datenbank.
- Vor größeren Releases einen zusätzlichen externen, zeitgestempelten Backup-Kopierlauf einrichten. Die automatischen `pre-migration-*.sqlite3`-Dateien liegen unter `SOC_DATA_DIR/backups` und werden bewusst nie automatisch gelöscht; ihre Rotation muss extern (Backup-Retention) erfolgen.
- Kubernetes: `/api/health/live` als Liveness-Probe (kein Datenbankzugriff), `/api/health/ready` als Readiness-Probe. Bei `503` bleibt das Pod aus dem Service genommen, bis SQLite wieder lesbar und konsistent ist.
- Dateirechte zusätzlich auf Container-/systemd-Ebene absichern (`UMask=0077`/`fsGroup`), damit bereits die erste Anlage der Datenbank nicht kurzzeitig `0644` sichtbar ist.
- `PRAGMA integrity_check` ist ein Vollscan. Die Readiness-Probe daher nicht im Sekundentakt aufrufen; ein Intervall von 30–60 s ist ausreichend.
- Migrationen mit `SOC_DB_MIGRATION_ENABLED=0` nur nach manuell geprüftem Backup durchführen, wenn ein kontrolliertes Wartungsfenster nötig ist.

## Einschränkungen

- SQLite ist ein Single-Writer-System: WAL erlaubt parallele Leser, aber nur einen Schreiber. `busy_timeout=30000` wartet bis zu 30 s auf die Schreibsperre, ersetzt aber kein Queueing auf Anwendungsebene.
- Es findet **keine automatische Produktivmigration ohne Backup** statt: Bei `version < expected` und erlaubter Migration wird immer zuerst online gesichert; bei `allow_migration=0` bleibt die alte Version erhalten.
- Das Online-Backup ist eine logisch konsistente SQLite-Kopie, kein blockweises Image und kein Ersatz für ein externes, versioniertes Backup. Es liegen keine Produktionsdaten im Repository.
- `prepare_data_directory()` korrigiert nur vorhandene, bekannte Dateien. Nachträglich von SQLite neu erzeugte `-wal`/`-shm`-Dateien werden erst beim nächsten Start korrigiert.
- `integrity_report()` kann bei einer schwer beschädigten Datei einen SQLite-Fehlertext statt einer Zeilenliste liefern; `ok` ist dann `false`. Die Prüfung ersetzt keine Diagnose mit `sqlite3 .recover`.
- `version > expected_version` wird nicht rückmigriert; Readiness bleibt in diesem Fall grün, sofern die Integrität stimmt.
