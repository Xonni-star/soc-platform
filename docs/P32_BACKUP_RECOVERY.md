# P32 – Backup und Wiederherstellung

**Stand:** 2026-11-29 · **Branch:** `feature/p32-system-integration-production-readiness`
**Grundlage:** `FACTS.md`/`facts.json`, tatsächliche Dateien unter `data/`,
früherer P30-Zwischenfall. Es wurde **kein Backup angelegt, keine
Wiederherstellung durchgeführt und kein Produktiv-Restore getestet**.

## 1. Tatsächlich vorhandene Dateien

| Datei | Modus | Größe | Anmerkung |
|---|---:|---:|---|
| `data/soc.sqlite3` | `0644` | 610304 Bytes | SHA-256: `3356c0d59acafe9eb1331e89af7b3433466ac09772b0d3392038f67c2b6a2af4` |
| `data/admin-bootstrap.txt` | `0600` | 51 Bytes | Secret-Datei, Inhalt wird hier nicht wiedergegeben |
| `data/emergency-recovery.txt` | `0600` | 127 Bytes | Secret-Datei, Inhalt wird hier nicht wiedergegeben |
| `data/fernet.key` | `0600` | 44 Bytes | Secret-Datei, Inhalt wird hier nicht wiedergegeben |
| `data/ingest-token.txt` | `0600` | 43 Bytes | Secret-Datei, Inhalt wird hier nicht wiedergegeben |
| `data/jwt.secret` | `0600` | 64 Bytes | Secret-Datei, Inhalt wird hier nicht wiedergegeben |

Secrets werden aus der Umgebung oder aus atomar erzeugten Dateien gelesen.
Die Datenbankdatei hat abweichend davon Modus `0644` (Befund, Empfehlung
`chmod 600`; nicht umgesetzt).

## 2. Backup-Status

- Im Repo wurde neben `data/soc.sqlite3` keine weitere Datenbank-, `.bak`-,
  `.dump`- oder Backup-Datei gefunden.
- Zum Erstellungszeitpunkt gab es **kein Git-Remote**. **Nachtrag 2026-11-29:**
  `origin = https://github.com/Xonni-star/soc-platform.git`; die Datenbank
  `data/soc.sqlite3` ist jedoch via `.gitignore` ausgeschlossen und wurde
  **nicht** gepusht. Ein Remote ist damit kein Datenbank-Backup.
- Es wurde **kein externes Backup** gefunden oder eingerichtet. Über Systeme
  außerhalb dieses Repos liegen keine Erkenntnisse vor; es wird nicht
  behauptet, dass Backups existieren.
- P25 (Business Continuity/DR) ist als Modul mit entsprechenden Tabellen und
  `BC_RESTORE_PRODUCTION_ENABLED = false` implementiert. Einträge in
  `p25_backup_jobs`, `p25_restore_points` oder `p25_restore_tests` sind
  Anwendungsdaten und **kein Nachweis** für tatsächliche Dateisicherungen oder
  erfolgreiche Restores.

## 3. P30-Zwischenfall

- Die Produktivdatenbank wurde versehentlich additiv von Schema 27 auf
  Schema 28 migriert.
- Original-Hash:
  `4595de21610c936d1cb74ba9ea099aa1a52b5be52f9854b397064b66d6e69154`.
- Der Originalzustand ist **nicht wiederherstellbar**; ein Backup wurde nicht
  gefunden. Über den Umfang konkreter Datenänderungen kann auf Grundlage der
  Fakten keine Aussage getroffen werden.
- P31 hat die Datei nicht verändert; der aktuelle Hash ist der in Abschnitt 1
  genannte Wert.

## 4. Wiederherstellung – aktuell nur lokal möglich

Eine Wiederherstellung kann derzeit **nur lokal aus einer vorhandenen
Dateikopie** erfolgen; es gibt keinen geprüften externen Restore-Pfad. Für
eine solche lokale Wiederherstellung gilt als **ungetestete Empfehlung**:

1. Dienst stoppen, damit der SQLite-zentrale Writer nicht parallel schreibt.
2. Kopie vor dem Überschreiben erneut prüfen: SHA-256 gegen den erwarteten
   Hash, Dateimodus, anschließend `SCHEMA_VERSION = 29` und 528 Tabellen
   (ohne SQLite-interne Tabellen).
3. Erst nach erfolgreicher Prüfung die Zieldatei ersetzen und den Dienst
   wieder starten; danach `schema_meta`-Version und Tabellenzahl erneut
   kontrollieren.
4. Secret-Dateien weiterhin mit Modus `0600` behandeln; die Datenbankdatei
   nach dem Restore auf `0600` setzen.

Für den P30-Zwischenfall ist dieses Vorgehen nicht anwendbar: Es existiert
keine Kopie des Originalzustands. Es gibt keine gemessene
Wiederherstellungszeit und keine bestätigte Wiederherstellung aus einem
externen Backup.

## 5. Empfehlungen (nicht umgesetzt)

- Vor jeder Schema- oder `init_db()`-Ausführung eine datierte Dateikopie
  mit SHA-256-Manifest erstellen; der P30-Zwischenfall zeigt die Notwendigkeit.
- Externe, versionierte Backups mit definiertem Aufbewahrungsort und
  Integritätsprüfung einrichten – **derzeit sind keine vorhanden**; diese
  Empfehlung ist kein Nachweis für bestehende Sicherungen.
- Regelmäßige Restore-Übungen in einer isolierten Umgebung durchführen und
  Ergebnis, Hash und Tabellenzahl protokollieren; bislang ist kein solcher
  Test belegt.
- `chmod 600 data/soc.sqlite3` umsetzen und den Modus in die
  Backup-/Restore-Prüfung aufnehmen.
- RPO/RTO oder Verfügbarkeitsziele nicht behaupten, solange keine
  Backup-Infrastruktur und keine Restore-Messung vorliegen.
