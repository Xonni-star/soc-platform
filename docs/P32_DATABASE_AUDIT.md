# P32 – Datenbank-Audit

**Stand:** 2026-11-29 · **Branch:** `feature/p32-system-integration-production-readiness`
**Grundlage:** `FACTS.md`/`facts.json`, `soc/db.py`, `data/soc.sqlite3`. Die Tabellenzählung
erfolgte mit isoliertem `SOC_DATA_DIR` (`/tmp/opencode/p32-inventory`); die Produktivdatei
wurde ausschließlich für Dateiattribute und Hash herangezogen. Es wurden keine
Schemaänderungen oder Migrationen durchgeführt.

## 1. Schema und Tabellenbestand

- `SCHEMA_VERSION = 29` in `soc/db.py`; `init_db()` schreibt am Ende
  `schema_meta['version'] = '29'`.
- **528 Tabellen** ohne die SQLite-internen Tabellen.
- Verteilung nach Tabellenpräfix:

| Präfix | Tabellen | Präfix | Tabellen |
|---|---:|---|---:|
| `core` | 133 | `p22` | 51 |
| `p16` | 12 | `p24` | 41 |
| `p17` | 13 | `p25` | 51 |
| `p18` | 11 | `p26` | 43 |
| `p19` | 10 | `p27` | 43 |
| `p20` | 17 | `p30` | 43 |
| `p21` | 17 | `p31` | 43 |

- P30 umfasst 43 `p30_*`-Tabellen, P31 umfasst 43 `p31_*`-Tabellen.
- Die Summe der aufgelisteten Gruppen ergibt 528; es sind keine weiteren
  Nicht-Systemtabellen in der Zählung enthalten.

## 2. Migrationen

- `init_db()` führt die Schemata in fester Reihenfolge aus: `SCHEMA`, `SCHEMA6`
  bis `SCHEMA27`, danach `SCHEMA28` und `SCHEMA29`; anschließend folgen
  Spalten-/Indexanpassungen (`_ensure_columns`, `CREATE INDEX IF NOT EXISTS`),
  das Setzen von `schema_meta`, Seed-Funktionen und die Initialisierung des
  Admin-Benutzers.
- `SCHEMA28` beginnt mit `p30_sources`, `SCHEMA29` mit `p31_settings`. Beide
  Blöcke enthalten ausschließlich `CREATE TABLE IF NOT EXISTS` bzw.
  `CREATE INDEX …`; in diesen Blöcken gibt es kein `DROP`, `DELETE`,
  `ALTER TABLE` oder `UPDATE`. Die Erweiterungen sind damit **additiv**;
  frühere Schemata bleiben unverändert.
- Die Ausführung von `init_db()` ist gleichwohl kein reiner Leerlauf: Sie
  ergänzt Spalten/Indizes, setzt die Versionsmetadaten und führt Seeds aus.
  Vor jeder Ausführung gegen eine bestehende Datenbank ist daher eine
  Dateikopie erforderlich (siehe Abschnitt 5).

## 3. Produktivdatenbank – Ist-Zustand

| Merkmal | Wert |
|---|---|
| Pfad | `data/soc.sqlite3` |
| Größe | 610304 Bytes |
| SHA-256 | `3356c0d59acafe9eb1331e89af7b3433466ac09772b0d3392038f67c2b6a2af4` |
| Modus | `0644` |

**Befund:** Der Modus `0644` erlaubt anderen lokalen Benutzern und Prozessen
das Lesen der Datenbankdatei, die Audit-, Identitäts- und Betriebsdaten
enthält. Empfehlung: `chmod 600 data/soc.sqlite3`. Die Datei wurde im Rahmen
von P32 nicht verändert; die Empfehlung ist nicht umgesetzt.

## 4. Früherer P30-Zwischenfall

- Die Produktivdatenbank wurde versehentlich **additiv von Schema 27 auf
  Schema 28 migriert**.
- Der ursprüngliche SHA-256 war
  `4595de21610c936d1cb74ba9ea099aa1a52b5be52f9854b397064b66d6e69154`.
- Dieser Originalzustand ist **nicht wiederherstellbar**; es wurde kein
  Backup gefunden. Der Umfang etwaiger inhaltlicher Veränderungen lässt sich
  anhand der vorliegenden Fakten nicht beziffern und wird hier nicht
  spekuliert.
- P31 hat die Datei nicht verändert. Der aktuelle Hash ist der in Abschnitt 3
  genannte Wert.
- Der Zwischenfall bleibt ein offener Punkt; er ist nicht durch die
  Additivität der Schemata SCHEMA28/SCHEMA29 "geheilt".

## 5. Grenzen und offene Punkte

- SQLite ist auf **einen zentralen Writer** ausgelegt; parallele schreibende
  Prozesse sind nicht als Betriebsmodus belegt.
- Es gibt keine belegte externe Datenbankanbindung und keinen
  Produktiv-Restore; Details siehe `docs/P32_BACKUP_RECOVERY.md`.
- Offene Punkte: Dateimodus `0644`, nicht wiederherstellbarer Originalzustand
  aus dem P30-Zwischenfall, fehlende Backup-Kopie. Es werden keine
  Wiederherstellungszeiten oder Verfügbarkeitsziele behauptet.
