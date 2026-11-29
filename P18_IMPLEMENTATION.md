# P18 – SOC Asset Intelligence, CMDB & EASM: Implementierung

## Ziel
Ein vollständiges Asset- und Exposure-System, das Configuration Items, Abhängigkeiten,
Änderungen, Discovery-Funde, Exposures und Risiken aus vorhandenen SOC-Daten korreliert.
Keine Mockups, keine funktionslosen Oberflächen und keine vorgetäuschten Integrationen.

## Umgesetzte Dateien
| Datei | Inhalt |
|---|---|
| soc/db.py | SCHEMA_VERSION 18, SCHEMA18 mit 11 Tabellen, _seed_assets() |
| soc/config.py | ASSET_OUTBOUND_ALLOWED = False, Import-/CI-Grenzen |
| soc/iam_catalog.py | 7 assets.*-Berechtigungen, Rollenbundle, kritische Rechte |
| soc/asset_intel.py | CMDB, Relationen, Sync, Quellen, Imports, Exposures, Abgleich, Lücken, Berichte, Audit |
| soc/routers/assets.py | API /api/assets/* mit RBAC, strikten Modellen und Fehlercodes |
| soc/app.py | Router und WebSocket-Kanal assets |
| static/index.html | Hauptnavigation SOC ASSET INTELLIGENCE mit 20 Bereichen |
| static/js/app.js | 20 echte Views, data-ass-Aktionen, Formulare, Delegation |
| static/css/soc.css | Statusfarben und Formularfelder |
| tests/test_phase18.py | 17 isolierte PHASE18-Tests |
| pytest.ini | Marker phase18 |

## Funktionsweise
1. Vorhandene Assets aus assets werden in die CMDB synchronisiert und als verifiziert markiert,
   weil sie aus einer echten lokalen Quelle stammen.
2. CIs können manuell angelegt und geändert werden; jede Änderung erzeugt eine Historie mit
   altem Wert, neuem Wert, Actor, Zeit und Begründung.
3. Abhängigkeiten werden mit Zyklusprüfung gepflegt; die Service Map zeigt nur echte Kanten.
4. Discovery-Quellen werden vorbereitet, bleiben aber deaktiviert und nicht verifiziert.
5. Nicht vertrauenswürdige JSON-Importe werden validiert; unbekannte Felder, ungültige IPs
   und zu große Mengen werden abgelehnt. Funde bleiben unverifiziert.
6. Exposures werden aus vulnerabilities, network_connections, events und Importfunden abgeleitet.
7. Der Abgleich matched nach IP oder Name; ohne Treffer bleibt der Fund unmatched und wird
   in den Coverage Gaps ausgewiesen. Übernahme als CI bleibt unverifiziert.
8. Vulnerabilities, Netzwerkverbindungen und Risikoprofile aus P8/P11 werden mit CIs korreliert.
9. Berichte und Exporte sind echte Downloads; alle Aktionen landen im zentralen audit_log
   und zusätzlich in p18_audit_events.
