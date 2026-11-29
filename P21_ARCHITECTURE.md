# P21 – Architektur: SOC Web Security & Application Protection Center

## Ziel
OpenAPI-Spezifikationen, Endpunkte, Parameter, Authentifizierung, Header, Cookies, CORS und
Web-Risiken lokal zu analysieren und mit dem bestehenden SOC zu korrelieren. Es entsteht
weder eine zweite Detection-Engine noch eine zweite Response-Engine und kein aktiver Scanner.

## Grenzen
- Kein externer Spec-Abruf: `WEB_URL_FETCH_ENABLED = False`; keine URL, kein DNS und kein
  Netzwerkzugriff aus dem Importpfad.
- Keine `$ref`-Auflösung über das Netz und keine Ausführung von Schemaausdrücken.
- Kein aktives Scannen: `WEB_ACTIVE_SCANNING_ENABLED = False`.
- Keine produktive Response: `WEB_PRODUCTIVE_RESPONSE_ENABLED = False`; nur Dry-Runs und
  dokumentierte manuelle Freigaben.
- Keine externen Provider, keine KI-Entscheidungen und keine vorgetäuschten Integrationen.

## Datenfluss
1. Ein lokales OpenAPI-JSON-Dokument wird über `/api/web/specs` mit Begründung übergeben.
2. `soc/web_intel.parse_spec()` prüft Typ, Größe, Pfad-, Endpunkt-, Parameter- und
  Geheimnisgrenzen und normalisiert nur bekannte Felder.
3. Geheimnisartige Werte werden zu `[REDACTED]` maskiert; das Original wird nicht gespeichert.
4. `analyze()` bewertet Endpunkte regelbasiert und korreliert echte P7/P8/P11/P18/P19-Daten.
5. Bei hohem Risiko entsteht ein normales `events`-Ereignis (`PHASE21-WEB`), das von der
  bestehenden P4-Detection und P10-SOAR verarbeitet wird.
6. Findings werden dedupliziert und können mit Begründung entschieden werden.
7. Response-Dry-Runs werden mit zwei unabhängigen Freigaben auditiert; eine Umsetzung in
  WAF, Firewall, DNS oder Anwendung findet nicht statt.
8. Jede Mutation landet im zentralen `audit_log` und zusätzlich in `p21_audit_events`.

## Wiederverwendung
| Phase | Nutzung in P21 |
|---|---|
| P4 | `events`, `detection_rules`, `rule_executions`, `alerts`, `detection.evaluate_event()` |
| P7 | `iocs`, `threat_feeds` als lokale Trefferquelle |
| P8/P11 | `vulnerabilities` und `risk_assessments` als Schwachstellen-/Risikokontext |
| P10 | `soar_rules`, `soar_executions`, `soar.evaluate()` |
| P18 | `p18_ci` als CMDB-/Asset-Kontext inklusive `verified` |
| P19 | `p19_links`, `p19_identities` als Identitäts- und Risikokontext |
| P6 | Incidents ausschließlich über die bestehende Detection-Engine |

## Eigenständigkeit
Es gibt keine Verbindung zur SecurityOps Platform. Alle Tabellen, Routen, Berechtigungen und
Frontend-Views gehören zum eigenen SOC. Die produktive Datenbank bleibt unverändert.
