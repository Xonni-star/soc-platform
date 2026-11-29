# P16 – SOC CYBER RANGE: Implementierung

## Ziel

Eine eigenständige, sichere Cyber Range innerhalb des vorhandenen SOC zur
Detection-Validierung. Es werden ausschließlich harmlose, synthetische und
reproduzierbare Ereignisse erzeugt. Es gibt keine echten Angriffe, keine
fremden IPs, keine destruktiven Payloads und keinen unkontrollierten
Netzwerkzugriff.

## Umgesetzte Dateien

| Datei | Inhalt |
|---|---|
| `soc/db.py` | `SCHEMA_VERSION = 16`, `SCHEMA16` mit 12 Tabellen, `_seed_range()` mit 8 Szenarien, 8 Regeln, 8 MITRE-Techniken und 6 Isolationseinstellungen |
| `soc/config.py` | P16-Grenzwerte; Egress und destruktive Aktionen hart `False`, `simulated_only = True`, TEST-NET-Netze |
| `soc/iam_catalog.py` | 6 neue Berechtigungen `range.*` und Rollenzuordnung |
| `soc/cyber_range.py` | Service: Szenarien, Regeln, Start/Abbruch, Ground Truth, Validierung, Metriken, Matrix, Timeline/Replay, Reports, Audit |
| `soc/routers/range.py` | API unter `/api/range/*`, strikte Pydantic-Modelle, RBAC, Fehlercodes, Audit |
| `soc/app.py` | Router-Registrierung und WebSocket-Zuordnung `"range": "range.view"` |
| `static/index.html` | neue Hauptnavigation `SOC CYBER RANGE` mit 18 Bereichen |
| `static/js/app.js` | 18 Views, `data-rng`-Aktionen, Modal-Formulare, zentrale Delegation |
| `static/css/soc.css` | Statusfarben für TP/FP/FN, abgeschlossene und abgebrochene Läufe |
| `tests/test_phase16.py` | 15 isolierte `PHASE16-*`-Tests |
| `pytest.ini` | Marker `phase16` |

## Funktionsweise

1. Ein autorisierter Benutzer startet ein freigegebenes Szenario mit Begründung.
2. Der Service prüft die Isolation (Egress aus, destruktive Aktionen aus,
   `simulated_only` an) und die Grenzen für parallele Läufe und Eventanzahl.
3. Es wird ein eindeutiger Lauf mit `run_uid`, `seed`, `namespace =
   PHASE16-RANGE:<run_uid>` und Actor angelegt.
4. Vor der Simulation werden erwartete Detections (Ground Truth) mit Regel-ID,
   MITRE-Technik, Severity, Fenster und Begründung persistiert.
5. Für jedes Szenario werden synthetische Marker-Events mit Quell-IP aus RFC
   5737 TEST-NET, simulierten Hosts und `is_demo=1` erzeugt. Es werden keine
   Pakete gesendet und keine Dateien ausgeführt.
6. Die **bestehende** Bedingungslogik `detection._condition_matches()` aus P4
   wird angewendet. Es existiert keine zweite Detection Engine.
7. Jeder Treffer erzeugt kontrolliert einen Alert mit `is_demo=1`, Run-ID in
   `reason` und `correlation_id = namespace`. Es werden keine SOAR-Aktionen
   ausgeführt.
8. TP/FP/FN/TN, Precision, Recall, F1, echte Auswertungslatenz, Coverage und
   Alert-Erfolgsquote werden aus den persistierten Ergebnissen berechnet.
9. Jede Änderung und jeder Lauf wird im zentralen `audit_log` mit Actor, IP,
   Zeitpunkt, Objekt, alt/neu und Begründung dokumentiert.

## Nicht Bestandteil von P16

- keine VM-/Container-Orchestrierung, kein Hypervisor, keine Netzwerk-Appliance;
- keine echten Schadprogramme, Exploits oder Angriffe gegen fremde Systeme;
- keine automatische Regelanpassung produktiver P4-Regeln;
- keine KI-Entscheidungen oder KI-Schreibzugriffe;
- keine echten Mail-, Web- oder Cloud-Integrationen.
