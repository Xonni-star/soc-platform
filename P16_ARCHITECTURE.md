# P16 – Architektur

## Schichten

```
UI (18 Views, data-rng)
   ↓ HTTP + JWT
Router /api/range (security.require, Pydantic strict, fail())
   ↓
Service soc/cyber_range.py
   ↓ nutzt
db.py (Schema 16) · detection._condition_matches() · detection/alerts · bridge · audit_log
```

## Wiederverwendung vorhandener Komponenten

| vorhandene Komponente | Nutzung in P16 |
|---|---|
| `detection._condition_matches()` | einzige Bedingungsauswertung für Simulationsregeln |
| `alerts` | kontrollierte synthetische Alerts, `is_demo=1`, `correlation_id` = Namespace |
| `mitre_techniques` / P16-Matrix | P16 pflegt eigene Technik-Tabelle, damit echte und simulierte Abdeckung getrennt bleiben |
| `quality_detection_reviews` (P15) | bleiben unangetastet; P16 erzeugt eigene Validierungsergebnisse |
| `audit_log` | zentrale Auditierung aller Läufe und Änderungen |
| `bridge.publish_sync` | UI-Benachrichtigung `kind=range`, `simulated=true` |
| `worker`/P4-Pipeline | wird nicht beschrieben; P16 schreibt nicht in `raw_events`/`events` |

## Isolation

- `config.RANGE_EGRESS_ALLOWED = False`, `RANGE_DESTRUCTIVE_ACTIONS_ALLOWED =
  False`, `RANGE_SIMULATED_ONLY = True` sind Konstanten, keine Umgebungsvariable.
- Die Datenbankspiegel `range.egress_allowed`, `range.destructive_actions_allowed`
  und `range.simulated_only` werden bei jedem Start erneut geprüft.
- Nur drei RFC-5737-Netzwerke sind erlaubt: `192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`. Jede Simulations-IP wird vor dem Lauf gegen diese Netze
  validiert.
- Events tragen im Payload `simulated=true`, `egress=false`, `destructive=false`.
- Der Replay liest nur persistierte Schritte; es werden keine Events erneut
  erzeugt oder versendet.
- `cancel_requested` wird im Simulationsloop vor jedem Event geprüft und beendet
  den Lauf mit `status=cancelled` und auditiertem Abschluss.

## Datenschutz und Integrität

- Keine echten Benutzerkonten, Hostnamen, IPs, Tokens oder Dateiinhalte.
- Hostnamen sind `range-*`; Benutzer sind `sim-*`.
- Keine externen Netzwerkaufrufe, keine Subprocess-Ausführung, kein Dateizugriff
  außerhalb der SOC-Datenbank.
- Das Modul importiert weder `socket`, `requests`, `httpx` noch `subprocess`.

## Grenzen

- Die Läufe sind kurz und synchron im FastAPI-Threadpool. Ein Abbruch wird durch
  das Flag im Loop wirksam; bei sehr kurzen Läufen kann der Lauf vor dem Abbruch
  enden. Das wird im UI als Status angezeigt und nicht als Erfolg dargestellt.
- `true_negative` zählt nur harmlose Events ohne zugehörige Erwartung und ohne
  Detection. Die aktuellen Szenarien enthalten keine solchen Events; der Wert
  ist daher 0 und wird nicht als Qualitätsaussage über echte Systeme verstanden.
