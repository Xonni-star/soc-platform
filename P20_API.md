# P20 – API (`/api/email`)

Die API hat 29 Pfade. Lesezugriffe benötigen `email.view`. Jede schreibende Operation verlangt
eine nicht leere Begründung (`reason`) und wird zentral auditiert. Strikte Pydantic-Modelle
verbieten unbekannte Felder (`extra="forbid"`).

## Leseendpunkte
| Pfad | Inhalt |
|---|---|
| `/overview` | Kennzahlen und Grenzen der lokalen Analyse |
| `/messages` | Nachrichten mit Status-, Text- und Risikofilter |
| `/messages/{message_uid}` | vollständige Nachricht inkl. Header, URLs, Anhänge, Findings, Events |
| `/headers` | nur auffällige Header |
| `/bodies` | sicherer Textkörper ohne aktive HTML-Inhalte |
| `/attachments`, `/hashes` | Anhangsmetadaten und SHA-256 |
| `/urls`, `/url-risk` | normalisierte URLs bzw. auffällige Ziele |
| `/senders`, `/recipients` | Absender- und Empfängerstatistik |
| `/identities`, `/activity` | P3/P19-Korrelation und lokale Aktivität |
| `/iocs`, `/threat-intel` | P7-Treffer und lokal gespeicherte IOCs/Feeds |
| `/detection`, `/events` | P4-Regelausführungen, Alerts, SOAR und verknüpfte Events |
| `/findings`, `/campaigns` | Befunde und Kampagnencluster |
| `/campaigns/{uid}/messages` | Nachrichten einer Kampagne |
| `/response-actions`, `/injections` | Response-Schritte und entfernte Anweisungen |
| `/audit`, `/settings` | Audit-Kette und Grenzwerte |

## Schreibend
| Methode | Pfad | Berechtigung |
|---|---|---|
| POST | `/messages` | `email.message.ingest` |
| POST | `/refresh` | `email.analyze` |
| PATCH | `/findings/{finding_uid}` | `email.analyze` |
| PATCH | `/campaigns/{campaign_uid}` | `email.campaign.manage` |
| POST | `/response-actions` | `email.response.manage` |
| POST | `/response-actions/{action_uid}/approve` | `email.response.manage` |
| POST | `/messages/{message_uid}/report` | `email.export` |
| POST | `/settings` | `email.settings.manage` |

## Fehlerverhalten
- `404` für unbekannte UIDs, `400` für ungültige Werte oder fehlende Vorbedingungen.
- `422` bei fehlender Begründung oder unbekannten Feldern.
- `403` bei fehlender Berechtigung; `401` ohne gültige Session.
- `dry_run=false` wird mit `400` abgelehnt: P20 führt keine produktiven Response-Aktionen aus.

## Beispiel
```json
POST /api/email/messages
{
  "source": "manual",
  "source_ref": "ticket-42",
  "subject": "Passwort verifizieren",
  "sender": "billing@example.invalid",
  "recipients": ["analyst@example.com"],
  "body_text": "Bitte melden Sie sich an und verifizieren Sie Ihr Passwort.",
  "reason": "PHASE20-Manual: lokale Phishing-Analyse"
}
```
