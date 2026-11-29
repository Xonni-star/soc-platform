# P20 – Architektur: SOC Email Security & Phishing Intelligence Center

## Ziel
E-Mail-Nachrichten, Header, Anhänge, URLs, Absender, Empfänger, Benutzeraktivitäten und Kampagnen
lokal analysieren und mit dem bestehenden SOC korrelieren. Es entsteht kein zweites SIEM, keine
zweite Detection-Engine und kein Mail-Gateway-Ersatz.

## Grenzen
- Kein Postfachzugriff (IMAP/POP3/Graph API) und kein Mailversand (SMTP).
- Kein URL-Abruf: `EMAIL_URL_FETCH_ENABLED = False`; URLs werden nur normalisiert und bewertet.
- Keine Anhangsausführung und keine Dateiablage: Anhänge werden im Speicher gehasht.
- Keine externen Provider, keine KI-Entscheidungen und keine vorgetäuschten Integrationen.
- Keine produktiven Response-Änderungen: P20 erzeugt nur lokale Markierungen, Dry-Runs und Freigaben.

## Datenfluss
1. EML oder strukturierte Nachricht wird über `/api/email/messages` mit Begründung aufgenommen.
2. `soc/email_intel.py` parst Header und MIME-Teile mit der Python-Standardbibliothek.
3. HTML wird über einen White-List-Parser zu Text reduziert; `script`, `iframe`, `form`, `svg` u. a.
   werden verworfen. Prompt-Injection-Muster werden entfernt und protokolliert.
4. Geheimnisartige Werte (Token, Passwort, Cookie, Authorization, API-Key) werden maskiert.
5. URLs werden klassifiziert: private Ziele, IP-Literale, unzulässige Schemata, Shortener und
   Punycode werden markiert; ein Netzwerkzugriff findet nicht statt.
6. Risiko, Klassifikation und Findings entstehen aus nachvollziehbaren Faktoren.
7. Bei hohes Risiko wird ein normales `events`-Ereignis mit `source = PHASE20-EMAIL` erzeugt und
   von der bestehenden P4-Engine (`detection._condition_matches`) sowie SOAR aus P10 ausgewertet.
8. P7-IOC-Treffer, P3/P19-Identitäten, lokale Login-/Auth-Daten und P18/P11-Kontexte werden korreliert.
9. Änderungen landen im zentralen `audit_log` und zusätzlich in `p20_audit_events`.

## Wiederverwendung
| Phase | Nutzung in P20 |
|---|---|
| P4 | `events`, `detection_rules`, `rule_executions`, `alerts` |
| P7 | `iocs`, `threat_feeds` |
| P6 | `incidents` über die Detection-Engine |
| P10 | `soar_rules`, `soar_executions` |
| P11 | Risikokontext der korrelierten Identität |
| P18 | Asset-/CMDB-Kontext über gemeinsame Identifikatoren |
| P19 | `p19_identities` als Risikoquelle für Empfänger und Absender |

## Eigenständigkeit
Es gibt keine Verbindung zur SecurityOps Platform. Alle Tabellen, Routen, Berechtigungen und
Frontend-Views gehören zum eigenen SOC. Die produktive Datenbank bleibt unverändert.
