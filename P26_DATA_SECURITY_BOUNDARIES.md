# P26 – Daten- und Sicherheitsgrenzen

Stand: 2026-11-29  
Branch: `feature/p26-security-awareness-human-risk`

## 1. Zweck und Unabhängigkeit

P26 ergänzt die bestehende SOC-Installation um Security Awareness, Training,
Phishing-Simulation und erklärbares Human-Risk-Management. Es ist vollständig
unabhängig von der `SecurityOps Platform`. Es gibt keine gemeinsame Codebasis,
keine gemeinsame Datenbank und keine stilativen Integrationen.

Alle Daten stammen aus der lokalen SOC-Datenbank oder aus explizit übergebenen,
nicht vertrauenswürdigen lokalen JSON-Dokumenten. Es findet kein externer Fetch
statt.

## 2. Datenschutz by Design

- Mitarbeitende werden über pseudonyme `employee_ref` identifiziert. Klarnamen,
  E-Mail-Adressen, Telefonnummern und Token-ähnliche Werte werden maskiert.
- Es werden nur für Awareness und Training notwendige Felder gespeichert.
- Keine verdeckte Mitarbeiterüberwachung: alle importierten oder manuell
  erfassten Daten sind dokumentierte, nachvollziehbare Quellen.
- Keine automatische Bestrafung: Human-Risk-Scores sind erklärende Empfehlungen
  und erzeugen keine Disziplinarmaßnahmen, Sperren oder automatische Kündigung.
- `consents` und `governance-records` dokumentieren Zweck, Rechtsgrundlage und
  Aufbewahrung; fehlende Einwilligung erzeugt keine stillen Profile.
- Berichte und KI-Antworten enthalten keine Klartext-Kontaktdaten.

## 3. Transparenz und Erklärbarkeit

Human-Risk-Einträge müssen mindestens einen `explainable_factors`-Text und eine
Quellenangabe enthalten. Ein Score ohne dokumentierte Faktoren wird abgelehnt.
Die UI zeigt bei Risiko-, Schulungs- und Simulationsansichten aktiv an, dass die
Werte aus lokalen Dokumenten stammen und keine Verhaltensüberwachung ersetzen.

## 4. Phishing-Simulationen

- Simulationen sind ausschließlich vorbereitete Dry-Runs.
- `dry_run=1` und `external=0` sind hart gesetzt; `AWARENESS_PHISHING_SEND_ENABLED`
  ist `False`.
- Empfänger müssen `status=approved` haben; es werden keine realen Adressen
  gespeichert oder verwendet.
- Es werden keine echten Zugangsdaten erhoben. Vorlagen dürfen keine
  credential-sammelnden Felder oder echten Login-Links enthalten.
- Zwei verschiedene Freigaber, nicht der Antragsteller, müssen eine Simulation
  freigeben. Doppelte Freigaben durch dieselbe Person werden abgelehnt.
- Eingehende Phishing-Meldungen werden triagiert, aber nie automatisch gegen
  Personen oder Konten durchgesetzt.

## 5. Kommunikation

`AWARENESS_EXTERNAL_COMMS_ENABLED` ist `False`. Benachrichtigungen werden nur
als lokale Entwürfe mit `delivery_status = nicht versendet` gespeichert. Es gibt
keinen SMTP-, SMS-, Teams-, Slack- oder Webhook-Versand und keine emitterenden
Scheduler.

## 6. KI-Grenzen

`AWARENESS_EXTERNAL_AI_ENABLED` ist `False`. Die KI nutzt ausschließlich die
lokale P13-Infrastruktur mit `ai.check_injection()` und `ai.record_injection()`.
Antworten enthalten `mode = local_deterministic`, `provider_status =
no_external_provider`, Quellen und Unsicherheiten. Bei Prompt-Injection wird die
Anfrage abgelehnt und protokolliert.

## 7. Connectoren

Alle Connector-Arten (`hr`, `lms`, `mail`, `phishing`, `identity`, `ai`) bleiben
`prepared_unverified`, `enabled=0`, `verified=0`. Quota und Rate sind
`nicht abgefragt`, Berechtigungen `unbekannt`, Endpunkte und Credentials
maskiert. Test und Retry schreiben ausschließlich einen Status-Datensatz und
einen Audit-Eintrag; sie öffnen keine Verbindung.

## 8. Audit und RBAC

Jede Mutation benötigt eine Begründung und erzeugt Einträge in `audit_log` und
`p26_audit_events`. Kritische Rechte schließen `awareness.view`,
`awareness.export` und `awareness.ai.analyze` aus, damit ein Schreibrecht nicht
automatisch Lese- oder Exportzugriff gewährt. Freigaberechte sind getrennt.

## 9. Nicht vorhandene Integrationen

P23 Network Intelligence ist in dieser Installation nicht implementiert. P26
enthält keine vorgetäuschte P23-Anbindung und keine externen Dienste. Optionale
Korrelationen zu bestehenden lokalen SOC-Modulen bleiben leer, wenn keine echten
lokalen Treffer vorhanden sind.
