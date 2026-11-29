# P22 – Implementierung: SOC Cloud Security & Cloud Infrastructure Protection Center

## Geänderte und neue Dateien

- `soc/db.py`: `SCHEMA_VERSION = 23`, `SCHEMA23` mit 51 `p22_*`-Tabellen, Indizes,
  Unique-Constraints und Foreign Keys; `_seed_cloud()` mit drei Providern, 22 CSPM-Regeln,
  gesperrten Defaults und der P4-Regel `p22-cloud-high`.
- `soc/cloud_intel.py`: zentraler Dienst für Provider, Konten, Organization/Subscription/
  Project/Region, Connector-Vorbereitung, lokalen Inventarimport, CSPM-Lebenszyklus,
  Remediation, Investigations, Container/Kubernetes/Workloads, Connector-Health und Syncs,
  lokalen STIX-Import, lokalen KI-Analysten, Berichte, Redaction, Risikobewertung, Korrelation,
  Dry-Run-Response und Audit.
- `soc/routers/cloud.py`: 64 API-Pfade / 72 Operationen mit strikten Pydantic-Modellen,
  Begründungspflicht und `security.require(...)`.
- `soc/app.py`: Router-Registrierung und WebSocket-Berechtigung `cloud`.
- `soc/config.py`: Limits für Inventar, Container, Kubernetes, Aktivitäten, TI und Berichte;
  gesperrte externe Zugriffe.
- `soc/iam_catalog.py`: 15 `cloud.*`-Berechtigungen, erweiterte Rollenbündel und kritische
  Rechte.
- `static/index.html`, `static/js/app.js`, `static/css/soc.css`: exakt 21 geforderte Views,
  Navigation, Formulare, Handler und Statusfarben.
- `tests/test_phase22.py`: 33 isolierte E2E-, Sicherheits- und Performance-Tests.
- `P22_*.md`: vollständig aktualisierte Dokumentation einschließlich 10-Kategorien-Audit.

## Analyse

Ein Inventar wird kanonisiert, gehasht und als nicht vertrauenswürdige Eingabe behandelt.
Erfasst werden Provider, Konten und Struktur, Ressourcen mit Attributen und Tags, Dienste,
Cloud-Principals und Berechtigungen, Netzwerkbereiche, Storage, Verschlüsselungsstatus,
Geheimnisartikel, Konfigurationen, Container, Images, Kubernetes, Workloads und Aktivitäten.
Geheimnisartige Namen und erkannte Werte werden redigiert; nur `[REDACTED]` und ein
16-Zeichen-Fingerprint werden gespeichert.

Der Risikoscore ist die Summe nachvollziehbarer Faktoren: öffentliche Exposition, fehlende
Verschlüsselung, privilegierte Principals, weitreichende Berechtigungen, offene Netzwerke,
öffentlicher Storage, Geheimnisse in Attributen/Konfigurationen, Container- und Kubernetes-
Risiken, unbekannte Provider sowie echte Treffer aus P7/P8. Die Stufen sind `low`, `medium`,
`high`, `critical` und `unbekannt`.

Die 22 CSPM-Regeln sind deklarativ, versioniert und aktivierbar. Auswertung, Ausnahmen,
Regeltests und Historie verwenden ausschließlich lokale Fakten; jede Änderung ist begründet
und auditiert.

## Korrelation

- P4/P10: Bei `high` oder `critical` wird ein normales `events`-Ereignis mit
  `source = PHASE22-CLOUD` angelegt und von `detection.evaluate_event()` und `soar.evaluate()`
  ausgewertet.
- P6: Verknüpfte Incidents werden über `incident_events` aus eigenen Ereignissen abgeleitet;
  Investigations verweisen auf echte Incidents.
- P7: Aktive IOCs werden über IP, Name, Account, Region, Attribute und Tags gematcht;
  lokale STIX-Bundles ergänzen Quelle, Zeitpunkt und Konfidenz.
- P8/P11: Offene Schwachstellen werden über Asset-ID oder CVE gematcht; der P11-Risikokontext
  wird über die verknüpfte P18-CI ergänzt.
- P12: Compliance-Tags werden nur bei vorhandenem Control-Code oder vorhandener Control-ID
  verknüpft; der aktuelle Assessment-Status wird angezeigt.
- P18: CIs werden über IP oder Namen gematcht; unverifizierte Treffer bleiben gekennzeichnet.
- P19: Benutzer- und Systemverknüpfungen werden über Principal-Referenz und Ressourcenmerkmale
  gematcht; vorhandene P19-Risiko-Snapshots werden angezeigt.

## Remediation und Investigations

Remediations entstehen aus echten Findings und tragen Owner, Frist, Nachweis, Retest und
Verifikationsstatus. Investigations dokumentieren Fortschritt und Belege und benötigen einen
vorhandenen P6-Incident, sofern einer angegeben wird. Beide Lebenszyklen schreiben in den
zentralen `audit_log` und in `p22_audit_events`.

## Response und KI

Response-Aktionen sind ausschließlich lokale Dry-Runs (`network_policy_request`,
`storage_acl_request`, `credential_rotation_request`, `permission_review_request`,
`incident_followup`). `dry_run=false` wird mit HTTP 400 abgelehnt. Kritische Aktionen benötigen
zwei unterschiedliche Genehmiger und dürfen nicht vom Antragsteller selbst freigegeben werden.
Der Endzustand `approved_manual` dokumentiert die manuelle Umsetzung außerhalb des SOC.

Der KI-Analyst ist lokal und deterministisch, nutzt P13-Guardrails, liefert Empfehlungen mit
Quellen und blockiert Prompt-Injection, ohne einen externen Provider aufzurufen.

## Audit

`audit_change()` schreibt den zentralen `audit_log` und zusätzlich `p22_audit_events` mit
Akteur, Aktion, Objekt, Zeitpunkt, alt/neu und Begründung. Import, Analyse-Lauf,
Connector-Vorbereitung/-Test/-Retry, CSPM-Änderungen, Remediation, Investigations, STIX-Import,
KI-Analysen, Response-Anträge und Freigaben, Berichte sowie Einstellungsänderungen sind
vollständig erfasst; Geheimniswerte werden vor der Protokollierung maskiert.
