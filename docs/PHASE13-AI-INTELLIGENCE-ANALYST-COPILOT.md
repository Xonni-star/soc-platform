# Phase 13 – SOC AI Intelligence Analyst Copilot

Datum: 2026-11-29
Basis: `feature/p12-soc-governance-compliance-audit` (`5d894d7`)
Review-Branch: `feature/p13-soc-ai-intelligence-analyst-copilot` (lokal, nicht gepusht)
Schema: SQLite v13 (additiv, idempotent, datenerhaltend)

## 1. Ziel und Abgrenzung

Phase 13 ergänzt das eigenständige SOC um eine **optionale, regierte KI-Assistenz**. Die KI ist ein Werkzeug für Analysten, keine selbstständige SOC-Instanz und keine Ersatz für analystische Bewertung.

Es gibt **keine Verbindung zu `SecurityOps-Platform`**, keine zweite Datenbank, keine zweite Auditpipeline, keine parallele Rollenverwaltung und keinen eigenen Live-Kanal. Es werden keine KI-Ergebnisse erfunden, keine Provider simuliert und keine externen Dienste kontaktiert, solange die Schalter nicht ausdrücklich freigegeben sind und kein Provider echt verifiziert wurde.

**Leitsatz:** Das SOC funktioniert vollständig ohne KI. Ohne freigegebenen Provider lautet die Antwort ausdrücklich „KI nicht verfügbar“; lokale Auswertungen, Werkzeuge, Dashboard, Alarme, Incidents, Intelligence und Governance bleiben unverändert nutzbar.

## 2. Wiederverwendete Grundlagen

| Bereich | Status | Entscheidung |
| --- | --- | --- |
| FastAPI, SQLite/WAL, zentraler Worker | Phase 1–5 | unverändert wiederverwendet |
| IAM, RBAC, MFA, Sessions, JWT | Phase 3 | neue KI-Rechte additiv, keine zweite RBAC-Quelle |
| Zentrales `audit_log` | Phase 3–6 | einzige Audit-Senke für alle KI-Mutationen und Freigaben |
| Fernet-Verschlüsselung und Maskierung (`security`) | Phase 3/8 | für Provider-Secrets und Fehlermeldungen wiederverwendet |
| Incident-Tasks, Alarme, Events | Phase 4/6 | echte Kontextquellen und Schreibwerkzeug-Ziel |
| Intelligence/Risk Engine | Phase 11 | echte Ausführungswerkzeuge statt neuer Berechnungslogik |
| Governance/Compliance | Phase 12 | echte Ausführungswerkzeuge statt neuer Prüflogik |
| WebSocket `/ws/live` | Phase 2/4/5 | unverändert; kein zweiter KI-Livekanal |
| Eigene React-/Vanilla-UI | Phase 1–12 | vier neue Views im bestehenden Shell, kein zweites Frontend |

## 3. Konfiguration (Standard: aus)

Alle Werte liegen in `soc/config.py` und werden aus der Umgebung gelesen.

| Variable | Default | Bedeutung |
| --- | --- | --- |
| `SOC_AI_ENABLED` | `0` | Prozessschalter; ohne `1` kein Provideraufruf |
| `SOC_AI_ALLOW_EXTERNAL` | `0` | zweiter, unabhängiger Schalter für externe Zugriffe |
| `SOC_AI_ALLOW_PRIVATE` | `0` | erlaubt ausschließlich explizit freigegebene private Ziele |
| `SOC_AI_TIMEOUT` | `10` | Timeout in Sekunden pro Provideraufruf |
| `SOC_AI_MAX_TOKENS` | `1024` | maximale Tokenanzahl je Anfrage |
| `SOC_AI_CONTEXT_CHARS` | `12000` | maximaler Prompt-Kontext |
| `SOC_AI_RESPONSE_CHARS` | `8000` | maximale Antwortlänge |
| `SOC_AI_TEMPERATURE` | `0.2` | deterministische Antwortneigung |
| `SOC_AI_APPROVAL_TTL` | `30` | Gültigkeit einer Werkzeugfreigabe in Minuten |
| `SOC_AI_KNOWLEDGE_CHARS` | `20000` | maximale Zeichen pro Wissensdokument |
| `SOC_AI_MAINTENANCE_INTERVAL` | `300` | Intervall der Freigaben-Hygiene im zentralen Worker |

Ein Provider ist nur **wirksam**, wenn Prozessschalter, externer Schalter, `enabled`, hinterlegtes Secret und erfolgreicher echter Verbindungscheck gleichzeitig zutreffen.

## 4. Datenmodell (Schema v13)

Neue, additive Tabellen in `soc/db.py`:

| Tabelle | Zweck |
| --- | --- |
| `ai_providers` | Providerkonfiguration, verschlüsseltes Secret, verified-Status, letzter Fehler |
| `ai_sessions`, `ai_messages` | lokale Sitzungen und Nachrichten inklusive Prompt-Hash und Token-Nutzung |
| `ai_tool_calls`, `ai_approvals` | Werkzeugvorschläge mit Payload-Hash, Vier-Augen-Freigabe und Ablauf |
| `ai_knowledge_documents`, `ai_knowledge_chunks` | lokale Wissensbasis mit SHA-256 und Chunking |
| `ai_citations` | nur belegte Quellen aus Kontext und Wissensbasis |
| `ai_injection_events` | erkannte Prompt-Injection-Muster, Aktion und Urheber |
| `ai_provider_health` | echte Verbindungsprüfungen mit Status, Latenz und Aufrufer |
| `ai_settings` | nicht vertrauliche Guardrail-Defaults |

`init_db()` bleibt idempotent (`IF NOT EXISTS` / `INSERT OR IGNORE`). Es werden **keine** Provider, keine Secrets, keine Sitzungen, keine KI-Ergebnisse und keine Wissensdokumente geseedet – ausschließlich unsensible Guardrail-Defaults (`ai.model.version=1.0`, `ai.guardrail.injection_action=block`, `ai.guardrail.available_without_provider=1`, Grenzwerte und Freigabe-Frist).

## 5. Provider und Secret-Schutz

- Unterstützt wird `openai_compatible` über `/chat/completions`. Andere Providerarten werden abgelehnt statt geraten.
- Die Basis-URL muss HTTP(S) sein, darf keine eingebetteten Zugangsdaten enthalten und keine lokalen, Metadata-, Link-Local- oder privaten Ziele adressieren, solange `SOC_AI_ALLOW_PRIVATE=0`.
- Secrets werden mit dem vorhandenen Fernet-Schlüssel verschlüsselt (`security.encrypt`) und nur für den ausgehenden Request kurzfristig entschlüsselt.
- API-Antworten enthalten `secret: ""` und `secret_encrypted: ""`. Secrets erscheinen weder im Frontend noch im Audit-Log, noch in Fehlermeldungen oder Health-Einträgen (`_redact` ersetzt Token-ähnliche Werte).
- Jede Konfigurationsänderung setzt `verified=0`. Erst `POST /api/ai/providers/{id}/test` führt einen echten Verbindungscheck aus und setzt `verified=1`. Bei deaktivierten Schaltern wird **kein** Netzwerkaufruf unternommen.
- `DELETE /api/ai/providers/{id}` deaktiviert den Provider und entfernt das Secret; der Audit-Eintrag dokumentiert alt/neu und Begründung.

## 6. Kontext, lokale Wissensbasis und Zitate

`build_context()` liest ausschließlich vorhandene SOC-Tabellen. Kontexttypen: `overview`, `incident`, `alert`, `vulnerability`, `risk_case`, `compliance_control`. Fehlende Objekte erzeugen eine ausdrückliche Einschränkung („nicht in der SOC-Datenbank gefunden“), keine erfundenen Werte. Alle Kontextblöcke werden als `<untrusted_data>` gekennzeichnet.

 Die Wissensbasis nutzt deterministische Token-Übereinstimmung mit übereinanderliegenden Chunks – **keine semantischen Embeddings und keine externen Vektordienste**. Dokumente mit Injection-Mustern werden unter Quarantäne gestellt und fließen nicht in Prompts ein.

Der Provider muss als JSON antworten mit `answer`, `citations` und `tool_proposals`. Antworten ohne gültiges JSON oder ohne `answer` werden als `invalid_response` abgelehnt. Zitate werden nur übernommen, wenn ihre `source_ref` tatsächlich im aufgebauten Kontext oder in den eingebundenen Wissensausschnitten vorkommt; alle anderen werden verworfen und gezählt. Werkzeugvorschläge werden gegen die Registrierung validiert.

## 7. Prompt-Injection-Schutz

- Erkennung vor dem Provideraufruf für Anfrage, Wissensausschnitte und Providerantwort; Muster umfassen u. a. „vorherige Anweisungen ignorieren“, System-/Entwickler-Modus, Secret-Offenlegung, Tool-Call-Fälschung und Exfiltration.
- Aktion `block` (Standard) bricht die Verarbeitung ab und speichert eine auditierte Meldung. `quarantine` entfernt nur die betroffenen Wissensausschnitte.
- Ereignisse landen in `ai_injection_events` mit Quelle, Muster, Aktion, Sitzung und Urheber – ohne den schädlichen Inhalt erneut auszugeben.
- Kontrollzeichen werden entfernt, Tags entschärft, Secrets in Fehlern maskiert.

## 8. Werkzeugklassen und Human-in-the-Loop

| Klasse | Werkzeuge | Ausführung |
| --- | --- | --- |
| `read` | `soc.overview`, `soc.incident`, `soc.events`, `soc.knowledge` | nur nach ausdrücklicher Freigabe |
| `write` | `soc.add_incident_task` | nie automatisch; zweite Person Pflicht |
| `execution` | `soc.refresh_intelligence`, `soc.refresh_governance` | nie automatisch; zweite Person Pflicht |

Jeder Vorschlag erzeugt einen `ai_tool_calls`-Eintrag mit Payload-Hash und eine `ai_approvals`-Freigabe mit Ablaufdatum. Die Decision prüft serverseitig die passende Berechtigung, die Unversehrtheit des Payload-Hashes und für `write`/`execution`, dass der Freigebende **nicht** der Antragsteller ist. Ohne gültige Freigabe wird kein Werkzeug ausgeführt. Der zentrale Worker beendet abgelaufene Freigaben; Ablehnung und Ablauf führen nie zu einer Ausführung.

Ausgeführte Schreib-/Ausführungswerkzeuge rufen ausschließlich bestehende SOC-Funktionen auf (`incident_tasks`, `risk_engine`, `governance`) und schreiben ihre Ergebnisse auditiert in das eigene SOC.

## 9. API und RBAC

Alle Endpunkte liegen unter `/api/ai` und nutzen `security.require(...)`:

| Gruppe | Berechtigung |
| --- | --- |
| Status, Tools, Providerliste, Wissensliste/-suche, Sitzungen, Freigaben, Werkzeugaufrufe, Injection-Ereignisse, Provider-Health | `ai.view` |
| KI-Analyse, Sitzungen anlegen | `ai.chat` |
| Provider anlegen/ändern/testen/deaktivieren, Wissensdokumente hinzufügen/deaktivieren | `ai.manage` (CRITICAL) |
| Lesewerkzeug vorschlagen | `ai.read` |
| Schreibwerkzeug vorschlagen | `ai.write` |
| Ausführungswerkzeug vorschlagen | `ai.execute` (CRITICAL) |
| Freigabe/Entscheidung | `ai.approve` (CRITICAL) |

Rollen:

- `read_only` erhält bewusst **keinen** KI-Zugriff.
- `auditor` erhält `ai.view`, aber kein Chat-, Manage-, Write- oder Approve-Recht.
- `analyst_l1` erhält `ai.view`, `ai.chat`, `ai.read`.
- `analyst_l2`, `analyst_l3`, `soc_manager` erhalten zusätzlich `ai.write`.
- `soc_admin` und `admin` erhalten alle KI-Rechte; `ai.manage`, `ai.execute` und `ai.approve` sind CRITICAL_PERMISSIONS.

Alle Mutationen schreiben alt/neu, Urheber, Aktion, Zeitpunkt, Objekt und Begründung in `audit_log`.

## 10. UI

Vier neue Views im bestehenden Dark-SOC-Shell unter **KI-ASSISTENT**:

- **KI-Analyse** – Status, Kontextauswahl, Providerwahl, Frage, belegte Quellen, Werkzeugvorschläge und lokale Sitzungen.
- **KI-Provider** – Konfiguration, echter Verbindungstest, Deaktivierung, Schalter und Verbindungsprüfungen. Secrets werden nie angezeigt.
- **Wissensbasis** – lokale Suche, Dokumente, Quarantäne-Status und Deaktivierung.
- **KI-Guardrails** – Freigaben, Werkzeugaufrufe, Injection-Ereignisse, Werkzeugkatalog und Provider-Health.

Schaltflächen für nicht berechtigte Aktionen werden ausgeblendet; die Autorisierung erfolgt zusätzlich serverseitig. Jede Schaltfläche ruft einen echten `/api/ai/*`-Endpunkt auf. Erfolgsmeldungen erscheinen erst nach erfolgreicher Antwort; nicht verfügbare KI wird als Warnung statt als Ergebnis dargestellt.

## 11. Verifikation

Ausgeführt im isolierten `SOC_DATA_DIR` (`/tmp/soc-pytest-*`) mit eindeutigen `PHASE13-*`-Markern; produktive Daten unter `data/` blieben unberührt:

- `python -m py_compile soc/*.py soc/routers/*.py tests/*.py` – erfolgreich.
- `esprima.parseScript(static/js/app.js)` – erfolgreich.
- `pytest -q -p no:warnings tests/test_phase13.py` – 10 bestanden.
- `pytest -q -p no:warnings` – 120 bestanden.

Getestet wurden u. a.: idempotentes Schema v13 ohne Seeds von Providern/KI-Ergebnissen, standardmäßig deaktivierte Schalter, verschlüsselte und nie zurückgegebene Secrets, blockierte private Ziel-URL, kein Netzwerkaufruf bei blockierter Injection oder fehlendem Provider, Quarantäne von Wissensdokumenten, Vier-Augen-Freigabe für `write`/`execution`, Ablehnung und Ablauf ohne Ausführung, Validierung einer simulierten Providerantwort (Test-Double, ausdrücklich kein echtes KI-Ergebnis), Verwerfen unbelegter Zitate, Behalten echter Kontextzitate sowie RBAC für alle Rollen.

**Nicht durchgeführt:** echte Aufrufe an einen externen KI-Provider, weil kein verifizierter Provider, kein Zugangsschlüssel und kein Zielsystem vorhanden sind. Ein Providertest wurde ausschließlich im deaktivierten Zustand geprüft; dabei wurde ausdrücklich kein Netzwerkaufruf ausgeführt.

## 12. Betriebliche Hinweise und Grenzen

- Die lokale Suche ist eine Token-Übereinstimmung, keine semantische Ähnlichkeit. Bei fehlenden Treffern bleibt die Antwort „unbekannt“.
- Antworten sind Vorschläge; sie ersetzen keine Freigabe, keine Incident-Entscheidung und keine Compliance-Bewertung.
- Ein Providertest bestätigt nur die Erreichbarkeit und ein gültiges Antwortformat, keine fachliche Korrektheit des Modells.
- Es gibt kein automatisches Nachladen von Wissen aus externen Systemen und keine selbstständige Werkzeugausführung.
- Push, Pull Request und Merge bleiben ohne Remote und ohne Review ausdrücklich ausstehend.


---

## Nachtrag 2026-11-29 – GitHub-Veröffentlichung

Zum Zeitpunkt des ursprünglichen Berichts gab es in dieser Umgebung kein
Git-Remote und kein `gh`-CLI; Push und Pull Request waren nicht möglich.
Inzwischen ist GitHub CLI `2.23.0` installiert und als `Xonni-star` angemeldet;
`origin = https://github.com/Xonni-star/soc-platform.git`. Alle 27 lokalen
Branches wurden am 2026-11-29 dorthin gepusht. Es wurden **keine** Pull
Requests erstellt und **keine** Branches gemergt. `data/` und `.env` sind via
`.gitignore` ausgeschlossen; keine Secrets oder Datenbankdateien wurden
übertragen.

Der GitHub-Remote ist ausschließlich Quellcode-Verwaltung und keine
Fachintegration mit `SecurityOps Platform`. Details: `docs/P32_FINAL_REPORT.md`,
Abschnitt 8.
