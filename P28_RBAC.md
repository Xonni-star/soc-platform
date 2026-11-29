# P28 – RBAC und Begründungspflicht

## 1. Rechte (21)

| Recht | Bedeutung |
|---|---|
| `archsec.view` | Security Architecture Center ansehen |
| `archsec.source.manage` | Quellendokumentation verwalten |
| `archsec.connector.manage` | Connectoren unverifiziert vorbereiten/testen |
| `archsec.inventory.manage` | Inventar und Komponentenbeziehungen pflegen |
| `archsec.zone.manage` | Trust-Zonen, Grenzen und Grenzsteuerungen pflegen |
| `archsec.boundary.manage` | Trust-Grenzen und Grenzsteuerungen pflegen |
| `archsec.flow.manage` | Datenflüsse und Flussschritte dokumentieren |
| `archsec.control.manage` | Controls und P12-Referenzen verwalten |
| `archsec.decision.manage` | ADRs und Optionen pflegen |
| `archsec.review.manage` | Reviews und Feststellungen dokumentieren |
| `archsec.exception.manage` | Ausnahmen mit Bedingungen/Ablauf verwalten |
| `archsec.risk.manage` | Architekturrisiken und Behandlungen pflegen |
| `archsec.posture.manage` | Lokale deterministische Posture neu bewerten |
| `archsec.evidence.manage` | Evidenzreferenzen und -links dokumentieren |
| `archsec.change.manage` | Änderungshistorie und Auswirkungen erfassen |
| `archsec.reference.manage` | UID-Referenzen auf P18/P19/P22/P24/P11/P12/P8 pflegen |
| `archsec.policy.manage` | Settings, Ziele, Metriken und Flags verwalten |
| `archsec.report.manage` | Berichtsvorlagen verwalten |
| `archsec.export` | Berichte erstellen und Exporte auditieren |
| `archsec.analysis.run` | Lokale deterministische Analyse anfordern |
| `archsec.approval.manage` | Freigaben mit Begründung entscheiden |

## 2. Rollenmatrix (P28-Anteil)

| Rolle | P28-Rechte |
|---|---|
| `admin` | alle 21 Rechte |
| `soc_admin` | alle 21 Rechte (`_ARCHSEC_ADMIN`) |
| `soc_manager` | 20 Rechte (`_ARCHSEC_MANAGER`), ohne `archsec.policy.manage` |
| `analyst_l3` | Analysenrechte ohne Source/Connector/Policy/Posture/Approval (`_ARCHSEC_ANALYST`) |
| `auditor` | `archsec.view`, `archsec.export` |
| `read_only` | ausschließlich `archsec.view` |
| `analyst_l1`, `analyst_l2` | keine P28-Rechte |

`_ARCHSEC_ANALYST` enthält View, Inventar, Zonen, Grenzen, Flüsse, Controls,
ADRs, Reviews, Ausnahmen, Risiken, Evidenz, Änderungen, Referenzen, Report,
Export und Analyse. `_ARCHSEC_MANAGER` ergänzt Source, Connector, Posture und
Approval; `_ARCHSEC_ADMIN` ergänzt Policy.

## 3. Kritische Rechte

Alle P28-Schreib-, Export-, Analyse- und Freigaberechte außer `archsec.view`
sind in `CRITICAL_PERMISSIONS` aufgenommen. Damit können sie nur durch einen
Super Admin vergeben werden. `archsec.view` bleibt ein normales Leserecht.

## 4. Durchsetzung im API

- Jeder GET-Endpunkt hängt an `security.require('archsec.view')`.
- Jeder POST-Endpunkt hängt am passenden `security.require('archsec.*')`.
- `_TABLE_PERMISSIONS` mappt alle 43 Tabellen auf ein Schreibrecht; unbekannte
  Tabellen werden mit 400 abgelehnt.
- Pydantic-Modelle verwenden `extra='forbid'`; unbekannte Felder führen zu 422.
- `reason` ist immer `Field(min_length=1, max_length=500)`; leere oder zu lange
  Begründungen werden abgelehnt, bevor etwas geschrieben wird.
- Die Identität stammt aus `actor(user, request)`; `user_id`, Actor und IP
  werden im Audit-Eintrag gespeichert.
- Jede Mutation ruft `db.audit(...)` und zusätzlich `audit_change(...)` mit
  Old/New-Werten auf.
- Hart deaktivierte Flags können auch mit `archsec.policy.manage` nicht
  umgeschaltet werden; `update_settings` lehnt sie mit 400 ab.

## 5. Frontend

Alle 24 Views stehen in `VIEW_ACCESS[id] = 'archsec.view'`. Aktionsbuttons
prüfen zusätzlich clientseitig (`P28_ACTION_PERMS`, `can(...)`), dienen aber
nur der UX; die eigentliche Durchsetzung erfolgt serverseitig. Read-only nutzt
die Views ohne Mutationsbuttons und erhält bei direkten POST-Aufrufen 403.
