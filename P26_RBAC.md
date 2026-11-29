# P26 – RBAC-Modell: Security Awareness & Human Risk

Stand: 2026-11-29  
Branch: `feature/p26-security-awareness-human-risk`

## 1. Exakt 21 Berechtigungen

| Berechtigung | Zweck |
|---|---|
| `awareness.view` | Lesender Zugriff auf alle Ansichten und Listen |
| `awareness.department.manage` | Abteilungen pflegen |
| `awareness.employee.manage` | Pseudonyme Mitarbeiterreferenzen und lokale Importe pflegen |
| `awareness.training.manage` | Trainings, Einschreibungen und Fortschritt pflegen |
| `awareness.course.manage` | Kurse und Module pflegen |
| `awareness.quiz.manage` | Quizze, Fragen, Versuche und Antworten pflegen |
| `awareness.phishing.manage` | Vorlagen, Simulationen, Empfänger, Ereignisse und Meldungen pflegen |
| `awareness.phishing.approve` | Phishing-Simulationen mit Vier-Augen freigeben |
| `awareness.report.manage` | Berichtsmetadaten und -vorlagen verwalten |
| `awareness.campaign.manage` | Kampagnen und Zielgruppen pflegen |
| `awareness.risk.manage` | Human-Risk-Faktoren, -Einträge und -Interventionen pflegen |
| `awareness.path.manage` | Personalisierte Lernpfade und Schritte pflegen |
| `awareness.certificate.manage` | Zertifikate und Qualifikationen pflegen |
| `awareness.content.manage` | Content Library und Revisionen pflegen |
| `awareness.calendar.manage` | Awareness-Kalender und Einträge pflegen |
| `awareness.notification.manage` | Benachrichtigungen und Vorlagen pflegen und bestätigen |
| `awareness.governance.manage` | Governance-, Compliance- und Einwilligungsnachweise pflegen |
| `awareness.ai.analyze` | Lokale KI-Analyse ausführen |
| `awareness.export` | Berichte erzeugen und herunterladen |
| `awareness.settings.manage` | Einstellungen und Connectoren vorbereiten |
| `awareness.approve` | Kampagnen, Human-Risk-Reviews und allgemeine Freigaben |

## 2. Rollenbündel

| Rolle | Awareness-Rechte |
|---|---|
| `read_only` | nur `awareness.view` |
| `analyst_l2` | `awareness.view`, `awareness.training.manage`, `awareness.course.manage` |
| `soc_admin` | alle 21 Rechte einschließlich `awareness.approve` und `awareness.phishing.approve` |
| weitere bestehende Rollen | keine automatischen P26-Rechte |

## 3. Kritische Rechte

Alle `awareness.*`-Rechte außer `awareness.view`, `awareness.export` und
`awareness.ai.analyze` sind kritisch. Ein Schreibrecht gewährt weder Lese- noch
Exportzugriff. Freigaben sind getrennt und erfordern zwei verschiedene Personen
unter Ausschluss des Antragstellers.

## 4. Freigabe-Regeln

- Phishing-Simulation: `awareness.phishing.approve`, zwei Freigaber.
- Kampagne: `awareness.approve`, zwei Freigaber.
- Human-Risk-Review: `awareness.approve` mit Begründung und Rationale.
- Phishing-Meldungs-Triage: `awareness.phishing.manage` mit Rationale.
- Benachrichtigungs-Bestätigung: `awareness.notification.manage`.

Alle Freigaben werden in `p26_approvals`, `audit_log` und `p26_audit_events`
gespeichert. Doppelte Freigaben durch dieselbe Person und Selbstfreigaben werden
abgelehnt.
