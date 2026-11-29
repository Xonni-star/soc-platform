# P32 – Systeminventar (P1–P31)

Stand: 2026-11-29. Grundlage: `/tmp/opencode/p32-staging/FACTS.md` (erhoben im Repo
`/home/alexander1981/soc-platform` auf Branch
`feature/p32-system-integration-production-readiness`). Status und Anmerkungen der
folgenden Tabelle sind unverändert aus `FACTS.md` übernommen.

| Phase | Status | Anmerkung |
|---|---|---|
| P1 | implementiert | eigenständiges SOC-Backend, Pipeline, Security, APIs |
| P2 | implementiert | Command-Center-Shell, Designsystem, globale Suche, Health |
| P3 | implementiert | IAM/RBAC/MFA/Sessions |
| P4 | implementiert | echtes SIEM-Core, Ingestion, Normalisierung, Detection, Alerts |
| P5 | implementiert | Live-Monitoring, Collector, Ingestion-Health, Wazuh-Adapter |
| P6 | implementiert | Alarmzentrale, Incident-Workflow, SLA, Benachrichtigungen |
| P7 | implementiert (ohne eigenen Branch) | System of Record für IOCs, Feeds, Actors, MITRE |
| P8 | implementiert (ohne eigenen Branch) | System of Record für Vulnerabilities, CVEs, Assets |
| P9 | teilweise/implizit | Logging-/Korrelationsfunktionen liegen in P4/P5; eigener Marker ohne Tests |
| P10 | implementiert (ohne eigenen Branch) | SOAR-Regeln, Freigaben,_executions |
| P11 | implementiert | Intelligence & Risk Center |
| P12 | implementiert | Governance, Compliance, Audit |
| P13 | implementiert | AI Analyst Copilot mit Guardrails/HITL |
| P14 | implementiert | Mission Control / Command Operations |
| P15 | implementiert | Quality Assurance / Reliability |
| P16 | implementiert | Cyber Range (simuliert) |
| P17 | implementiert | Forensik mit Chain of Custody |
| P18 | implementiert | Asset Intelligence/CMDB/EASM, kein Outbound |
| P19 | implementiert | Identity Intelligence, keine Kontenänderung |
| P20 | implementiert | Email Security/Phishing Intelligence |
| P21 | implementiert | Web Security/Application Protection |
| P22 | implementiert | Cloud Security/Infrastructure Protection |
| P23 | **nicht implementiert** | kein Modul, kein Testmarker, keine API/Views |
| P24 | implementiert | Data Security, DLP, Information Protection |
| P25 | implementiert | Business Continuity/DR/Krisenmanagement ohne Produktiv-Restore |
| P26 | implementiert | Security Awareness/Human Risk ohne externe Kommunikation |
| P27 | implementiert | Vulnerability Remediation/Patch Operations ohne Deployment |
| P28 | **nicht implementiert** | kein Modul, kein Testmarker, keine API/Views |
| P29 | **nicht implementiert** | kein Modul, kein Testmarker, keine API/Views |
| P30 | implementiert | SOC Metrics/Performance/Executive Intelligence, 43 Tabellen, 55 Pfade |
| P31 | implementiert | Global Threat Intelligence/Geopolitical Risk, 43 Tabellen, 55 Pfade |
| P32 | in Arbeit | ausschließlich Dokumentation und Abschlussbericht |

## Einordnung der Sonderfälle

- **P7, P8, P10** sind implementiert, haben aber keinen eigenen Branch. Die
  Marker `phase7`, `phase8`, `phase9` und `phase10` existieren in `pytest.ini`;
  eigene Testdateien `tests/test_phase7.py` bis `test_phase10.py` gibt es nicht.
- **P9** ist nur implizit über P4/P5 abgedeckt; der eigene Marker ohne Tests
  rechtfertigt keinen Status „implementiert“.
- **P23, P28, P29** sind nicht implementiert: kein Modul, kein Testmarker,
  keine API und keine Views.
- **P32** ist der Dokumentationsbranch auf Basis des P31-Commits `541ec9e`.
  Er umfasst ausschließlich Dokumentation und Abschlussbericht, keine neue
  Fachfunktionalität.
- Zum Zeitpunkt der P32-Erstellung gab es kein Git-Remote und kein `gh`; es
  wurden keine Merges durchgeführt. **Nachtrag 2026-11-29:** GitHub CLI
  `2.23.0` wurde installiert, `origin` auf
  `https://github.com/Xonni-star/soc-platform.git` gesetzt und alle 27 lokalen
  Branches dorthin gepusht. Es wurden keine Pull Requests erstellt und keine
  Branches gemergt. Details: `P32_FINAL_REPORT.md`.
