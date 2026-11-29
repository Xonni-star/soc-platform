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
| P23 | implementiert | Network Intelligence, 21 Tabellen, 57 Operationen, 12 Views |
| P24 | implementiert | Data Security, DLP, Information Protection |
| P25 | implementiert | Business Continuity/DR/Krisenmanagement ohne Produktiv-Restore |
| P26 | implementiert | Security Awareness/Human Risk ohne externe Kommunikation |
| P27 | implementiert | Vulnerability Remediation/Patch Operations ohne Deployment |
| P28 | implementiert | Security Architecture Center, dokumentierte Neuspezifikation, 43 Tabellen, 55 Pfade, 24 Views |
| P29 | implementiert | Supply Chain Risk, dokumentierte Neuspezifikation, 43 Tabellen, 55 Pfade, 24 Views |
| P30 | implementiert | SOC Metrics/Performance/Executive Intelligence, 43 Tabellen, 55 Pfade |
| P31 | implementiert | Global Threat Intelligence/Geopolitical Risk, 43 Tabellen, 55 Pfade |
| P32 | in Arbeit | ausschließlich Dokumentation und Abschlussbericht |

## Einordnung der Sonderfälle

- **P7, P8, P9, P10** sind implementiert und haben jetzt eigene Testdateien
  `tests/test_phase7.py` bis `test_phase10.py` (12/11/13/11 Tests). P9 bleibt
  fachlich zusätzlich über P4/P5 abgedeckt.
- **P23** ist implementiert: `soc/netintel.py`, eigener Router, 21 `p23_*`-Tabellen,
  12 Views und eigene Tests (`tests/test_phase23.py`).
- **P28/P29** sind implementiert, aber ausdrücklich dokumentierte
  Neuspezifikationen. Die historischen Inhalte sind nicht rekonstruierbar;
  nur Namen, `unavailable`-Status und P30/P31-Metriken waren belegt.
- **P32** ist der Dokumentationsbranch auf Basis des P31-Commits `541ec9e`.
  Er umfasst ausschließlich Dokumentation und Abschlussbericht, keine neue
  Fachfunktionalität.
- Zum Zeitpunkt der P32-Erstellung gab es kein Git-Remote und kein `gh`; es
  wurden keine Merges durchgeführt. **Nachtrag 2026-11-29:** GitHub CLI
  `2.23.0` wurde installiert, `origin` auf
  `https://github.com/Xonni-star/soc-platform.git` gesetzt und alle 27 lokalen
  Branches dorthin gepusht. **Nachtrag 2026-11-30:** PR #8 wurde kontrolliert
  gemergt; `main` steht auf `97b9994` und enthält P7–P10, P23, P28 und P29.
  PRs #4–#7 bleiben bewusst offen. Details: `P32_FINAL_REPORT.md`.
