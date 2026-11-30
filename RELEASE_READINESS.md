# P37 – Release-Readiness (maschinell geprüft)

**Zeitpunkt (UTC):** 2026-11-30T04:11:01+00:00  
**Version:** 1.1.0 · **Commit:** da749d6  
**Entscheidung:** NICHT FREIGEGEBEN – Nachweise unvollständig

statische Prüfung vorhandener Artefakte; kein Penetrationstest, keine Produktivfreigabe

| Prüfung | Status | Nachweis |
|---|---|---|
| Notwendige Artefakte vorhanden | `pass` | 21/21 Dateien |
| Version konsistent deklariert | `pass` | 1.1.0 |
| Abhängigkeiten mit echten Hashes | `pass` | 1269 SHA-256-Hashes, 45 gepinnte Pakete, 15 direkte Abhängigkeiten |
| CycloneDX-SBOM vorhanden | `pass` | CycloneDX 1.5, 356 Komponenten, sortiert=True |
| Lizenzinventar vorhanden | `pass` | Lizenzinventar mit expliziter Unbekannt-Kennzeichnung |
| Container-Härtung | `pass` | Non-Root, Healthcheck, gepinnter pip, exec-CMD |
| Compose-Härtung | `pass` | 6/6 Härtungsmerkmale |
| Sichere Voreinstellungen im Beispiel | `pass` | Demo aus, kein JWT-Secret im Beispiel, Restore-Produktion aus |
| CI-Deklaration ohne Deployment | `pass` | statische Prüfung, Tests mit SOC_DATA_DIR, lokaler Build; kein Push |
| Dateimodi der Datenbank gehärtet | `pass` | P32-Befund 0644 behoben: 0700/0600 beim Start |
| Backup und Restore vorhanden | `pass` | Backup und Restore vorhanden |
| Echtes Testprotokoll | `pass` | /tmp/opencode/p37-final.log |
| Externe Security-Scanner | `prepared_unverified` | .github/workflows/security.yml |
| Produktivfreigabe | `not_provided` | kein Deployment, keine Produktiv-DB-Prüfung |

Summe: {"pass": 12, "prepared_unverified": 1, "not_provided": 1}

## Bekannte offene Punkte

- Keine externen Security-Scanner (Bandit, pip-audit, Syft, Gitleaks) ausgeführt; der Workflow ist vorbereitet, nicht verifiziert.
- Keine Signatur, keine Provenance-Bescheinigung und kein Registry-Push vorhanden.
- Kein Produktiv-Deployment, keine TLS-Terminierung im Repo und keine Produktiv-DB-Prüfung.
- SQLite ist ein Single-Writer-System; die Skalierbarkeit mehrerer Instanzen ist nicht belegt.
- Externe Feeds, Firewalls, Wazuh und KI-Anbieter bleiben prepared_unverified bzw. deaktiviert.
- P28/P29 sind Neuspezifikationen ohne verifizierte externe Integration.

Kein Scannerlauf, keine Signatur, kein Deployment und keine Produktivdatenbankprüfung werden behauptet.
