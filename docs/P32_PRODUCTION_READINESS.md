# P32 – Production Readiness

Stand: 2026-11-29. Branch: `feature/p32-system-integration-production-readiness`, Basis P31-Commit `541ec9e`. App-Titel `SecurityOps SOC`, Version `1.1.0`.

## Gesamtbewertung

**Nicht produktionsreif.** **With conditions für lokale Weiterentwicklung** geeignet.

Die Bewertung stützt sich ausschließlich auf erhobene Fakten. Es gibt keine verifizierten Produktiv-Deployments, keine Produktiv-SLAs, keinen Produktiv-Benchmark, keine externen Backups und keine bestätigten externen Integrationen. Aus der lokalen Erprobung darf keine Betriebszusage abgeleitet werden.

## Was tatsächlich vorhanden ist

| Kriterium | Gemessener / dokumentierter Befund |
|---|---|
| Schema | `SCHEMA_VERSION = 29`, 528 Tabellen ohne SQLite-interne Tabellen; SCHEMA28/29 additiv |
| API | 889 eindeutige OpenAPI-Pfade; P30 exakt 55 unter `/api/secmetrics`, P31 exakt 55 unter `/api/global-threat-intelligence` |
| RBAC | Nachtrag 2026-11-30: 337 Berechtigungen, acht Rollen; zusätzlich 7 `netintel.*`, 21 `archsec.*`, 21 `supply.*` |
| Frontend | Nachtrag 2026-11-30: 406 eindeutige `data-view`-Einträge, 54 Navigationsgruppen; P30/P31 je 24 Views, P23 12, P28/P29 je 24 |
| Konfiguration | Nachtrag 2026-11-30: 82 boolesche Flags, 74 `False`, 8 `True`; P23/P28/P29-Flags hart deaktiviert |
| Tests | Historisch `443 passed, 1 skipped, 3 warnings`; Final 2026-11-30 `551 passed, 1 warning in 700,47 s`, kein Skip |
| Browserprüfung | P30/P27/P31: 24/24, 21/21, 24/24 Views; 0 Konsolenfehler, keine 4xx/5xx; isoliert auf Ports 8445/8448 |
| Lokaler Start | Uvicorn auf `127.0.0.1:8443`; `docker compose config` Exit 0, Host-Port nur Loopback |

Diese Zahlen belegen implementierte Funktionalität und lokale Prüfbarkeit, nicht Produktionsreife.

## Warum nicht produktionsreif

1. **Kein Deployment nachgewiesen.** Es gibt keinen verifizierten Image-Build (kein Docker-Socket), kein Produktiv-Deployment und keine Produktivumgebung. Nur `docker compose config` mit Exit 0 und der Host-Port `127.0.0.1:8443` sind geprüft. TLS-Terminierung ist nicht integriert; ein Reverse Proxy wäre erforderlich. `X-Forwarded-For` wird nicht vertraut.
2. **Datenstand nicht wiederherstellbar.** Der P30-Zwischenfall migrierte die Produktiv-DB versehentlich additiv von Schema 27 auf 28. Original-Hash `4595de21610c936d1cb74ba9ea099aa1a52b5be52f9854b397064b66d6e69154` ist nicht wiederherstellbar, kein Backup gefunden. Aktuelle DB: SHA-256 `3356c0d59acafe9eb1331e89af7b3433466ac09772b0d3392038f67c2b6a2af4`, 610304 Bytes, Modus `0644`. Keine externen Backups, Wiederherstellung nur lokal.
3. **Technische Grenzen.** SQLite mit einem zentralen Writer; Queue-Tiefe 20000, Batch 200, Ratenlimit 600/min, drei Versuche vor DLQ. Kein verteilter Betrieb, keine Lastannahme für Produktion.
4. **Nachtrag zu offenen Phasen.** P23, P28 und P29 sowie eigene Tests für P7–P10 sind inzwischen umgesetzt. Die nichtproduktionsreife Bewertung bleibt aber bestehen: P28/P29 sind Neuspezifikationen ohne verifizierte externe Integrationen, alle neuen Phasen nutzen lokale deterministische Logik und harte Deaktivierungsflags; es gibt keine Produktivdeployments.
5. **Verbleibende Warnung.** Die zwei `UserWarning`s zu doppelten Operation-IDs und der optionale Test-Skip wurden 2026-11-30 behoben. Offen bleibt eine `StarletteDeprecationWarning` zu `httpx`/`starlette.testclient`; `httpx2` ist lokal nicht installiert und der `TestClient` wird für WebSocket-Tests benötigt. Final: `551 passed, 1 warning`, kein Skip.
6. **Keine Fachintegration nachgewiesen.** Keine Verbindung zu `SecurityOps Platform`, keine DB-Links, keine API-Integration. Der GitHub-Remote (Nachtrag 2026-11-29) ist ausschließlich Quellcode-Verwaltung. P30/P31 haben keine Netzwerk-Clients, Connectoren `prepared_unverified`, keine Live-Feeds, keine externe KI und keine automatische Attribution. P25/P26/P27 ohne Produktiv-Restore, externe Kommunikation oder echte Deployments.
7. **Keine belastbaren Leistungszusagen.** Die kleine Messung (100 GETs je Pfad) ist kein Produktiv-Benchmark; `/api/health` p95 12,22 ms, max 1241,18 ms durch Kaltstart; `/api/system/health` Ø 165,41 ms; `/api/global-threat-intelligence/overview` Ø 114,35 ms. Es werden keine SLAs erfunden.
8. **Keine Release-Infrastruktur.** Zum Erstellungszeitpunkt fehlte ein Remote; **Nachtrag 2026-11-29:** öffentliches GitHub-Repo `Xonni-star/soc-platform` mit allen 27 Branches, aber ohne Tags, PRs oder Merges; kein Deployment und keine Release-Zusage. P32 ist Dokumentation auf dem P31-Basisbranch; der Dokumentationscommit `33b6161` wurde mitgepusht.

## Bedingungen für lokale Weiterentwicklung

Die folgenden Bedingungen gelten ausdrücklich nur für lokale Entwicklung, Prüfung und Demonstration:

- Start nur auf `127.0.0.1:8443` mit isoliertem `SOC_DATA_DIR`; keine Produktivdaten verwenden.
- Secrets aus Env oder den mit `0600` erzeugten Dateien; `chmod 600 data/soc.sqlite3` manuell setzen.
- Demodaten nur mit `SOC_DEMO_ALLOWED=1` und sichtbarer `DEMODATEN`-Kennzeichnung (`is_demo=1`, Quelle `DEMO-FEED`); für Live-freie Ansichten `SOC_DEMO_ALLOWED=0` und Filter `demo=live`.
- P30/P31-Flags bleiben hart `False`; keine externen Feeds, keine externe KI, keine automatischen Entscheidungen aktivieren.
- Vor Änderungen Tests mit isoliertem Datenverzeichnis ausführen; bekannte Warnungen und Skip weiterhin offen melden. Nachgeholte Phasen nur mit ihren echten Einschränkungen (P28/P29 Neuspezifikation, keine externen Verifikationen) als vorhanden ausgeben.
- Keine Merges, PRs, Versionssprünge, Produktiv-Deployments oder Fachintegration mit `SecurityOps Platform` behaupten; der dokumentierte GitHub-Push ist Quellcode-Verwaltung.

## Entscheidung

| Frage | Antwort |
|---|---|
| Produktiv freigeben? | Nein. |
| Lokale Weiterentwicklung/Validierung? | Ja, mit den oben genannten Bedingungen. |
| SLA/Zuverlässigkeitszusage? | Nein; keine Daten dafür vorhanden. |
| Externe Integration behauptet? | Nein; keine verifiziert. |
| Backup/Restore behauptet? | Nein; nur lokal möglich, kein externes Backup. |

Verwandte Dokumente: `P32_KNOWN_ISSUES.md`, `P32_DEPLOYMENT_GUIDE.md`, `P32_OPERATIONS_MANUAL.md`, `P32_FINAL_REPORT.md`.
