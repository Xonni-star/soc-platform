# P37 – Security Audit und Release Readiness: Bericht

**Stand:** 2026-11-30 · **Branch:** `feature/p37-security-audit-release-readiness`
**Basis:** `main` nach P36 (`feature/p36-performance-monitoring`, Commit `8a0117b`,
PR #16). P36-Gesamtsuite: `596 passed, 1 Warning, Exit 0` (`698.83s`).

## 1. Ziel und Umsetzung

P37 macht die Release-Bewertung maschinell nachvollziehbar, ohne Sicherheits-
oder Produktivfreigaben zu erfinden. Neu sind:

- `soc/release_readiness.py` – vierzehn Prüfungen inklusive Testnachweis,
  Scanner- und Produktivfreigabe-Status;
- `tools/release_readiness.py` – CLI für `RELEASE_READINESS.json` und `.md`;
- `tests/test_p37_release_readiness.py` – fünf Tests mit Marker `phase37`;
- `CHANGELOG.md` – echte Commits/PRs seit P33;
- `docs/P37_SECURITY_AUDIT.md` – statisches Security-Audit;
- dieses Dokument.

Fehlende Nachweise werden als `not_provided` oder `prepared_unverified`
markiert. Es gibt keine Skip-/xfail-Markierungen und keine Scanner-Simulation.

## 2. Maschinelle Bewertung

Der Befehl

```
python tools/release_readiness.py --test-log /tmp/opencode/p37-final.log
```

schreibt `RELEASE_READINESS.json` und `RELEASE_READINESS.md`. Die Bewertung
umfasst unter anderem:

| Prüfung | Status | Nachweis |
|---|---|---|
| Notwendige Artefakte (21 Dateien) | `pass` | vollständig vorhanden |
| Version `1.1.0` | `pass` | `soc/__init__.py`, `app.version` |
| Lock mit echten Hashes | `pass` | 1269 SHA-256, 45 Pakete |
| CycloneDX-SBOM | `pass` | 1.5, sortiert |
| Dockerfile-/Compose-Härtung | `pass` | Non-Root, Loopback, Cap-Drop, Read-Only |
| CI ohne Deployment | `pass` | `ci.yml`, kein Push/Deploy |
| DB-Dateimodi | `pass` | `0700`/`0600`, P32-Befund behoben |
| Testprotokoll | `pass` | `/tmp/opencode/p37-final.log` (601 passed) |
| Externe Security-Scanner | `prepared_unverified` | Workflow vorhanden, nicht ausgeführt |
| Produktivfreigabe | `not_provided` | kein Deployment, keine Produktiv-DB |

**Entscheidung:** `release_ready: false` / `NICHT FREIGEGEBEN`.

## 3. Testergebnisse

```
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p37-focused python -m pytest -q \
  tests/test_p37_release_readiness.py
5 passed, 1 warning in 0.38s
```

| Test | Ergebnis | Nachweis |
|---|---|---|
| Echtes Repo ohne fehlgeschlagene Gates | passed | keine `fail`-Prüfung |
| Fehlendes Artefakt wird `fail` | passed | `required_artifacts` |
| Unsichere Compose wird erkannt | passed | `read_only: false` → `fail` |
| Testprotokoll-Parser | passed | Erfolg vs. `1 failed` |
| CLI schreibt JSON und Markdown | passed | beide Dateien vorhanden |

Vollständige Suite mit isoliertem `SOC_DATA_DIR`:

```
PYTHONPATH=. SOC_DATA_DIR=/tmp/opencode/p37-final python -m pytest -q
601 passed, 1 warning in 647.62s (0:10:47)
SUITE_EXIT=0
```

Das sind 596 bestehende Tests plus die fünf neuen P37-Tests. Die einzige
Warnung bleibt die umgebungsbedingte Starlette-Deprecation. Das Ergebnis der
maschinellen Bewertung liegt in `RELEASE_READINESS.json` und
`RELEASE_READINESS.md`.

### Echter GitHub-Lauf und Follow-up

Der erste GitHub-Run dieses Branches (`46351732143`) endete mit
`conclusion: failure`. Drei Jobs waren `success`
(`Vorhandene Supply-Chain-Artefakte prüfen`, `Tests mit isoliertem
SOC_DATA_DIR`, `Compose-Konfiguration und lokaler Image-Build`); der Job
`Statische Prüfungen` scheiterte im Schritt `Whitespace im Diff prüfen`.

Ursache: `render_markdown()` erzeugte in `RELEASE_READINESS.md` zwei
Markdown-Hartumbrüche als zwei Leerzeichen am Zeilenende. `git diff --check`
meldete `RELEASE_READINESS.md:3` und `:4` als trailing whitespace.

Korrektur: die Kopfzeilen werden jetzt ohne Zeilenenden-Leerzeichen
geschrieben; der Bericht wurde erneut erzeugt. Lokal ist `git diff --check`
sauber, die fünf P37-Tests bleiben unverändert grün. Kein Test, keine
Sicherheitsprüfung und kein Nachweis wurde abgeschwächt.

Der erneute GitHub-Run nach dem Follow-up-Commit (`3276839`) war
`46352467047` mit **`conclusion: success`**. Alle vier Jobs waren `success`:
`Statische Prüfungen`, `Vorhandene Supply-Chain-Artefakte prüfen`,
`Tests mit isoliertem SOC_DATA_DIR`, `Compose-Konfiguration und lokaler
Image-Build`. Weitere Runs oder Security-Scans werden nicht behauptet.

## 4. Ehrliche Grenzen

- Kein Penetrationstest, keine externen Scanner, keine Produktivdatenbank.
- Keine Signatur, keine Provenance, kein Registry-Push, kein Deployment.
- P28/P29 und externe Feeds bleiben `prepared_unverified` bzw. deaktiviert.
- SQLite-Single-Writer; keine produktive Last- oder Restore-Übung.
- P36-Messwerte stammen aus einem lokalen In-Process-TestClient, nicht aus
  Produktion.

Die maschinelle Bewertung ist eine **Entscheidungshilfe**, keine Freigabe.
