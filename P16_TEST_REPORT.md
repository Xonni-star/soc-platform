# P16 – Testbericht

## Umgebung

- isoliertes `SOC_DATA_DIR` über `tests/conftest.py` (keine Produktivdaten);
- `.venv/bin/python` (System-Python hat kein pytest/esprima);
- KI extern/privat in Tests deaktiviert;
- keine Netzwerkverbindung, keine echten Angriffe, keine SOAR-Ausführung.

## Ausgeführte Prüfungen

| Prüfung | Ergebnis |
|---|---|
| `.venv/bin/python -m py_compile soc/...` | erfolgreich |
| `.venv/bin/python -c "import esprima; esprima.parseScript(...)"` | `js ok` |
| `.venv/bin/python -m pytest -q -p no:warnings -m phase16` | `15 passed` |
| `.venv/bin/python -m pytest -q -p no:warnings` | `168 passed` |

## Abgedeckte Tests (tests/test_phase16.py)

1. Schema v16 idempotent, 12 Tabellen, Seeds vorhanden.
2. OpenAPI enthält alle 19 Range-Pfade inkl. Detailpfade.
3. Alle Endpunkte ohne Token abgewiesen.
4. `read_only` darf lesen, aber nicht simulieren, abbrechen, Regeln oder
   Einstellungen ändern und keine Berichte erzeugen.
5. Szenarien und Regeln enthalten nur `sim_*`-Eventtypen und harmlose Marker.
6. Lauf: Namespace, Seed, Isolationsflags, `is_demo`-Alerts, keine
   `soar_executions`, Audit mit alt/neu/Grund.
7. Ground Truth vorhanden, Validierungsergebnisse referenzieren Erwartungen,
   Formeln und Latenz aus DB nachgerechnet.
8. Timeline/Replay erzeugen keine neuen Events.
9. Deaktivierte Regel → `false_negative`, Recall 0, MITRE-Gap.
10. Zusätzliche unerwartete Regel → `false_positive`, Precision < 1.
11. Abbruch-Flag auditiert und wirksam im Simulationsloop (`cancelled`).
12. Egress kann nicht aktiviert werden; Konfiguration hart `False`.
13. Unbekannter Lauf/unbekanntes Szenario → 404 mit expliziter Meldung.
14. Bericht enthält ausschließlich P16-Quellen und `simulated_only=true`.
15. Frontend: 18 Navigationseinträge, 18 Titles/Access/Groups/Views,
    `data-rng`-Delegation.

## Nicht verifiziert

- echte externe Systeme, echte Angreifer, echte Netzwerk- oder VM-Infrastruktur:
  bewusst nicht Bestandteil von P16;
- paralleler Abbruch unter Produktionslast: Läufe sind kurz und synchron; das
  Flag wird im Loop geprüft, kann aber nach Laufende gesetzt werden.
