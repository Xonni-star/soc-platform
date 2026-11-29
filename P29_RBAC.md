# P29 Supply Chain Risk – RBAC und Rechte

**Status:** implementiert und getestet. Quellen: `soc/iam_catalog.py:320-340`
(21 Rechte), `soc/iam_catalog.py:513-525` (Rollenbündel),
`soc/iam_catalog.py:527-603` (Rollenbindungen), `soc/iam_catalog.py:669-675`
(kritische Rechte). Der API-Router prüft die Rechte in
`soc/routers/supply_chain.py:21` ff.; das Frontend blendet Aktionen über
`can(...)` aus (`static/js/app.js:18694` ff.).

## 1. Vollständige Rechteliste (exakt 21)

| Recht | Bedeutung |
|---|---|
| `supply.view` | Supply Chain Risk Center ansehen (Basis für alle 24 Views) |
| `supply.source.manage` | P29-Quellendokumentation verwalten |
| `supply.connector.manage` | P29-Connectoren unverifiziert vorbereiten und testen |
| `supply.supplier.manage` | Lieferanten und Bewertungen pflegen |
| `supply.product.manage` | Produkte des Lieferketteninventars pflegen |
| `supply.component.manage` | Komponenten des Lieferketteninventars pflegen |
| `supply.dependency.manage` | Lokale Abhängigkeitsrelationen pflegen |
| `supply.artifact.manage` | Artefakte und Hashreferenzen dokumentieren |
| `supply.declaration.manage` | Lokal deklarierte Komponentenlisten pflegen |
| `supply.access.manage` | Third-Party-Zugriffsreferenzen auf P19 pflegen |
| `supply.risk.manage` | Lieferkettenrisiken und Behandlungen pflegen |
| `supply.incident.manage` | Lieferanten-/Komponentenincidents dokumentieren |
| `supply.review.manage` | Lieferantenreviews und Feststellungen dokumentieren |
| `supply.exception.manage` | Ausnahmen mit Bedingungen und Ablaufdatum verwalten |
| `supply.posture.manage` | Lokale deterministische Lieferkettenposture bewerten |
| `supply.evidence.manage` | Evidenzreferenzen und Verknüpfungen dokumentieren |
| `supply.change.manage` | Änderungshistorie und Auswirkungen erfassen |
| `supply.reference.manage` | UID-Referenzen auf P18/P19/P25/P27/P17/P11/P12 pflegen |
| `supply.settings.manage` | P29-Einstellungen und Freigaben verwalten |
| `supply.report.manage` | P29-Berichtsvorlagen verwalten |
| `supply.export` | P29-Berichte erstellen und Exporte auditieren |

## 2. Rollenbündel

Die Bündel sind additiv zu den bestehenden Rollen:

- `_SUPPLY_VIEW = {supply.view}` (`soc/iam_catalog.py:513`),
- `_SUPPLY_ANALYST` = View + Fachrechte + `supply.report.manage` +
  `supply.export` (`soc/iam_catalog.py:514-521`),
- `_SUPPLY_MANAGER` = Analyst + `supply.source.manage`,
  `supply.connector.manage`, `supply.posture.manage`
  (`soc/iam_catalog.py:522-524`),
- `_SUPPLY_ADMIN` = Manager + `supply.settings.manage`
  (`soc/iam_catalog.py:525`).

## 3. Rollenbindungen

| Rolle | P29-Rechte |
|---|---|
| `admin` | alle 21 (`set(PERMISSIONS)`, `soc/iam_catalog.py:528`) |
| `soc_admin` | `_SUPPLY_ADMIN` (`soc/iam_catalog.py:541`) |
| `soc_manager` | `_SUPPLY_MANAGER`, ohne `supply.settings.manage` (`soc/iam_catalog.py:555`) |
| `analyst_l1` | nur `supply.view` (`soc/iam_catalog.py:562`) |
| `analyst_l2` | `_SUPPLY_ANALYST` (`soc/iam_catalog.py:574`) |
| `analyst_l3` | `_SUPPLY_ANALYST` (`soc/iam_catalog.py:588`) |
| `auditor` | `supply.view` + `supply.export`, keine Mutation (`soc/iam_catalog.py:598-601`) |
| `read_only` | **ausschließlich** `supply.view` (`soc/iam_catalog.py:602`) |

`read_only` kann damit alle 24 Views lesen, aber keine Einstellung, Entität,
Quelle, Posture, Analyse oder Freigabe verändern und keinen Export erzeugen.
Dies wird durch `tests/test_phase29.py::test_read_only_permissions_forbidden`
gegen echte HTTP-Antworten geprüft (erwartet 401/403 für acht Mutationen).

Alle 20 schreibenden `supply.*`-Rechte stehen zusätzlich in
`CRITICAL_PERMISSIONS` (`soc/iam_catalog.py:669-675`), d.h. sie dürfen nur von
einem Super Admin vergeben werden. `supply.view` ist bewusst nicht kritisch,
damit Leserollen ohne ADMIN-Zuweisung funktionieren.

## 4. Frontend-Absicherung

- Alle 24 Views stehen in `VIEW_ACCESS[id] = 'supply.view'`
  (`static/js/app.js:1369`) und werden über `can('supply.view')` geprüft.
- Aktionen werden über `P29_ACTION_PERMS` (`static/js/app.js:18703` ff.) und
  `p29EntityBtn()` (`static/js/app.js:18519` ff.) erst nach `can(...)` angeboten.
- Buttons ohne passendes Recht werden gar nicht erst gerendert; ein direkter
  Klick auf einen dennoch vorhandenen Button wird erneut abgewiesen.
- Die Exportfunktion `p29DownloadReport()` (`static/js/app.js:18715` ff.)
  verlangt `supply.export` und benutzt den JWT des angemeldeten Nutzers.

## 5. API-Absicherung

Jeder schreibende Endpunkt kombiniert einen `require(...)`-Dependency mit
einer validierten Begründung. Pydantic-Modelle verwenden `extra='forbid'`
(`soc/routers/supply_chain.py:24`), damit keine Rechte über zusätzliche
Felder umgangen werden können. Actor und Client-IP kommen aus der
authentifizierten Anfrage, nie aus dem Request-Body.
