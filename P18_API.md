# P18 – API

Alle Endpunkte unter /api/assets benötigen JWT. Lesen: assets.view. Schreiben:
assets.ci.manage, assets.relation.manage, assets.discovery.manage, assets.reconcile,
assets.export oder assets.settings.manage. Alle Pydantic-Modelle: extra="forbid".

| Methode | Pfad | Recht |
|---|---|---|
| GET | /overview | assets.view |
| GET/POST | /items | view / ci.manage |
| GET/PATCH | /items/{ci_uid} | view / ci.manage |
| POST | /sync-assets | assets.ci.manage |
| GET/POST | /relations | view / relation.manage |
| DELETE | /relations/{relation_uid} | assets.relation.manage |
| GET | /service-map | assets.view |
| GET/POST | /sources | view / discovery.manage |
| GET | /discovered | assets.view |
| POST | /sources/{source_uid}/import | assets.discovery.manage |
| GET | /scans | assets.view |
| POST | /exposures/refresh | assets.reconcile |
| GET | /exposures | assets.view |
| POST | /reconciliation | assets.reconcile |
| GET | /gaps | assets.view |
| POST | /discovered/{discovery_uid}/adopt | assets.reconcile |
| GET | /vulnerabilities, /network, /risk | assets.view |
| GET | /changes, /audit | assets.view |
| POST | /items/{ci_uid}/report, /items/{ci_uid}/export | assets.export |
| GET/POST | /settings | view / settings.manage |

Alle mutationstragenden Aufrufe benötigen eine Begründung und werden auditiert.
