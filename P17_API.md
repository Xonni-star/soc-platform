# P17 – API

Alle Endpunkte unter /api/forensics benötigen JWT. Lesen: forensics.view. Schreiben: eigene Berechtigungen. Alle Modelle: extra="forbid".

| Methode | Pfad | Recht |
|---|---|---|
| GET | /overview | forensics.view |
| GET/POST | /cases | view / case.manage |
| GET/PATCH | /cases/{uid} | view / case.manage |
| POST | /cases/{uid}/acquire | evidence.collect |
| POST | /cases/{uid}/collect-incident | evidence.collect |
| POST | /cases/{uid}/upload (multipart) | evidence.collect |
| GET | /evidence, /evidence/{uid} | view |
| POST | /evidence/{uid}/verify, /evidence/verify-all | evidence.verify |
| GET | /verifications, /custody, /analyses, /findings, /artifacts, /timeline | view |
| POST | /evidence/{uid}/transfer, PATCH /evidence/{uid}/seal | custody.manage |
| POST | /analyses?evidence_uid= | analysis.manage |
| GET | /linked/alerts, /linked/incidents, /search | view |
| POST | /cases/{uid}/holds, /holds/{uid}/release | legal_hold.manage |
| GET | /holds | view |
| POST | /cases/{uid}/reports, /cases/{uid}/exports | report.manage |
| GET | /reports/{uid}/download, /exports/{uid}/download | report.manage |
| GET | /audit | view |
| GET/POST | /settings | view / settings.manage |

Alle schreibenden Aufrufe benötigen eine Begründung und werden auditiert.
