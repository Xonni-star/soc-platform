# P19 – API

Alle Endpunkte unter `/api/identity` benötigen JWT. Lesen erfordert `identity.view`.
Schreiben erfordert `identity.review.manage`, `identity.export` oder
`identity.settings.manage`. Alle Pydantic-Modelle verwenden `extra="forbid"`.

| Methode | Pfad | Recht |
|---|---|---|
| GET | /overview | identity.view |
| GET | /identities, /identities/{user_id} | identity.view |
| GET | /roles, /permissions, /effective-access, /privileged | identity.view |
| GET | /mfa-posture, /sessions, /logins, /auth-events | identity.view |
| GET | /links, /dependencies | identity.view |
| POST | /links/sync, /links | identity.review.manage |
| POST/DELETE | /dependencies, /dependencies/{dependency_uid} | identity.review.manage |
| GET | /secrets, /rotation, /dormant | identity.view |
| POST | /refresh | identity.review.manage |
| GET/PATCH | /findings, /findings/{finding_uid} | view / review.manage |
| GET | /risk-snapshots, /snapshots | identity.view |
| GET/POST | /reviews | view / review.manage |
| GET | /reviews/items | identity.view |
| PATCH | /reviews/items/{review_item_uid} | identity.review.manage |
| POST | /reviews/{review_uid}/close | identity.review.manage |
| GET/PATCH | /recommendations, /recommendations/{recommendation_uid} | view / review.manage |
| POST | /identities/{user_id}/report | identity.export |
| GET | /audit, /settings | identity.view |
| POST | /settings | identity.settings.manage |

Für alle Mutationen gilt: nicht leere Begründung, alt/neu im Auditdetail und
Actor-IP/Zeitpunkt im zentralen Audit. Es gibt bewusst keine Endpunkte zum Anlegen,
Ändern, Löschen, Zurücksetzen oder Widerrufen von P3-Konten, MFA, Rollen oder Sessions.
