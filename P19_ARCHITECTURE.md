# P19 – Architektur

```
UI (20 Views, data-idn)
   ↓ JWT
Router /api/identity (security.require, Pydantic strict)
   ↓
Service soc/identity_intel.py
   ↓ liest
users · roles · role_permissions · user_roles · user_permissions
sessions · login_history · auth_events · ingest_tokens · source_credentials
assets · p18_ci · p18_relations (nur lesend)
   ↓ schreibt
p19_* Tabellen · zentrales audit_log
```

## Wiederverwendung und Grenzen
- Keine zweite Benutzer-, Rollen-, Session- oder Authentifizierungsverwaltung.
- P3 bleibt die einzige Quelle für Konten, Passwörter, MFA und Berechtigungen.
- Bestehende Rollen-/Berechtigungskataloge aus `iam_catalog` werden direkt genutzt.
- Keine KI-Entscheidungen; Empfehlungen sind reine Dokumentation.
- Kein Schreibzugriff auf P3-Tabellen; kein Widerruf von Sessions und keine MFA-Aktion.
- Externe Identity Provider sind nicht angebunden und werden nicht vorgetäuscht.
- Unbekannte Werte werden explizit als `unbekannt`/`unverified` angezeigt.
