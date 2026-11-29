# ADR-001: Eigenständiges SOC ohne Fremdrepo

- Datum: 2026-11-28
- Status: Akzeptiert

## Kontext

Ein bestehendes Projekt `SecurityOps-Platform` existiert bereits. Die Anforderung lautet ausdrücklich, ein eigenständiges SOC zu bauen, das keine Verbindung zu diesem Repository, dessen Datenbank, Benutzern, Modulen oder APIs hat.

## Entscheidung

Das SOC liegt in einem separaten Verzeichnis `/home/alexander1981/soc-platform` mit eigenem Datenmodell, eigener Authentifizierung, eigener Konfiguration und eigenem Git-Verlauf. Es werden keine Imports, Symlinks, Datenbankverbindungen oder Netzwerkaufrufe in Richtung des alten Projekts verwendet.

## Konsequenzen

- Keine Abhängigkeit von fremden Schemas oder Zugangsdaten.
- Höherer Initialaufwand, dafür klare Besitzgrenzen und einfache Auditierbarkeit.
- Der bestehende Clone bleibt unberührt.
