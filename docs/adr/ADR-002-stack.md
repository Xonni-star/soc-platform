# ADR-002: Python/FastAPI, SQLite und Vanilla-JS-SPA

- Datum: 2026-11-28
- Status: Akzeptiert

## Kontext

Die Plattform soll auf einem Pi 5 (aarch64, 8 GB RAM) betrieben werden, ohne bestehende Dienste auf Port 80, 443 oder 8080 zu stören. Externe CDN-Abhängigkeiten sind unerwünscht.

## Entscheidung

- Backend: Python 3.11 mit FastAPI und Uvicorn.
- Persistenz: SQLite im WAL-Modus, lokales Datenverzeichnis.
- Frontend: statische SPA mit Vanilla JavaScript, eigenem CSS und lokal gehosteten Assets.
- Auth: PyJWT, PBKDF2-HMAC-SHA256, TOTP und Fernet.
- Berichte: reportlab für PDF, csv für Exporte.

## Konsequenzen

- Geringer Ressourcenbedarf und einfache Installation via venv oder Docker.
- Keine Browser-Laufzeitabhängigkeit von CDNs.
- Für mehrere parallele Schreiber ist SQLite nicht vorgesehen; das SOC nutzt daher einen zentralen Worker.
