# P24 – Datensicherheitsgrenzen

## Connectoren und externe Systeme

P24 kennt vorbereitete Connector-Arten für Endpoint, Dateisystem, E-Mail,
Cloud-Storage, Datenbank, Web und Netzwerk. Jeder Connector wird mit
`status=prepared_unverified`, `enabled=0`, `verified=0`, `health=nicht abgefragt`,
`quota_status=nicht abgefragt`, `rate_limit_status=nicht abgefragt` und
`permission_status=unbekannt` angelegt. Test und Retry dokumentieren nur diesen
Status; sie stellen keine Verbindung her.

Es gibt keine echten Cloud-, E-Mail-, Datenbank-, Endpoint-, Web- oder
Netzwerk-API-Aufrufe und keine Zugangsdaten aus produktiven Systemen.

## Inventare und Discovery

Discovery bedeutet ausschließlich das Parsen lokaler, nicht vertrauenswürdiger
JSON-Metadaten. Es werden keine Dateiinhalte gelesen, keine Hosts gescannt und
keine fremden Systeme abgefragt. Dokumente sind größenbegrenzt; Listen und
Freitextfelder sind gekappt; unbekannte Felder werden in API-Modellen abgelehnt.

## Geheimnisse und Datenminimierung

Namen wie `password`, `secret`, `token`, `api_key` und `authorization` werden immer
maskiert. Erkannte Geheimniswerte werden durch `[REDACTED]` ersetzt. Credential-
Referenzen werden nur als `[REDACTED]` und als SHA-256-Fingerprint gespeichert.
Berichte, Audit und Ereignisse enthalten keine Klartextgeheimnisse.

Zweckbindung wird als Metadatum `purpose` erfasst; Standard ist `unbekannt`.
Aufbewahrungsrichtlinien werden dokumentiert, aber nicht automatisch ausgeführt;
Löschungen erfolgen nur manuell nach Freigabe.

## Analyse und KI

Klassifizierung ist regelbasiert und nutzt nur lokale Metadaten. Exfiltrations-
und Insider-Hinweise sind technische Hinweise für Menschen, keine Beschuldigungen
und keine automatisierten Personalentscheidungen. Die lokale KI nutzt P13-
Guardrails, liefert eine deterministische Empfehlung mit Zitaten und blockiert
Prompt-Injection.

## Response

DLP-Policies laufen im Testmodus. Erlaubt sind nur `alert`, `review` und `log`.
Response-Aktionen sind Dry-Runs und benötigen zwei verschiedene Freigaben. Es
gibt keine produktive Blockierung, keine Kontosperrung und keine Änderung an
E-Mail-, Web-, Cloud-, Datenbank- oder Endpoint-Systemen.

## Gesperrte Einstellungen

Fetch, aktives Scannen, produktive Response und externe KI sind hart deaktiviert
und können nicht über die API aktiviert werden. Der Service enthält keine
Netzwerk-, Socket-, Subprocess- oder Dynamikausführungs-Pfade.

## P23

P23 Network Intelligence ist nicht implementiert. P24 behandelt es als fehlt,
erfindet keine P23-Daten und behauptet keine P23-Verbindung.
