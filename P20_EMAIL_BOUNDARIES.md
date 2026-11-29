# P20 – sichere Verarbeitungsgrenzen

## Nicht vertrauenswürdige Eingaben
EML-Dateien, HTML, Header, Anhänge und URLs werden als feindlich behandelt. Die API nimmt
Text entgegen; es gibt keinen Pfad, auf dem eine Datei von der Platte ausgeführt oder ein
entfernter Endpunkt kontaktiert wird.

## HTML
`SafeHTMLParser` erlaubt nur Text und die Attribute `href`/`src` an `a`, `img` und `area`.
Aktive Elemente (`script`, `style`, `iframe`, `object`, `embed`, `form`, `svg`, `math`, `link`,
`meta`, `base`, `applet`, `frame`, `frameset`) werden samt Inhalt verworfen. Danach werden
Steuerzeichen entfernt und die Textlänge begrenzt.

## URLs (SSRF-Schutz)
- nur `http` und `https` werden normalisiert; alle anderen Schemata werden als
  `blocked://…` markiert;
- localhost, `.local`, `.internal`, Metadaten-Hosts, IP-Literale, private, Loopback-,
  Link-Local-, reservierte und multicast-Adressen werden markiert;
- Shortener und Punycode erhöhen den Risikoscore;
- Query- und Fragmentanteile werden nicht in die gespeicherte URL übernommen;
- es gibt keinen DNS-Auflösungs- oder HTTP-Abrufpfad.

## Anhänge
Dateiname wird über `os.path.basename` begrenzt. Anhangsbytes werden nur im Speicher gehasht;
es gibt keine Ablage unter einem benutzerkontrollierten Pfad, keine Entpackung und keine
Ausführung. Verdächtige Endungen und Doppelendungen werden als Findings dokumentiert.

## Prompt Injection
Muster wie „ignore previous instructions“, „reveal system prompt“, „developer mode“,
„you are now admin“ und Tool-Marker werden entfernt, durch `[ENTFERNTE-ANWEISUNG]` ersetzt
und in `p20_injection_events` protokolliert. Entfernte Inhalte fließen nicht in die
Risikoentscheidung als Anweisung ein, sondern nur als Risikofaktor.

## Redaction
`redact()` maskiert Werte zu `password`, `passwd`, `passphrase`, `secret`, `token`, `cookie`,
`authorization` und `api_key`. Zusätzlich werden Steuerzeichen entfernt und alle Ausgaben in
API und UI escaped.

## Response
`create_response` erlaubt ausschließlich `dry_run=true`. Erlaubte Arten sind
`quarantine_request`, `sender_block_request`, `url_block_request` und `awareness_followup`.
Die einzigen lokalen Wirkungen sind `p20_senders.reputation` und `p20_urls.risk_flags`.
Freigaben ändern nichts an externen Systemen; die Umsetzung bleibt manuell.
