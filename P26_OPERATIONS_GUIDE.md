# P26 – Betriebsanleitung: Security Awareness & Human Risk

Stand: 2026-11-29  
Branch: `feature/p26-security-awareness-human-risk`

## 1. Anmelden und Navigation

Die Ansichten liegen unter `SECURITY AWARENESS & HUMAN RISK`. Der Zugriff
erfolgt über `awareness.view`; Aktionen werden zusätzlich über die jeweiligen
`awareness.*`-Schreibrechte freigegeben. `read_only` kann alle Ansichten lesen,
aber keine Aktion ausführen.

## 2. Lokale Daten importieren

1. Ansicht `Awareness Command Center` oder `Mitarbeiterübersicht` öffnen.
2. `Lokales Dokument importieren` wählen und ein JSON-Dokument mit `source`,
   `source_ref` und `document` übergeben.
3. Eine Begründung angeben. Der Import ist idempotent; Duplikate und zu große
   Dokumente werden abgelehnt.
4. Secret-ähnliche Werte werden vor der Speicherung maskiert. Importierte Daten
   erscheinen in `sources`, `correlations` und den betroffenen Entitätslisten.

Der Import ist keine HR-Schnittstelle: `AWARENESS_HR_FEED_ENABLED` ist `False`.

## 3. Trainings, Kurse und Lernpfade

- Trainings, Kurse, Module, Quizze, Fragen und Antworten werden über die
  jeweiligen Verwaltungsansichten erfasst.
- Lernpfade verknüpfen Module über `path-steps`; Fortschritt und Einschreibungen
  bleiben lokale Dokumentation.
- Es gibt keine automatische Einschreibung: `AWARENESS_AUTO_ENROLL_ENABLED`
  ist `False`.
- Zertifikate und Qualifikationen werden manuell mit Begründung erfasst.

## 4. Phishing-Simulationen und Kampagnen

1. Vorlage mit harmlosem Inhalt anlegen; keine echten Login-Links, keine
   Credential-Felder.
2. Simulation anlegen; sie startet automatisch als `prepared`, `dry_run=1`,
   `external=0`.
3. Nur genehmigte Empfänger mit `status=approved` hinzufügen. Adressen werden
   maskiert.
4. Zwei verschiedene Freigaber mit `awareness.phishing.approve` geben die
   Simulation frei. Der Antragsteller kann nicht selbst freigeben.
5. Kampagnen folgen demselben Vier-Augen-Muster über `awareness.approve`.
6. Phishing-Meldungen werden in `Phishing-Meldungen` triagiert; daraus werden
   keine automatischen Maßnahmen gegen Personen abgeleitet.

Es wird keine Nachricht versendet. Simulationsereignisse sind lokale
Dokumentation.

## 5. Human Risk

- Risiken werden mit `explainable_factors` und Quelle erfasst.
- `Human Risk Management` zeigt Faktoren, Score und Empfehlungen.
- Die Freigabe einer Risikobewertung (`review`) benötigt eine Begründung und
  erzeugt einen Audit-Eintrag.
- Scores dürfen nicht als Grundlage für automatische Bestrafung verwendet
  werden.

## 6. Benachrichtigungen und Kalender

Benachrichtigungen und Vorlagen sind Entwürfe. Der Versandstatus bleibt
`nicht versendet`; `acknowledge` dokumentiert nur die lokale Kenntnisnahme.
Kalendereinträge planen Awareness-Termine ohne externe Einladungen.

## 7. KI-Assistent

Der Assistent nutzt lokal-deterministische P13-Funktionen. Er liefert
Empfehlungen mit Quellen und Unsicherheiten. Externe KI-Provider sind nicht
vorhanden. Prompt-Injection wird blockiert und protokolliert.

## 8. Connectoren

Connectoren werden vorbereitet, aber nie verbunden. `Testen` und
`Erneut prüfen` schreiben nur einen Statusdatensatz und Audit-Eintrag. Es gibt
keine Netzwerkzugriffe.

## 9. Berichte

`Berichte & Analyse` bietet 11 Typen in JSON, CSV und PDF. Downloads enthalten
`X-Report-Uid`. Berichte spiegeln den lokalen Datenstand zum Erstellungszeitpunkt
und enthalten keine Klartext-Kontaktdaten.

## 10. Bekannte Grenzen

Keine externen Provider, keine echten Phishing-Versände, keine
Mitarbeiterüberwachung, keine automatischen Maßnahmen, kein P23, keine
produktiven Änderungen. Weitere Details stehen in
`P26_DATA_SECURITY_BOUNDARIES.md` und `P26_FINAL_AUDIT.md`.
