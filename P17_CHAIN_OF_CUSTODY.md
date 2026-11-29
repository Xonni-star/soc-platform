# P17 – Beweiskette und Integrität

Jedes Beweismittel erhält bei der Erhebung einen kanonischen SHA-256. Der Fingerabdruck wird zusammen mit acquired_at, Actor, Methode, Quelle und Größe gespeichert. Jede nachfolgende Aktion erzeugt ein custody_event mit hash_before/hash_after, holder_from/to, Actor, IP und Begründung.

Die Verifikation berechnet den Hash erneut aus der Primärdatei bzw. dem kanonischen Datensatz:
- gleich → verified;
- Datei fehlt → missing;
- abweichend → mismatch.

Ein mismatch wird nie automatisch korrigiert; der alte Hash bleibt in p17_verifications und im zentralen audit_log sichtbar. Analysen über mismatch-Beweismittel erzeugen zusätzlich einen Integrity-Finding.
