"""Zentrale Rollen- und Berechtigungskataloge für Phase 3.

Die alten Punkte-/Doppelpunkt-Bezeichnungen aus Phase 1/2 bleiben als Aliase
erhalten, damit bestehende Endpunkte und Clients nicht brechen. Nach außen
werden ausschließlich die hier definierten kanonischen Berechtigungen
ausgegeben.
"""
from __future__ import annotations

PERMISSIONS: dict[str, str] = {
    "dashboard.view": "Command Center ansehen",
    "analytics.view": "Kennzahlen und Analysen ansehen",
    "events.view": "Ereignisse ansehen",
    "events.search": "Ereignisse durchsuchen",
    "events.ingest": "Ereignisse aufnehmen",
    "events.ack": "Ereignisse bestätigen",
    "events.export": "Ereignisse exportieren",
    "alerts.view": "Alarme ansehen",
    "alerts.update": "Alarme bearbeiten",
    "alerts.assign": "Alarme zuweisen",
    "alerts.resolve": "Alarme lösen",
    "alerts.export": "Alarme exportieren",
    "alerts.prioritize": "Alarmpriorität festlegen",
    "incidents.view": "Incidents ansehen",
    "incidents.create": "Incidents anlegen",
    "incidents.update": "Incidents bearbeiten",
    "incidents.assign": "Incidents zuweisen",
    "incidents.close": "Incidents schließen",
    "incidents.comment": "Incidents kommentieren",
    "incidents.resolve": "Incidents lösen",
    "incidents.escalate": "Incidents eskalieren",
    "incidents.delete_evidence": "Incident-Beweise entfernen",
    "incidents.export": "Incidents exportieren",
    "incidents.tasks": "Incident-Aufgaben verwalten",
    "incidents.merge": "Incidents zusammenführen und trennen",
    "sla.view": "SLA-Übersicht ansehen",
    "sla.configure": "SLA- und Eskalationsregeln ändern",
    "notifications.view": "Benachrichtigungen ansehen",
    "notifications.configure": "Benachrichtigungsregeln ändern",
    "saved_filters.manage": "Gespeicherte Filter verwalten",
    "incident_categories.manage": "Incident-Kategorien verwalten",
    "incident_rules.manage": "Incident-Automatisierungsregeln verwalten",
    "threat_intelligence.view": "Threat Intelligence ansehen",
    "threat_intelligence.manage": "Threat Intelligence verwalten",
    "network.view": "Netzwerk ansehen",
    "network.manage": "Netzwerkkonfiguration ändern",
    "endpoint.view": "Endpunkte ansehen",
    "endpoint.manage": "Endpunkte verwalten",
    "vulnerability.view": "Schwachstellen ansehen",
    "vulnerability.manage": "Schwachstellen verwalten",
    "soar.view": "SOAR ansehen",
    "soar.execute": "Response-Aktionen ausführen",
    "soar.approve": "Response-Aktionen freigeben",
    "rules.view": "Erkennungsregeln ansehen",
    "rules.manage": "Erkennungsregeln verwalten",
    "playbooks.view": "Playbooks ansehen",
    "playbooks.manage": "Playbooks verwalten",
    "reports.view": "Reports ansehen",
    "reports.export": "Reports exportieren",
    "audit.view": "Auditprotokoll lesen",
    "security_log.view": "Authentifizierungsprotokoll lesen",
    "users.view": "Benutzer ansehen",
    "users.manage": "Benutzerverwaltung mit eingeschränkter Rollenvergabe",
    "users.create": "Benutzer anlegen",
    "users.update": "Benutzer bearbeiten",
    "users.delete": "Benutzer deaktivieren und archivieren",
    "users.reset_password": "Passwörter zurücksetzen",
    "users.manage_sessions": "Benutzersitzungen verwalten",
    "roles.view": "Rollen ansehen",
    "roles.manage": "Rollen verwalten",
    "permissions.view": "Berechtigungen ansehen",
    "permissions.manage": "Berechtigungen zuweisen",
    "policies.view": "Sicherheitsrichtlinien ansehen",
    "policies.manage": "Sicherheitsrichtlinien ändern",
    "sessions.view": "Sitzungen ansehen",
    "sessions.revoke": "Sitzungen widerrufen",
    "integrations.manage": "Integrationen verwalten",
    "sources.view": "Datenquellen ansehen",
    "sources.manage": "Datenquellen verwalten",
    "system.view": "Systemstatus ansehen",
    "system.configure": "Systemkonfiguration ändern",
    "intelligence.view": "Intelligence Center ansehen",
    "intelligence.manage": "Intelligence-Berechnungen ausführen",
    "risk.view": "Risikobewertungen ansehen",
    "risk.manage": "Risikobewertungen neu berechnen",
    "risk_config.manage": "Risikogewichtungen und Schwellen ändern",
    "risk_case.create": "Risk Cases erstellen",
    "risk_case.update": "Risk Cases bearbeiten",
    "risk_acceptance.approve": "Risikoakzeptanzen genehmigen",
    "recommendation.manage": "Sicherheitsempfehlungen verwalten",
    "executive.view": "Management- und Executive-Übersicht ansehen",
    "compliance.view": "Governance- und Compliance-Übersicht ansehen",
    "compliance.manage": "Compliance-Controls, Richtlinien und Prüfungen verwalten",
    "compliance.approve": "Richtlinien freigeben",
    "audit.manage": "Audits und Findings verwalten",
    "remediation.manage": "Maßnahmen und Finding-Status verwalten",
    "evidence.manage": "Compliance-Nachweise hinzufügen",
    "ai.view": "KI-Assistent und KI-Status ansehen",
    "ai.chat": "KI-Analyse mit freigegebenem Kontext anfordern",
    "ai.manage": "KI-Provider und Wissensbasis verwalten",
    "ai.read": "KI-Lesewerkzeuge ausführen",
    "ai.write": "KI-Schreibwerkzeuge vorschlagen und freigeben",
    "ai.execute": "KI-Ausführungswerkzeuge freigeben",
    "ai.approve": "KI-Werkzeugaufrufe freigeben",
    "command_center.view": "SOC Command Center ansehen",
    "command_center.manage": "Command-Center-Konfiguration und Lagebild ändern",
    "operations.view": "Live-Operations-Wall und operative Vorgänge ansehen",
    "operations.manage": "Operative Steuerung und Freigaben ausüben",
    "analysts.view": "Analystenverfügbarkeit und Auslastung ansehen",
    "analysts.manage": "Analystenstatus und Verfügbarkeit ändern",
    "teams.view": "SOC-Teams und Zuständigkeiten ansehen",
    "teams.manage": "SOC-Teams und Mitgliedschaften ändern",
    "incidents.coordinate": "Incident-Leitung und Koordination ausüben",
    "tasks.assign": "Operative Aufgaben zuweisen",
    "tasks.manage": "Operative Aufgaben verwalten",
    "infrastructure.view": "Kritische Infrastrukturübersicht ansehen",
    "notifications.manage": "Zentrale Benachrichtigungen verwalten",
    "shift_management.view": "Schicht- und Bereitschaftsplanung ansehen",
    "shift_management.manage": "Schichten und Übergaben verwalten",
    "quality.view": "SOC Quality Assurance ansehen",
    "quality.review": "Qualitätsbefunde und False-Positive-Reviews bewerten",
    "quality.issue.manage": "Qualitätsprobleme verwalten",
    "quality.rca.manage": "Root-Cause-Analysen verwalten",
    "quality.improvement.manage": "Verbesserungsmaßnahmen verwalten",
    "quality.change.manage": "Änderungen und Regressionseinträge verwalten",
    "quality.test.run": "Freigegebene Testprofile ausführen",
    "quality.test.cancel": "Laufende Testläufe abbrechen",
    "quality.slo.manage": "Quality-SLO-Ziele verwalten",
    "quality.report.manage": "Qualitätsberichte erstellen und exportieren",
    "quality.settings.manage": "Qualitätsgrenzwerte und Runner-Einstellungen ändern",
    "range.view": "SOC Cyber Range ansehen",
    "range.simulate": "Harmlose Range-Simulationen starten",
    "range.cancel": "Laufende Range-Simulationen abbrechen",
    "range.rule.manage": "Simulationsregeln und Versionen verwalten",
    "range.report.manage": "Range-Validierungsberichte erstellen",
    "range.settings.manage": "Range-Grenzwerte und Isolationseinstellungen ändern",
    "forensics.view": "Digitales Forensiksystem ansehen",
    "forensics.case.manage": "Forensische Fälle verwalten",
    "forensics.evidence.collect": "Beweismittel erheben und importieren",
    "forensics.evidence.verify": "Integrität von Beweismitteln prüfen",
    "forensics.custody.manage": "Kette der Beweisaufbewahrung führen",
    "forensics.analysis.manage": "Forensische Analysen durchführen",
    "forensics.legal_hold.manage": "Aufbewahrungs- und Sperrverfügungen verwalten",
    "forensics.report.manage": "Forensische Berichte und Exporte erstellen",
    "forensics.settings.manage": "Forensik-Grenzwerte ändern",
    "assets.view": "Asset Intelligence ansehen",
    "assets.ci.manage": "Configuration Items verwalten",
    "assets.relation.manage": "Abhängigkeiten und Service Maps pflegen",
    "assets.discovery.manage": "Discovery-Quellen und Importe verwalten",
    "assets.reconcile": "Abgleich und Freigabe von Erkenntnissen durchführen",
    "assets.export": "Asset-Berichte und Exporte erstellen",
    "assets.settings.manage": "Asset-Grenzwerte ändern",
    "identity.view": "Identity Intelligence ansehen",
    "identity.review.manage": "Access Reviews und Empfehlungen bearbeiten",
    "identity.export": "Identity-Berichte erstellen",
    "identity.settings.manage": "Identity-Grenzwerte ändern",
    "email.view": "Email Security & Phishing Intelligence ansehen",
    "email.message.ingest": "E-Mail-Nachrichten lokal aufnehmen",
    "email.analyze": "E-Mail-Analyse und Korrelation ausführen",
    "email.campaign.manage": "Phishing-Kampagnen bearbeiten",
    "email.response.manage": "E-Mail-Response-Aktionen vorbereiten und freigeben",
    "email.export": "E-Mail-Berichte erstellen",
    "email.settings.manage": "E-Mail-Grenzwerte ändern",
    "web.view": "Web Security & Application Protection ansehen",
    "web.spec.import": "OpenAPI-Spezifikationen als untrusted Daten importieren",
    "web.analyze": "Web-Analyse und Korrelation ausführen",
    "web.response.manage": "Web-Response-Aktionen als Dry-Run vorbereiten",
    "web.response.approve": "Kritische Web-Response-Aktionen freigeben",
    "web.export": "Web-Sicherheitsberichte erstellen",
    "web.settings.manage": "Web-Grenzwerte ändern",
    "cloud.view": "Cloud Security & Infrastructure Protection ansehen",
    "cloud.connector.prepare": "AWS-/Azure-/GCP-Connectoren unverifiziert vorbereiten",
    "cloud.inventory.import": "lokale Cloud-Inventare als untrusted Daten importieren",
    "cloud.analyze": "Cloud-Analyse und Korrelation ausführen",
    "cloud.response.manage": "Cloud-Response-Dry-Runs vorbereiten",
    "cloud.response.approve": "kritische Cloud-Response-Aktionen freigeben",
    "cloud.export": "Cloud-Sicherheitsberichte erstellen",
    "cloud.settings.manage": "Cloud-Grenzwerte ändern",
    "cloud.cspm.manage": "CSPM-Regeln, Ausnahmen und Retests verwalten",
    "cloud.remediation.manage": "Cloud-Remediationen mit Nachweis und Retest verwalten",
    "cloud.investigation.manage": "Cloud-Investigations führen",
    "cloud.connector.manage": "Connector-Test und dokumentierten Retry auslösen",
    "cloud.ti.import": "lokale STIX-Bundles als untrusted Daten importieren",
    "cloud.ai.analyze": "lokale Cloud-KI-Empfehlung anfordern",
    "cloud.report.generate": "benannte Cloud-Berichte als JSON/CSV/PDF erstellen",
    "data.view": "Data Security & Information Protection ansehen",
    "data.source.manage": "lokale Datenquellen und Connector-Vorbereitung verwalten",
    "data.inventory.import": "lokale Dateninventare als untrusted Daten importieren",
    "data.discovery.manage": "kontrollierte lokale Data Discovery ausführen",
    "data.classification.manage": "Klassifizierungen, Regeln und Reviews verwalten",
    "data.dlp.manage": "DLP-Policies, Testmodus und Ausnahmen verwalten",
    "data.event.manage": "DLP-, Zugriffs- und Transferereignisse bearbeiten",
    "data.response.manage": "Datenschutz-Response-Dry-Runs vorbereiten",
    "data.response.approve": "kritische Datenschutz-Response-Aktionen freigeben",
    "data.investigation.manage": "Datenschutz-Untersuchungen und Belege führen",
    "data.evidence.manage": "Datenschutz-Beweise sichern und integritätsprüfen",
    "data.ai.analyze": "lokale Data-Security-KI-Empfehlung anfordern",
    "data.export": "Data-Security-Berichte erstellen",
    "data.settings.manage": "Data-Security-Grenzwerte und Retention verwalten",
    "bc.view": "Business Continuity & Crisis Management ansehen",
    "bc.process.manage": "Geschäftsprozesse verwalten",
    "bc.impact.manage": "Business Impact Assessments pflegen",
    "bc.dependency.manage": "Abhängigkeiten und Infrastrukturbeziehungen pflegen",
    "bc.objective.manage": "RTO/RPO-Ziele und Ist-Werte pflegen",
    "bc.plan.manage": "Disaster-Recovery-Pläne und Schritte verwalten",
    "bc.backup.manage": "Backup-Monitoring und Restore-Punkte dokumentieren",
    "bc.restore.manage": "kontrollierte Restore-Dry-Runs vorbereiten",
    "bc.restore.approve": "Restore- und Wiederherstellungsaktionen freigeben",
    "bc.crisis.manage": "Krisen, Status und Abschlussberichte verwalten",
    "bc.crisis.activate": "Krisen aktivieren",
    "bc.crisis.escalate": "Krisenstufen und Eskalationen festlegen",
    "bc.team.manage": "Krisenstäbe und Mitglieder verwalten",
    "bc.task.manage": "Notfallaufgaben zuweisen und verfolgen",
    "bc.communication.manage": "Krisenkommunikation vorbereiten und bestätigen",
    "bc.infrastructure.manage": "kritische Infrastruktur und Wiederherstellungsstatus pflegen",
    "bc.exercise.manage": "Recovery-Tests und Übungen dokumentieren",
    "bc.supplier.manage": "Lieferantenkontinuität bewerten",
    "bc.decision.manage": "Entscheidungen und Timeline-Einträge dokumentieren",
    "bc.approve": "kritische Business-Continuity-Aktionen freigeben",
    "bc.ai.analyze": "lokale Krisen-KI-Empfehlung anfordern",
    "bc.export": "Business-Continuity-Berichte erstellen",
    "bc.settings.manage": "Business-Continuity-Grenzwerte verwalten",
    "awareness.view": "Security Awareness & Human Risk ansehen",
    "awareness.department.manage": "Abteilungen verwalten",
    "awareness.employee.manage": "Mitarbeiterprofile verwalten",
    "awareness.training.manage": "Trainings verwalten",
    "awareness.course.manage": "Kurse verwalten",
    "awareness.quiz.manage": "Quizze und Wissensprüfungen verwalten",
    "awareness.phishing.manage": "Phishing-Simulationen vorbereiten",
    "awareness.phishing.approve": "Phishing-Simulationen freigeben",
    "awareness.report.manage": "Awareness-Meldungen verwalten",
    "awareness.campaign.manage": "Awareness-Kampagnen verwalten",
    "awareness.risk.manage": "Human-Risk-Einträge verwalten",
    "awareness.path.manage": "Lernpfade verwalten",
    "awareness.certificate.manage": "Zertifikate und Qualifikationen verwalten",
    "awareness.content.manage": "Awareness-Inhalte verwalten",
    "awareness.calendar.manage": "Awareness-Kalender verwalten",
    "awareness.notification.manage": "Awareness-Benachrichtigungen verwalten",
    "awareness.governance.manage": "Awareness-Governance verwalten",
    "awareness.ai.analyze": "Lokale Awareness-KI-Analyse anfordern",
    "awareness.export": "Awareness-Berichte exportieren",
    "awareness.settings.manage": "Awareness-Einstellungen verwalten",
    "awareness.approve": "Kritische Awareness-Aktionen freigeben",
    "patch.view": "Vulnerability Remediation & Patch Operations ansehen",
    "patch.finding.manage": "lokale Schwachstellen-Referenzen pflegen",
    "patch.prioritization.manage": "Remediation-Priorisierungen mit Begründung erfassen",
    "patch.exception.manage": "Risikoakzeptanzen und Ausnahmen vorbereiten",
    "patch.exception.approve": "Ausnahmen mit Vier-Augen-Prinzip freigeben",
    "patch.task.manage": "Remediation-Aufgaben und Status pflegen",
    "patch.assetgroup.manage": "Patch-Gruppen und referenzierte Mitglieder pflegen",
    "patch.policy.manage": "Patch-Richtlinien, Einstellungen und Connectoren pflegen",
    "patch.catalog.manage": "lokalen Patch-Katalog und Pakete pflegen",
    "patch.compliance.manage": "Patch-Compliance-Einträge pflegen",
    "patch.sla.manage": "SLA-Ziele und -Verfolgung pflegen",
    "patch.maintenance.manage": "Wartungsfenster, Termine und Benachrichtigungen pflegen",
    "patch.change.manage": "Change-Dokumentation pflegen",
    "patch.plan.manage": "Deployment- und Rollback-Pläne pflegen",
    "patch.deployment.manage": "Deployment-Läufe vorbereiten und Dry-Runs starten",
    "patch.deployment.approve": "Deployment-Läufe mit Vier-Augen-Prinzip freigeben",
    "patch.rollback.manage": "Rollback-Pläne und Aktionen pflegen",
    "patch.verification.manage": "Verifikationen und Testergebnisse erfassen",
    "patch.evidence.manage": "Nachweise und Lessons Learned pflegen",
    "patch.ai.analyze": "lokale deterministische Patch-KI-Analyse anfordern",
    "patch.export": "Patch-Berichte erstellen und Exporte auditieren",
    "secmetrics.view": "SOC-Kennzahlen und Executive Intelligence ansehen",
    "secmetrics.source.manage": "P30-Quellendokumentation verwalten",
    "secmetrics.definition.manage": "KPI-Definitionen und Versionen verwalten",
    "secmetrics.snapshot.manage": "Kennzahlen neu berechnen und Snapshots erstellen",
    "secmetrics.alert.manage": "KPI-Schwellenalarme verwalten",
    "secmetrics.cost.manage": "Vertrauliche Kostenbuchungen verwalten",
    "secmetrics.strategy.manage": "Strategieziele und Initiativen verwalten",
    "secmetrics.policy.manage": "P30-Richtlinien und Connectoren verwalten",
    "secmetrics.connector.manage": "Connector-Dokumentation vorbereiten",
    "secmetrics.approval.manage": "P30-Freigabeanträge verwalten",
    "secmetrics.report.manage": "P30-Berichtsvorlagen verwalten",
    "secmetrics.export": "P30-Berichte erstellen und Exporte auditieren",
    "secmetrics.ai.analyze": "Lokale deterministische Kennzahlenanalyse ausführen",
    "gtintel.view": "Global Threat Intelligence und geopolitische Lage ansehen",
    "gtintel.source.manage": "P31-Quellendokumentation verwalten",
    "gtintel.connector.manage": "P31-Connectoren unverifiziert vorbereiten und testen",
    "gtintel.indicator.manage": "Lokale IOC-Referenzen und Sichtungen pflegen",
    "gtintel.feed.manage": "Lokale Feed-Referenzen aus P7 pflegen",
    "gtintel.actor.manage": "Lokale Actor-Referenzen ohne Attribution pflegen",
    "gtintel.campaign.manage": "Lokale Campaign-Referenzen ohne Attribution pflegen",
    "gtintel.observation.manage": "Beobachtungen und Signale dokumentieren",
    "gtintel.signal.manage": "Signale und lokale Korrelationen pflegen",
    "gtintel.correlation.manage": "Lokale Korrelationen und Beziehungen pflegen",
    "gtintel.score.manage": "Bedrohungsscores neu berechnen und Snapshots erstellen",
    "gtintel.mitre.manage": "MITRE-Techniken und Abdeckung aus P7 referenzieren",
    "gtintel.exposure.manage": "Expositionsbewertungen aus P8-Referenzen pflegen",
    "gtintel.remediation.manage": "Remediation-Priorisierungen mit Begründung pflegen",
    "gtintel.risk.manage": "Risikobewertungen und geopolitische Risiken pflegen",
    "gtintel.watchlist.manage": "Beobachtungslisten und Einträge verwalten",
    "gtintel.hunt.manage": "Hunt-Queue und lokale Hunt-Aufgaben verwalten",
    "gtintel.policy.manage": "P31-Richtlinien, Einstellungen und Freigaben verwalten",
    "gtintel.report.manage": "P31-Berichtsvorlagen verwalten",
    "gtintel.export": "P31-Berichte erstellen und Exporte auditieren",
    "gtintel.ai.analyze": "Lokale deterministische Bedrohungsanalyse anfordern",
    "archsec.view": "Security Architecture Center ansehen",
    "archsec.source.manage": "P28-Quellendokumentation verwalten",
    "archsec.connector.manage": "P28-Connectoren unverifiziert vorbereiten und testen",
    "archsec.inventory.manage": "Architektur-Inventar und Komponentenbeziehungen pflegen",
    "archsec.zone.manage": "Trust-Zonen, Grenzen und Grenz Controls dokumentieren",
    "archsec.boundary.manage": "Trust-Grenzen und Grenzsteuerungen pflegen",
    "archsec.flow.manage": "Datenflüsse und Flussschritte dokumentieren",
    "archsec.control.manage": "Controls und P12-Referenzen verwalten",
    "archsec.decision.manage": "Designentscheidungen und ADR-Optionen pflegen",
    "archsec.review.manage": "Architektur-Reviews und Feststellungen dokumentieren",
    "archsec.exception.manage": "Ausnahmen mit Bedingungen und Ablaufdatum verwalten",
    "archsec.risk.manage": "Architekturrisiken und Behandlungen pflegen",
    "archsec.posture.manage": "Lokale deterministische Posture neu bewerten",
    "archsec.evidence.manage": "Evidenzreferenzen und Verknüpfungen dokumentieren",
    "archsec.change.manage": "Änderungshistorie und Auswirkungen erfassen",
    "archsec.reference.manage": "UID-Referenzen auf P18/P19/P22/P24/P11/P12/P8 pflegen",
    "archsec.policy.manage": "P28-Richtlinien, Einstellungen und Freigaben verwalten",
    "archsec.report.manage": "P28-Berichtsvorlagen verwalten",
    "archsec.export": "P28-Berichte erstellen und Exporte auditieren",
    "archsec.analysis.run": "Lokale deterministische Architekturanalyse anfordern",
    "archsec.approval.manage": "P28-Freigaben mit Begründung entscheiden",
    "netintel.view": "Network Intelligence und Netzwerk-Sicherheitsbetrieb ansehen",
    "netintel.asset.manage": "P23-Assets, Interfaces und Inventar verwalten",
    "netintel.topology.manage": "P23-Topologie, Subnetze, VLANs und Standorte verwalten",
    "netintel.traffic.manage": "P23-Traffic-, DNS- und HTTP-Beobachtungen verwalten",
    "netintel.firewall.manage": "P23-Firewall-Inventar, Regeln, Änderungen und Freigaben verwalten",
    "netintel.detection.manage": "P23-Detections, Fälle und Erkennungslogik verwalten",
    "netintel.report.manage": "P23-Berichte erstellen und Export-Audit protokollieren",
    "supply.view": "Supply Chain Risk Center ansehen",
    "supply.source.manage": "P29-Quellendokumentation verwalten",
    "supply.connector.manage": "P29-Connectoren unverifiziert vorbereiten und testen",
    "supply.supplier.manage": "Lieferanten und Bewertungen pflegen",
    "supply.product.manage": "Produkte des Lieferketteninventars pflegen",
    "supply.component.manage": "Komponenten des Lieferketteninventars pflegen",
    "supply.dependency.manage": "Lokale Abhängigkeitsrelationen pflegen",
    "supply.artifact.manage": "Artefakte und Hashreferenzen dokumentieren",
    "supply.declaration.manage": "Lokal deklarierte Komponentenlisten pflegen",
    "supply.access.manage": "Third-Party-Zugriffsreferenzen auf P19 pflegen",
    "supply.risk.manage": "Lieferkettenrisiken und Behandlungen pflegen",
    "supply.incident.manage": "Lieferanten-/Komponentenincidents dokumentieren",
    "supply.review.manage": "Lieferantenreviews und Feststellungen dokumentieren",
    "supply.exception.manage": "Ausnahmen mit Bedingungen und Ablaufdatum verwalten",
    "supply.posture.manage": "Lokale deterministische Lieferkettenposture bewerten",
    "supply.evidence.manage": "Evidenzreferenzen und Verknüpfungen dokumentieren",
    "supply.change.manage": "Änderungshistorie und Auswirkungen erfassen",
    "supply.reference.manage": "UID-Referenzen auf P18/P19/P25/P27/P17/P11/P12 pflegen",
    "supply.settings.manage": "P29-Einstellungen und Freigaben verwalten",
    "supply.report.manage": "P29-Berichtsvorlagen verwalten",
    "supply.export": "P29-Berichte erstellen und Exporte auditieren",
}

ROLE_LABELS: dict[str, str] = {
    "admin": "SUPER ADMIN",
    "soc_admin": "SOC ADMINISTRATOR",
    "soc_manager": "SOC MANAGER",
    "analyst_l1": "SECURITY ANALYST L1",
    "analyst_l2": "SECURITY ANALYST L2",
    "analyst_l3": "SECURITY ANALYST L3",
    "auditor": "SOC AUDITOR",
    "read_only": "READ ONLY",
}

ROLE_DESCRIPTIONS: dict[str, str] = {
    "admin": "Vollständige Systemverwaltung, Benutzer, Rollen, Richtlinien und Integrationen.",
    "soc_admin": "SOC-Konfiguration, Datenquellen, Regeln und Benutzerverwaltung im erlaubten Umfang.",
    "soc_manager": "SOC-Gesamtübersicht, Incident-Steuerung, Eskalationen, Team und Reports.",
    "analyst_l1": "Event-Sichtung, Alarmbearbeitung und erste Incident-Triage.",
    "analyst_l2": "Erweiterte Analyse, Threat Intelligence, Korrelation und Musteruntersuchung.",
    "analyst_l3": "Komplexe Untersuchungen, eskalierte Vorfälle und freigegebene Response-Maßnahmen.",
    "auditor": "Lesender Zugriff auf Audit, Reports und Sicherheitsaktivitäten ohne operative Änderungen.",
    "read_only": "Ausschließlich lesender Zugriff auf ausdrücklich freigegebene Bereiche.",
}

_READ_VIEW = {
    "dashboard.view", "analytics.view", "events.view", "alerts.view",
    "incidents.view", "reports.view",
}
_INTEL_VIEW = {"intelligence.view", "risk.view", "executive.view"}
_INTEL_MANAGE = _INTEL_VIEW | {"intelligence.manage", "risk.manage", "risk_config.manage",
                             "risk_case.create", "risk_case.update", "recommendation.manage"}
_COMPLIANCE_VIEW = {"compliance.view"}
_COMPLIANCE_MANAGE = _COMPLIANCE_VIEW | {"compliance.manage", "audit.manage",
                                        "remediation.manage", "evidence.manage"}
_AI_VIEW = {"ai.view"}
_AI_CHAT = _AI_VIEW | {"ai.chat", "ai.read"}
_AI_WRITE = _AI_CHAT | {"ai.write"}
_AI_ADMIN = _AI_WRITE | {"ai.manage", "ai.execute", "ai.approve"}
_COMMAND_VIEW = {
    "command_center.view", "operations.view", "analysts.view", "teams.view",
    "infrastructure.view", "shift_management.view",
}
_COMMAND_COORDINATE = _COMMAND_VIEW | {
    "tasks.assign", "incidents.coordinate", "notifications.manage",
}
_COMMAND_MANAGE = _COMMAND_COORDINATE | {
    "operations.manage", "analysts.manage", "teams.manage", "tasks.manage",
    "shift_management.manage",
}
_QUALITY_VIEW = {"quality.view"}
_QUALITY_REVIEW = _QUALITY_VIEW | {"quality.review"}
_QUALITY_MANAGE = _QUALITY_REVIEW | {
    "quality.issue.manage", "quality.rca.manage", "quality.improvement.manage",
    "quality.change.manage", "quality.test.run", "quality.test.cancel",
    "quality.slo.manage", "quality.report.manage",
}
_QUALITY_ADMIN = _QUALITY_MANAGE | {"quality.settings.manage"}
_RANGE_VIEW = {"range.view"}
_RANGE_SIMULATE = _RANGE_VIEW | {"range.simulate", "range.cancel"}
_RANGE_MANAGE = _RANGE_SIMULATE | {"range.rule.manage", "range.report.manage"}
_RANGE_ADMIN = _RANGE_MANAGE | {"range.settings.manage"}
_FORENSICS_VIEW = {"forensics.view"}
_FORENSICS_ANALYST = _FORENSICS_VIEW | {"forensics.case.manage", "forensics.evidence.collect",
                                        "forensics.evidence.verify", "forensics.custody.manage",
                                        "forensics.analysis.manage", "forensics.report.manage"}
_FORENSICS_ADMIN = _FORENSICS_ANALYST | {"forensics.legal_hold.manage", "forensics.settings.manage"}
_ASSETS_VIEW = {"assets.view"}
_ASSETS_MANAGE = _ASSETS_VIEW | {"assets.ci.manage", "assets.relation.manage",
                                 "assets.discovery.manage", "assets.reconcile", "assets.export"}
_ASSETS_ADMIN = _ASSETS_MANAGE | {"assets.settings.manage"}
_IDENTITY_VIEW = {"identity.view"}
_IDENTITY_REVIEW = _IDENTITY_VIEW | {"identity.review.manage", "identity.export"}
_IDENTITY_ADMIN = _IDENTITY_REVIEW | {"identity.settings.manage"}
_EMAIL_VIEW = {"email.view"}
_EMAIL_ANALYST = _EMAIL_VIEW | {"email.message.ingest", "email.analyze",
                                "email.campaign.manage", "email.export"}
_EMAIL_ADMIN = _EMAIL_ANALYST | {"email.response.manage", "email.settings.manage"}
_WEB_VIEW = {"web.view"}
_WEB_ANALYST = _WEB_VIEW | {"web.spec.import", "web.analyze", "web.export"}
_WEB_RESPONDER = _WEB_ANALYST | {"web.response.manage"}
_WEB_ADMIN = _WEB_RESPONDER | {"web.response.approve", "web.settings.manage"}
_CLOUD_VIEW = {"cloud.view"}
_CLOUD_ANALYST = _CLOUD_VIEW | {"cloud.inventory.import", "cloud.analyze", "cloud.export",
                                "cloud.cspm.manage", "cloud.remediation.manage",
                                "cloud.investigation.manage", "cloud.ti.import",
                                "cloud.ai.analyze", "cloud.report.generate"}
_CLOUD_RESPONDER = _CLOUD_ANALYST | {"cloud.response.manage"}
_CLOUD_ADMIN = _CLOUD_RESPONDER | {"cloud.connector.prepare", "cloud.connector.manage",
                                   "cloud.response.approve", "cloud.settings.manage"}
_DATA_VIEW = {"data.view"}
_DATA_ANALYST = _DATA_VIEW | {"data.inventory.import", "data.discovery.manage",
                              "data.classification.manage", "data.dlp.manage",
                              "data.event.manage", "data.investigation.manage",
                              "data.evidence.manage", "data.ai.analyze", "data.export"}
_DATA_RESPONDER = _DATA_ANALYST | {"data.response.manage"}
_DATA_ADMIN = _DATA_RESPONDER | {"data.source.manage", "data.response.approve",
                                 "data.settings.manage"}
_BC_VIEW = {"bc.view"}
_BC_ANALYST = _BC_VIEW | {"bc.process.manage", "bc.impact.manage", "bc.dependency.manage",
                          "bc.objective.manage", "bc.exercise.manage", "bc.supplier.manage",
                          "bc.ai.analyze", "bc.export"}
_BC_RESPONDER = _BC_ANALYST | {"bc.plan.manage", "bc.backup.manage", "bc.restore.manage",
                               "bc.crisis.manage", "bc.crisis.activate", "bc.crisis.escalate",
                               "bc.team.manage", "bc.task.manage", "bc.communication.manage",
                               "bc.infrastructure.manage", "bc.decision.manage"}
_BC_ADMIN = _BC_RESPONDER | {"bc.restore.approve", "bc.approve", "bc.settings.manage"}
_AW_VIEW = {"awareness.view"}
_AW_ANALYST = _AW_VIEW | {"awareness.training.manage", "awareness.course.manage"}
_AW_RESPONDER = _AW_ANALYST | {
    "awareness.department.manage", "awareness.employee.manage", "awareness.quiz.manage",
    "awareness.phishing.manage", "awareness.report.manage", "awareness.campaign.manage",
    "awareness.risk.manage", "awareness.path.manage", "awareness.certificate.manage",
    "awareness.content.manage", "awareness.calendar.manage", "awareness.notification.manage",
    "awareness.governance.manage", "awareness.ai.analyze", "awareness.export",
}
_AW_ADMIN = _AW_RESPONDER | {
    "awareness.phishing.approve", "awareness.approve", "awareness.settings.manage",
}
_P27_VIEW = {"patch.view"}
_P27_ANALYST = _P27_VIEW | {
    "patch.finding.manage", "patch.prioritization.manage", "patch.task.manage",
    "patch.catalog.manage", "patch.compliance.manage", "patch.sla.manage",
    "patch.ai.analyze", "patch.export",
}
_P27_RESPONDER = _P27_ANALYST | {
    "patch.exception.manage", "patch.assetgroup.manage", "patch.maintenance.manage",
    "patch.change.manage", "patch.plan.manage", "patch.deployment.manage",
    "patch.rollback.manage", "patch.verification.manage", "patch.evidence.manage",
}
_P27_ADMIN = _P27_RESPONDER | {
    "patch.exception.approve", "patch.deployment.approve", "patch.policy.manage",
}
_P30_VIEW = {"secmetrics.view"}
_P30_VIEWER = _P30_VIEW | {"secmetrics.ai.analyze", "secmetrics.export"}
_P30_ANALYST = _P30_VIEWER | {
    "secmetrics.snapshot.manage", "secmetrics.alert.manage", "secmetrics.definition.manage",
    "secmetrics.source.manage", "secmetrics.report.manage",
}
_P30_MANAGER = _P30_ANALYST | {
    "secmetrics.strategy.manage", "secmetrics.policy.manage", "secmetrics.connector.manage",
    "secmetrics.approval.manage",
}
_P30_ADMIN = _P30_MANAGER | {"secmetrics.cost.manage"}

_GTINTEL_VIEW = {"gtintel.view"}
_GTINTEL_ANALYST = _GTINTEL_VIEW | {
    "gtintel.indicator.manage", "gtintel.feed.manage", "gtintel.actor.manage",
    "gtintel.campaign.manage", "gtintel.observation.manage", "gtintel.signal.manage",
    "gtintel.correlation.manage", "gtintel.score.manage", "gtintel.mitre.manage",
    "gtintel.exposure.manage", "gtintel.remediation.manage", "gtintel.risk.manage",
    "gtintel.watchlist.manage", "gtintel.hunt.manage", "gtintel.report.manage",
    "gtintel.export", "gtintel.ai.analyze",
}
_GTINTEL_MANAGER = _GTINTEL_ANALYST | {
    "gtintel.source.manage", "gtintel.connector.manage",
}
_GTINTEL_ADMIN = _GTINTEL_MANAGER | {"gtintel.policy.manage"}

_ARCHSEC_VIEW = {"archsec.view"}
_ARCHSEC_ANALYST = _ARCHSEC_VIEW | {
    "archsec.inventory.manage", "archsec.zone.manage", "archsec.boundary.manage",
    "archsec.flow.manage", "archsec.control.manage", "archsec.decision.manage",
    "archsec.review.manage", "archsec.exception.manage", "archsec.risk.manage",
    "archsec.evidence.manage", "archsec.change.manage", "archsec.reference.manage",
    "archsec.report.manage", "archsec.export", "archsec.analysis.run",
}
_ARCHSEC_MANAGER = _ARCHSEC_ANALYST | {
    "archsec.source.manage", "archsec.connector.manage", "archsec.posture.manage",
    "archsec.approval.manage",
}
_ARCHSEC_ADMIN = _ARCHSEC_MANAGER | {"archsec.policy.manage"}
_NETINTEL_VIEW = {"netintel.view"}
_NETINTEL_ANALYST = _NETINTEL_VIEW | {
    "netintel.asset.manage", "netintel.topology.manage", "netintel.traffic.manage",
    "netintel.detection.manage", "netintel.report.manage",
}
_NETINTEL_ADMIN = _NETINTEL_ANALYST | {"netintel.firewall.manage"}

_SUPPLY_VIEW = {"supply.view"}
_SUPPLY_ANALYST = _SUPPLY_VIEW | {
    "supply.supplier.manage", "supply.product.manage", "supply.component.manage",
    "supply.dependency.manage", "supply.artifact.manage", "supply.declaration.manage",
    "supply.access.manage", "supply.risk.manage", "supply.incident.manage",
    "supply.review.manage", "supply.exception.manage", "supply.evidence.manage",
    "supply.change.manage", "supply.reference.manage", "supply.report.manage",
    "supply.export",
}
_SUPPLY_MANAGER = _SUPPLY_ANALYST | {
    "supply.source.manage", "supply.connector.manage", "supply.posture.manage",
}
_SUPPLY_ADMIN = _SUPPLY_MANAGER | {"supply.settings.manage"}

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": set(PERMISSIONS),
    "soc_admin": {
        "dashboard.view", "analytics.view", "events.view", "events.search",
        "alerts.view", "incidents.view", "rules.view", "rules.manage",
        "playbooks.view", "playbooks.manage", "sources.view", "sources.manage",
        "users.view", "users.manage", "users.create", "users.update", "users.reset_password",
        "roles.view", "permissions.view", "policies.view", "security_log.view",
        "reports.view", "system.view", "system.configure", "integrations.manage",
        "sessions.view", "sessions.revoke",
        "alerts.prioritize", "incidents.tasks", "incidents.merge", "sla.view",
        "sla.configure", "notifications.view", "notifications.configure",
        "saved_filters.manage", "incident_categories.manage", "incident_rules.manage",
    } | _INTEL_MANAGE | _COMPLIANCE_MANAGE | _AI_ADMIN | _COMMAND_MANAGE | _QUALITY_ADMIN | _RANGE_ADMIN | _FORENSICS_ADMIN | _ASSETS_ADMIN | _IDENTITY_ADMIN | _EMAIL_ADMIN | _WEB_ADMIN | _CLOUD_ADMIN | _DATA_ADMIN | _BC_ADMIN | _AW_ADMIN | _P27_ADMIN | _P30_ADMIN |
      _GTINTEL_ADMIN | _ARCHSEC_ADMIN | _NETINTEL_ADMIN | _SUPPLY_ADMIN | {"command_center.manage"},
    "soc_manager": {
        "dashboard.view", "analytics.view", "events.view", "events.search",
        "alerts.view", "alerts.update", "alerts.assign", "alerts.resolve",
        "incidents.view", "incidents.create", "incidents.update", "incidents.assign",
        "incidents.close", "incidents.comment", "incidents.resolve", "incidents.escalate",
        "threat_intelligence.view", "network.view", "endpoint.view",
        "vulnerability.view", "soar.view", "soar.approve", "rules.view",
        "playbooks.view", "reports.view", "reports.export", "users.view",
        "sessions.view", "system.view",
        "alerts.prioritize", "incidents.tasks", "incidents.merge", "sla.view",
        "notifications.view", "saved_filters.manage",
    } | _INTEL_VIEW | {"risk_case.create", "risk_case.update", "recommendation.manage",
                       "risk_acceptance.approve"} | _COMPLIANCE_MANAGE | _AI_WRITE | _COMMAND_COORDINATE |
      _QUALITY_MANAGE | _RANGE_MANAGE | _FORENSICS_ADMIN | _ASSETS_ADMIN | _IDENTITY_ADMIN | _EMAIL_ADMIN | _WEB_ADMIN | _CLOUD_ADMIN | _DATA_ADMIN | _BC_ADMIN | _AW_ADMIN | _P27_RESPONDER | _P30_MANAGER | _GTINTEL_MANAGER | _ARCHSEC_MANAGER | _NETINTEL_ADMIN | _SUPPLY_MANAGER | {"patch.policy.manage"},
    "analyst_l1": {
        "dashboard.view", "events.view", "events.search", "events.ack",
        "alerts.view", "alerts.update", "alerts.assign",
        "incidents.view", "incidents.create", "incidents.update", "incidents.comment",
        "reports.view", "alerts.prioritize", "incidents.tasks", "sla.view",
        "notifications.view", "saved_filters.manage",
    } | _INTEL_VIEW | _COMPLIANCE_VIEW | _AI_CHAT | _COMMAND_VIEW | _QUALITY_VIEW | _RANGE_VIEW | _FORENSICS_VIEW | _ASSETS_VIEW | _IDENTITY_VIEW | _EMAIL_VIEW | _WEB_VIEW | _CLOUD_VIEW | _DATA_VIEW | _GTINTEL_VIEW | _NETINTEL_VIEW | _SUPPLY_VIEW,
    "analyst_l2": {
        "dashboard.view", "analytics.view", "events.view", "events.search",
        "events.ack", "alerts.view", "alerts.update", "alerts.assign",
        "alerts.resolve", "incidents.view", "incidents.create", "incidents.update",
        "incidents.assign", "incidents.comment", "incidents.resolve", "incidents.escalate",
        "threat_intelligence.view", "threat_intelligence.manage", "network.view",
        "endpoint.view", "vulnerability.view", "rules.view", "playbooks.view",
        "reports.view", "reports.export",
        "alerts.prioritize", "incidents.tasks", "incidents.merge", "sla.view",
        "notifications.view", "saved_filters.manage",
    } | _INTEL_VIEW | {"risk.manage", "risk_case.create", "risk_case.update"} | _COMPLIANCE_VIEW | _AI_WRITE |
      _COMMAND_VIEW | _QUALITY_REVIEW | _RANGE_SIMULATE | _FORENSICS_ANALYST | _ASSETS_MANAGE | _IDENTITY_REVIEW | _EMAIL_ANALYST | _WEB_ANALYST | _CLOUD_ANALYST | _DATA_ANALYST | _BC_ANALYST | _AW_ANALYST | _P27_ANALYST | _P30_ANALYST | _GTINTEL_ANALYST | _NETINTEL_ANALYST | _SUPPLY_ANALYST | {"tasks.assign"},
    "analyst_l3": {
        "dashboard.view", "analytics.view", "events.view", "events.search",
        "events.ack", "alerts.view", "alerts.update", "alerts.assign",
        "alerts.resolve", "incidents.view", "incidents.create", "incidents.update",
        "incidents.assign", "incidents.close", "incidents.comment", "incidents.resolve",
        "incidents.escalate", "incidents.delete_evidence", "threat_intelligence.view", "threat_intelligence.manage",
        "network.view", "endpoint.view", "vulnerability.view", "soar.view",
        "soar.execute", "soar.approve", "rules.view", "playbooks.view",
        "reports.view", "reports.export", "audit.view",
        "alerts.prioritize", "incidents.tasks", "incidents.merge", "sla.view",
        "notifications.view", "saved_filters.manage",
    } | _INTEL_VIEW | {"risk.manage", "risk_case.create", "risk_case.update",
                       "recommendation.manage", "executive.view"} | _COMPLIANCE_VIEW | _AI_WRITE | _COMMAND_COORDINATE |
      _QUALITY_MANAGE | _RANGE_MANAGE | _FORENSICS_ADMIN | _ASSETS_ADMIN | _IDENTITY_ADMIN | _EMAIL_ADMIN | _WEB_RESPONDER | _CLOUD_RESPONDER | _DATA_RESPONDER | _BC_RESPONDER | _AW_RESPONDER | _P27_RESPONDER | _P30_ANALYST | _GTINTEL_ANALYST | _ARCHSEC_ANALYST | _NETINTEL_ANALYST | _SUPPLY_ANALYST,
    "auditor": {
        "dashboard.view", "analytics.view", "events.view", "events.search",
        "alerts.view", "incidents.view", "threat_intelligence.view", "network.view",
        "endpoint.view", "vulnerability.view", "soar.view", "rules.view",
        "playbooks.view", "reports.view", "reports.export", "audit.view",
        "security_log.view", "users.view", "roles.view", "permissions.view",
        "policies.view", "sessions.view", "system.view", "sources.view",
        "sla.view", "notifications.view",
    } | _INTEL_VIEW | _COMPLIANCE_VIEW | {"audit.manage", "evidence.manage"} | _AI_VIEW | _COMMAND_VIEW |
      _QUALITY_VIEW | _RANGE_VIEW | _FORENSICS_VIEW | _DATA_VIEW | _BC_VIEW | _AW_VIEW | _P27_VIEW | _P30_VIEWER | _GTINTEL_VIEW | _ARCHSEC_VIEW | _NETINTEL_VIEW | _SUPPLY_VIEW | {"gtintel.export", "archsec.export", "supply.export", "quality.report.manage",
                                                                     "forensics.report.manage", "assets.view", "assets.export",
                                                                     "identity.view", "email.view", "email.export", "web.view", "web.export",
                                                                     "cloud.view", "cloud.export", "patch.export"},
    "read_only": set(_READ_VIEW) | {"intelligence.view"} | _COMMAND_VIEW | _QUALITY_VIEW | _RANGE_VIEW | _FORENSICS_VIEW | _ASSETS_VIEW | _IDENTITY_VIEW | _EMAIL_VIEW | _WEB_VIEW | _CLOUD_VIEW | _DATA_VIEW | _BC_VIEW | _AW_VIEW | _P27_VIEW | _P30_VIEW | {"gtintel.view", "archsec.view", "netintel.view", "supply.view"},
}

# Berechtigungen, die nur ein Super Admin vergeben darf.
CRITICAL_PERMISSIONS: frozenset[str] = frozenset({
    "users.delete", "roles.manage", "permissions.manage", "system.configure",
    "integrations.manage", "soar.execute", "sessions.revoke", "risk_config.manage",
    "risk_acceptance.approve", "compliance.approve",
    "ai.manage", "ai.execute", "ai.approve",
    "command_center.manage", "operations.manage", "shift_management.manage",
    "quality.settings.manage", "quality.test.run", "quality.test.cancel",
    "range.simulate", "range.cancel", "range.rule.manage", "range.settings.manage",
    "forensics.evidence.collect", "forensics.custody.manage",
    "forensics.legal_hold.manage", "forensics.settings.manage",
    "assets.ci.manage", "assets.relation.manage", "assets.discovery.manage",
    "assets.reconcile", "assets.settings.manage",
    "identity.review.manage", "identity.settings.manage",
    "email.message.ingest", "email.response.manage", "email.settings.manage",
    "web.spec.import", "web.response.manage", "web.response.approve", "web.settings.manage",
    "cloud.connector.prepare", "cloud.connector.manage", "cloud.inventory.import",
    "cloud.response.manage", "cloud.response.approve", "cloud.settings.manage",
    "cloud.cspm.manage", "cloud.remediation.manage", "cloud.investigation.manage",
    "cloud.ti.import", "cloud.ai.analyze", "cloud.report.generate",
    "data.source.manage", "data.inventory.import", "data.discovery.manage",
    "data.classification.manage", "data.dlp.manage", "data.event.manage",
    "data.response.manage", "data.response.approve", "data.investigation.manage",
    "data.evidence.manage", "data.ai.analyze", "data.settings.manage",
    "bc.process.manage", "bc.impact.manage", "bc.dependency.manage",
    "bc.objective.manage", "bc.plan.manage", "bc.backup.manage",
    "bc.restore.manage", "bc.restore.approve", "bc.crisis.manage",
    "bc.crisis.activate", "bc.crisis.escalate", "bc.team.manage",
    "bc.task.manage", "bc.communication.manage", "bc.infrastructure.manage",
    "bc.exercise.manage", "bc.supplier.manage", "bc.decision.manage",
    "bc.approve", "bc.settings.manage",
    "awareness.department.manage", "awareness.employee.manage",
    "awareness.training.manage", "awareness.course.manage", "awareness.quiz.manage",
    "awareness.phishing.manage", "awareness.phishing.approve",
    "awareness.report.manage", "awareness.campaign.manage", "awareness.risk.manage",
    "awareness.path.manage", "awareness.certificate.manage",
    "awareness.content.manage", "awareness.calendar.manage",
    "awareness.notification.manage", "awareness.governance.manage",
    "awareness.settings.manage", "awareness.approve",
    "patch.finding.manage", "patch.prioritization.manage",
    "patch.exception.manage", "patch.exception.approve", "patch.task.manage",
    "patch.assetgroup.manage", "patch.policy.manage", "patch.catalog.manage",
    "patch.compliance.manage", "patch.sla.manage", "patch.maintenance.manage",
    "patch.change.manage", "patch.plan.manage", "patch.deployment.manage",
    "patch.deployment.approve", "patch.rollback.manage",
    "patch.verification.manage", "patch.evidence.manage",
    "secmetrics.source.manage", "secmetrics.definition.manage",
    "secmetrics.snapshot.manage", "secmetrics.alert.manage", "secmetrics.cost.manage",
    "secmetrics.strategy.manage", "secmetrics.policy.manage", "secmetrics.connector.manage",
    "secmetrics.approval.manage", "secmetrics.report.manage",
    "gtintel.source.manage", "gtintel.connector.manage", "gtintel.indicator.manage",
    "gtintel.feed.manage", "gtintel.actor.manage", "gtintel.campaign.manage",
    "gtintel.observation.manage", "gtintel.signal.manage", "gtintel.correlation.manage",
    "gtintel.score.manage", "gtintel.mitre.manage", "gtintel.exposure.manage",
    "gtintel.remediation.manage", "gtintel.risk.manage", "gtintel.watchlist.manage",
    "gtintel.hunt.manage", "gtintel.policy.manage", "gtintel.report.manage",
    "gtintel.export", "gtintel.ai.analyze",
    "archsec.source.manage", "archsec.connector.manage", "archsec.inventory.manage",
    "archsec.zone.manage", "archsec.boundary.manage", "archsec.flow.manage",
    "archsec.control.manage", "archsec.decision.manage", "archsec.review.manage",
    "archsec.exception.manage", "archsec.risk.manage", "archsec.posture.manage",
    "archsec.evidence.manage", "archsec.change.manage", "archsec.reference.manage",
    "archsec.policy.manage", "archsec.report.manage", "archsec.export",
    "archsec.analysis.run", "archsec.approval.manage",
    "netintel.asset.manage", "netintel.topology.manage", "netintel.traffic.manage",
    "netintel.firewall.manage", "netintel.detection.manage", "netintel.report.manage",
    "supply.source.manage", "supply.connector.manage", "supply.supplier.manage",
    "supply.product.manage", "supply.component.manage", "supply.dependency.manage",
    "supply.artifact.manage", "supply.declaration.manage", "supply.access.manage",
    "supply.risk.manage", "supply.incident.manage", "supply.review.manage",
    "supply.exception.manage", "supply.posture.manage", "supply.evidence.manage",
    "supply.change.manage", "supply.reference.manage", "supply.settings.manage",
    "supply.report.manage", "supply.export",
})

# Rollen, für die eine MFA-Pflicht konfiguriert werden kann.
MFA_ROLE_CHOICES: tuple[str, ...] = tuple(ROLE_LABELS)

_LEGACY_ALIASES: dict[str, str] = {
    "dashboard.read": "dashboard.view",
    "events.read": "events.view",
    "events.write": "events.ack",
    "events.ingest": "events.ingest",
    "alerts.read": "alerts.view",
    "alerts.manage": "alerts.update",
    "alerts.write": "alerts.update",
    "incidents.read": "incidents.view",
    "incidents.write": "incidents.update",
    "incidents.resolve": "incidents.resolve",
    "incidents.escalate": "incidents.escalate",
    "incidents.delete_evidence": "incidents.delete_evidence",
    "siem.read": "events.view",
    "siem.write": "events.ack",
    "explorer.read": "events.view",
    "intel.read": "threat_intelligence.view",
    "intel.write": "threat_intelligence.manage",
    "intel.reputation": "threat_intelligence.view",
    "network.read": "network.view",
    "network.write": "network.manage",
    "endpoints.read": "endpoint.view",
    "endpoints.write": "endpoint.manage",
    "vulns.read": "vulnerability.view",
    "vulns.write": "vulnerability.manage",
    "vulnerabilities.read": "vulnerability.view",
    "soar.read": "soar.view",
    "soar.write": "soar.execute",
    "rules.read": "rules.view",
    "playbooks.read": "playbooks.view",
    "analytics.read": "analytics.view",
    "reports.read": "reports.view",
    "audit.read": "audit.view",
    "users.read": "users.view",
    "admin.users": "users.manage",
    "admin.roles": "roles.manage",
    "admin.sources": "sources.manage",
    "admin.integrations": "integrations.manage",
    "admin.config": "system.configure",
    "admin.status": "system.view",
    "roles.read": "roles.view",
    "sources.read": "sources.view",
    "integrations.read": "system.view",
}


def canonical_permission(name: str) -> str:
    """Normalisiert alte und neue Berechtigungsnamen."""
    key = (name or "").strip()
    if key in _LEGACY_ALIASES:
        return _LEGACY_ALIASES[key]
    if key in PERMISSIONS:
        return key
    if key.endswith(".read"):
        candidate = key[:-5] + ".view"
        if candidate in PERMISSIONS:
            return candidate
    if key.endswith(".write"):
        candidate = key[:-6] + ".update"
        if candidate in PERMISSIONS:
            return candidate
    return key


def is_super_role(role: str | None) -> bool:
    return role in {"admin", "super_admin"}
