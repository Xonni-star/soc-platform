"""CSV- und PDF-Exporte aus realen SOC-Daten."""
from __future__ import annotations

import csv
import io
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from . import analytics, db

CSV_FIELDS = {
    "events": ["id", "event_uid", "ts", "source", "src_ip", "dst_ip", "dst_port",
               "event_type", "severity", "title", "description", "status", "mitre", "is_demo"],
    "alerts": ["id", "alert_uid", "ts", "severity", "status", "rule_id", "title", "assignee", "mitre", "is_demo"],
    "incidents": ["id", "incident_uid", "detected_at", "severity", "status", "assigned_to",
                  "title", "systems", "ips", "closed_at", "detection_minutes", "is_demo"],
    "iocs": ["id", "type", "value", "severity", "source", "confidence", "first_seen", "last_seen", "active", "is_demo"],
    "assets": ["id", "name", "type", "os", "ip", "status", "owner", "criticality", "last_seen", "is_demo"],
    "vulnerabilities": ["id", "cve", "title", "cvss", "asset_id", "severity", "patch_status",
                        "owner", "due_date", "closed_at", "is_demo"],
    "audit": ["id", "ts", "actor", "action", "entity", "entity_id", "detail", "severity"],
}
TABLE_NAMES = {key: key for key in CSV_FIELDS}


def export_csv(kind: str) -> tuple[str, bytes]:
    if kind not in CSV_FIELDS:
        raise ValueError("Unbekannter Exporttyp")
    fields = CSV_FIELDS[kind]
    with db.session() as con:
        rows = db.rows(con, f"SELECT {','.join(fields)} FROM {TABLE_NAMES[kind]} ORDER BY id DESC LIMIT 20000")
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    filename = f"soc-{kind}-{datetime.now().strftime('%Y%m%d-%H%M')}.csv"
    return filename, out.getvalue().encode("utf-8-sig")


def build_pdf(title: str, subtitle: str, sections: list[tuple[str, list[list[str]] | list[str]]]) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=16 * mm,
                            title=title, author="SecurityOps SOC")
    styles = getSampleStyleSheet()
    story = [Paragraph(title, styles["Title"]), Paragraph(subtitle, styles["Normal"]), Spacer(1, 6 * mm)]
    for heading, content in sections:
        story.append(Paragraph(heading, styles["Heading2"]))
        if isinstance(content, list) and content and isinstance(content[0], list):
            data = [[str(cell)[:90] for cell in row] for row in content]
            table = Table(data, repeatRows=1, hAlign="LEFT")
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b2740")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#38536b")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#eef4f8")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(table)
        else:
            for line in content:
                story.append(Paragraph(str(line)[:300], styles["Normal"]))
        story.append(Spacer(1, 5 * mm))
    doc.build(story)
    return buffer.getvalue()


def situation_report() -> bytes:
    data = analytics.overview()
    c, m = data["counts"], data["metrics"]
    with db.session() as con:
        incidents = db.rows(con, "SELECT incident_uid,detected_at,severity,status,title,is_demo FROM incidents "
                                 "ORDER BY id DESC LIMIT 15")
        alerts = db.rows(con, "SELECT alert_uid,ts,severity,title,is_demo FROM alerts ORDER BY id DESC LIMIT 15")
        sources = db.rows(con, "SELECT name,type,status,event_count,last_success,last_error FROM data_sources")
    sections = [
        ("Kennzahlen", [
            ["Metrik", "Wert"],
            ["Aktive Bedrohungen (24 h)", str(c["active_threats"])],
            ["Offene Incidents", str(c["open_incidents"])],
            ["Kritische Incidents", str(c["critical_incidents"])],
            ["Neue Alerts", str(c["new_alerts"])],
            ["MTTD (Minuten)", str(m["mttd_minutes"] if m["mttd_minutes"] is not None else "keine Daten")],
            ["MTTR (Minuten)", str(m["mttr_minutes"] if m["mttr_minutes"] is not None else "keine Daten")],
            ["Ereignisse (30 Tage)", str(c["events_30d"])],
            ["Verbundene Datenquellen", f"{c['sources_connected']}/{c['sources_total']}"],
        ]),
        ("Aktuelle Incidents", [["ID", "Zeit", "Severity", "Status", "Titel", "Kennzeichnung"]] +
         [[i["incident_uid"], i["detected_at"], i["severity"], i["status"], i["title"],
           "DEMODATEN" if i["is_demo"] else "live"] for i in incidents]),
        ("Neue Alerts", [["ID", "Zeit", "Severity", "Titel", "Kennzeichnung"]] +
         [[a["alert_uid"], a["ts"], a["severity"], a["title"],
           "DEMODATEN" if a["is_demo"] else "live"] for a in alerts]),
        ("Datenquellen", [["Name", "Typ", "Status", "Ereignisse", "Letzte Übertragung", "Fehler"]] +
         [[s["name"], s["type"], s["status"], s["event_count"], s["last_success"] or "-",
           (s["last_error"] or "-")[:60]] for s in sources]),
    ]
    return build_pdf("SOC Lagebericht", "Automatisch erzeugt aus der SOC-Datenbank – " +
                     datetime.now().strftime("%Y-%m-%d %H:%M") +
                     "; DEMODATEN sind in den Tabellen gekennzeichnet", sections)
