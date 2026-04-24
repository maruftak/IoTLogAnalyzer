"""
IOTlogAnalyze — PDF Report Generator

Generates professional executive-level PDF reports using ReportLab.
Three report types:
  - executive:  High-level threat summary for management
  - technical:  Full SOC-level forensic report
  - iot:        IoT product security hardening report
"""
import io
import json
import logging
import datetime
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analysis import attack_analyzer as aa
from analysis import iot_analyzer    as ia

logger = logging.getLogger(__name__)

try:
    from reportlab.lib.pagesizes   import A4, letter
    from reportlab.lib.styles      import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units       import cm, mm
    from reportlab.lib             import colors
    from reportlab.lib.enums       import TA_LEFT, TA_CENTER, TA_RIGHT
    from reportlab.platypus        import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        PageBreak, HRFlowable, KeepTogether
    )
    HAS_REPORTLAB = True

    # ── Colour palette ────────────────────────────────────────────────────────
    C_DARK    = colors.HexColor("#0d1117")
    C_ACCENT  = colors.HexColor("#58a6ff")
    C_RED     = colors.HexColor("#f85149")
    C_ORANGE  = colors.HexColor("#f0883e")
    C_GREEN   = colors.HexColor("#3fb950")
    C_GREY    = colors.HexColor("#8b949e")
    C_BG      = colors.HexColor("#161b22")
    C_WHITE   = colors.white
    C_BLACK   = colors.black
    _SEV_COLORS = {
        "critical": C_RED,
        "high":     C_ORANGE,
        "medium":   colors.HexColor("#d29922"),
        "low":      C_GREEN,
    }

except ImportError:
    HAS_REPORTLAB = False
    # Stub out colour constants so module-level references don't crash
    C_DARK = C_ACCENT = C_RED = C_ORANGE = C_GREEN = C_GREY = C_BG = C_WHITE = C_BLACK = None
    _SEV_COLORS = {}
    logger.warning("reportlab not installed — PDF generation unavailable. Run: pip install reportlab")


def _styles():
    s = getSampleStyleSheet()
    s.add(ParagraphStyle("CoverTitle",    fontSize=28, leading=34, textColor=C_ACCENT, spaceAfter=10, fontName="Helvetica-Bold"))
    s.add(ParagraphStyle("CoverSub",      fontSize=14, leading=20, textColor=C_GREY,   spaceAfter=6,  fontName="Helvetica"))
    s.add(ParagraphStyle("SectionHead",   fontSize=14, leading=18, textColor=C_ACCENT, spaceBefore=14,spaceAfter=6, fontName="Helvetica-Bold"))
    s.add(ParagraphStyle("SubHead",       fontSize=11, leading=14, textColor=C_DARK,   spaceBefore=8, spaceAfter=4, fontName="Helvetica-Bold"))
    s.add(ParagraphStyle("Body",          fontSize=9,  leading=13, textColor=C_DARK,   spaceAfter=4,  fontName="Helvetica"))
    s.add(ParagraphStyle("SmallGrey",     fontSize=8,  leading=11, textColor=C_GREY,   fontName="Helvetica"))
    s.add(ParagraphStyle("StatLabel",     fontSize=9,  leading=12, textColor=C_GREY,   fontName="Helvetica"))
    s.add(ParagraphStyle("StatValue",     fontSize=22, leading=26, textColor=C_ACCENT, fontName="Helvetica-Bold"))
    s.add(ParagraphStyle("RecTitle",      fontSize=10, leading=14, textColor=C_DARK,   fontName="Helvetica-Bold"))
    s.add(ParagraphStyle("RecBody",       fontSize=8,  leading=12, textColor=C_DARK,   fontName="Helvetica"))
    return s


def _stat_card(label: str, value: str, color=None):
    c = color or C_ACCENT
    s = _styles()
    return Table(
        [[Paragraph(str(value), ParagraphStyle("sv", fontSize=20, leading=24, textColor=c, fontName="Helvetica-Bold")),
          Paragraph(label, ParagraphStyle("sl", fontSize=8, leading=11, textColor=C_GREY, fontName="Helvetica"))]],
        colWidths=[3*cm, 5*cm],
        style=TableStyle([
            ("BOX",        (0,0),(-1,-1), 0.5, colors.HexColor("#30363d")),
            ("BACKGROUND", (0,0),(-1,-1), colors.HexColor("#f6f8fa")),
            ("TOPPADDING",  (0,0),(-1,-1), 8),
            ("BOTTOMPADDING",(0,0),(-1,-1), 8),
            ("LEFTPADDING", (0,0),(-1,-1), 10),
        ])
    )


def generate_executive_pdf(import_id: str | None = None, days: int = 0) -> bytes:
    if not HAS_REPORTLAB:
        raise RuntimeError("reportlab not installed. Run: pip install reportlab")

    buf    = io.BytesIO()
    doc    = SimpleDocTemplate(buf, pagesize=A4, topMargin=2*cm, bottomMargin=2*cm,
                                leftMargin=2*cm, rightMargin=2*cm)
    s      = _styles()
    story  = []
    now    = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    ov     = aa.get_overview(import_id, days)

    # ── Cover page ────────────────────────────────────────────────────────────
    story += [
        Spacer(1, 1*cm),
        Paragraph("IOTlogAnalyze", s["CoverTitle"]),
        Paragraph("Honeypot Threat Intelligence — Executive Summary", s["CoverSub"]),
        HRFlowable(width="100%", thickness=1, color=C_ACCENT),
        Spacer(1, 0.3*cm),
        Paragraph(f"Generated: {now}", s["SmallGrey"]),
        Spacer(1, 0.5*cm),
    ]

    # ── Key metrics ───────────────────────────────────────────────────────────
    story.append(Paragraph("Key Metrics", s["SectionHead"]))
    metrics = [
        ("Total Events",     f"{ov.get('total_events',0):,}"),
        ("Unique Attackers", f"{ov.get('unique_ips',0):,}"),
        ("Countries",        f"{ov.get('countries',0)}"),
        ("CVE Exploits",     f"{ov.get('cve_events',0):,}"),
        ("Botnet Creds",     f"{ov.get('botnet_creds',0):,}"),
        ("Critical Events",  f"{ov.get('critical_events',0):,}"),
        ("Malware Downloads",f"{ov.get('malware_downloads',0):,}"),
        ("Avg Threat Score", f"{ov.get('avg_threat_score',0)}/100"),
    ]
    # 4-column stats grid
    for i in range(0, len(metrics), 4):
        row_metrics = metrics[i:i+4]
        cards = [_stat_card(lbl, val,
                            C_RED if "Critical" in lbl or "CVE" in lbl or "Botnet" in lbl else C_ACCENT)
                 for lbl, val in row_metrics]
        t = Table([cards], colWidths=[4.5*cm]*len(cards))
        t.setStyle(TableStyle([("LEFTPADDING",(0,0),(-1,-1),3),("RIGHTPADDING",(0,0),(-1,-1),3)]))
        story += [t, Spacer(1, 0.3*cm)]

    story.append(Spacer(1, 0.5*cm))

    # ── Top countries ─────────────────────────────────────────────────────────
    story.append(Paragraph("Top Attacking Countries", s["SectionHead"]))
    countries = aa.get_top_countries(import_id, days)[:15]
    if countries:
        rows = [["Country", "Events", "Unique IPs", "Botnet Events", "Critical"]]
        for c in countries:
            rows.append([
                c.get("country","?"), f"{c.get('events',0):,}",
                f"{c.get('unique_ips',0):,}", f"{c.get('botnet_events') or 0:,}",
                f"{c.get('critical') or 0:,}",
            ])
        t = Table(rows, colWidths=[5*cm,3*cm,3*cm,3*cm,3*cm])
        t.setStyle(_table_style())
        story += [t, Spacer(1, 0.5*cm)]

    # ── Top services ──────────────────────────────────────────────────────────
    story.append(Paragraph("Most Attacked Services", s["SectionHead"]))
    services = aa.get_service_breakdown(import_id, days)[:10]
    if services:
        rows = [["Service", "Port", "Events", "Unique IPs", "CVE Events"]]
        for sv in services:
            rows.append([
                sv.get("service","?"), str(sv.get("dest_port","?")),
                f"{sv.get('events',0):,}", f"{sv.get('unique_ips',0):,}",
                f"{sv.get('cve_events') or 0:,}",
            ])
        t = Table(rows, colWidths=[4*cm,2*cm,3*cm,3*cm,3*cm])
        t.setStyle(_table_style())
        story += [t, Spacer(1, 0.5*cm)]

    story.append(PageBreak())

    # ── IoT recommendations ───────────────────────────────────────────────────
    story.append(Paragraph("IoT Security Recommendations", s["SectionHead"]))
    recs = ia.get_security_recommendations(import_id, days)[:6]
    for rec in recs:
        sev_color = _SEV_COLORS.get(rec["severity"], C_GREY)
        block = [
            Paragraph(f"[{rec['severity'].upper()}] {rec['id']} — {rec['title']}", s["RecTitle"]),
            Paragraph(rec["description"], s["RecBody"]),
            Paragraph(f"Fix: {rec.get('fix','')}", ParagraphStyle("fix", fontSize=8, leading=11,
                      textColor=C_GREEN, fontName="Helvetica-Oblique")),
            Spacer(1, 0.2*cm),
        ]
        t = Table([[block]], colWidths=[17*cm])
        t.setStyle(TableStyle([
            ("BOX",        (0,0),(-1,-1), 1, sev_color),
            ("LEFTPADDING",(0,0),(-1,-1), 8),
            ("TOPPADDING", (0,0),(-1,-1), 6),
            ("BOTTOMPADDING",(0,0),(-1,-1), 6),
        ]))
        story += [t, Spacer(1, 0.2*cm)]

    doc.build(story)
    return buf.getvalue()


def generate_ioc_report(import_id: str | None = None, days: int = 0) -> bytes:
    """Generate IOC (Indicator of Compromise) watchlist as PDF."""
    if not HAS_REPORTLAB:
        raise RuntimeError("reportlab not installed.")

    buf  = io.BytesIO()
    doc  = SimpleDocTemplate(buf, pagesize=A4, topMargin=2*cm, bottomMargin=2*cm,
                              leftMargin=2*cm, rightMargin=2*cm)
    s    = _styles()
    story= []
    now  = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    story += [
        Paragraph("IOC Watchlist — Indicators of Compromise", s["CoverTitle"]),
        Paragraph(f"Generated: {now}", s["SmallGrey"]),
        HRFlowable(width="100%", thickness=1, color=C_ACCENT),
        Spacer(1, 0.5*cm),
        Paragraph("Top Malicious IPs", s["SectionHead"]),
    ]

    top_ips = aa.get_top_ips(import_id, days, limit=50)
    if top_ips:
        rows = [["IP Address","Country","Events","ISP/Org","Botnet","TOR","Score"]]
        for ip in top_ips:
            rows.append([
                ip.get("attacker_ip",""),
                ip.get("country","?"),
                f"{ip.get('events',0):,}",
                (ip.get("isp") or "")[:25],
                "Yes" if ip.get("is_botnet") else "No",
                "Yes" if ip.get("is_tor") else "No",
                str(ip.get("top_score",0)),
            ])
        t = Table(rows, colWidths=[3.5*cm,2.5*cm,2*cm,4*cm,1.5*cm,1.5*cm,1.5*cm])
        t.setStyle(_table_style())
        story += [t, Spacer(1, 0.5*cm)]

    story.append(Paragraph("Top Credential Pairs (Botnet IOCs)", s["SectionHead"]))
    creds = aa.get_top_credentials(import_id, days, limit=40)
    if creds:
        rows = [["Username","Password","Service","Attempts","IPs","Botnet"]]
        for c in creds:
            rows.append([
                c.get("username_attempted",""),
                c.get("password_attempted",""),
                c.get("service","?"),
                f"{c.get('attempts',0):,}",
                f"{c.get('unique_ips',0):,}",
                "Yes" if c.get("is_botnet") else "No",
            ])
        t = Table(rows, colWidths=[3*cm,3*cm,2.5*cm,2.5*cm,2*cm,2*cm])
        t.setStyle(_table_style())
        story.append(t)

    doc.build(story)
    return buf.getvalue()


def _table_style():
    return TableStyle([
        ("BACKGROUND",   (0,0),(-1,0),  colors.HexColor("#1f2937")),
        ("TEXTCOLOR",    (0,0),(-1,0),  C_WHITE),
        ("FONTNAME",     (0,0),(-1,0),  "Helvetica-Bold"),
        ("FONTSIZE",     (0,0),(-1,-1), 8),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white, colors.HexColor("#f9fafb")]),
        ("GRID",         (0,0),(-1,-1), 0.3, colors.HexColor("#d1d5db")),
        ("LEFTPADDING",  (0,0),(-1,-1), 5),
        ("RIGHTPADDING", (0,0),(-1,-1), 5),
        ("TOPPADDING",   (0,0),(-1,-1), 3),
        ("BOTTOMPADDING",(0,0),(-1,-1), 3),
        ("WORDWRAP",     (0,0),(-1,-1), True),
    ])
