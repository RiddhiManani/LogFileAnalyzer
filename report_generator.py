"""
Report Generator — Produces PDF and CSV security reports.
"""
import csv
import io
import os
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image,
    HRFlowable, PageBreak,
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT


# ── Report Output Directory ───────────────────────────────────────────────────
REPORT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "reports")


def _ensure_dir():
    os.makedirs(REPORT_DIR, exist_ok=True)


def _timestamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


# ── Colour Constants ──────────────────────────────────────────────────────────
C_BG        = colors.HexColor("#0d1117")
C_CARD      = colors.HexColor("#161b22")
C_BLUE      = colors.HexColor("#1f6feb")
C_CYAN      = colors.HexColor("#00d9ff")
C_RED       = colors.HexColor("#f85149")
C_GREEN     = colors.HexColor("#3fb950")
C_ORANGE    = colors.HexColor("#d29922")
C_PURPLE    = colors.HexColor("#a371f7")
C_TEXT      = colors.HexColor("#e6edf3")
C_GRID      = colors.HexColor("#21262d")
C_WHITE     = colors.white

SEVERITY_COLORS_PDF = {
    "Critical": C_RED,
    "High":     C_ORANGE,
    "Medium":   C_BLUE,
    "Low":      C_GREEN,
}


# ── PDF Report ────────────────────────────────────────────────────────────────

def generate_pdf_report(
    total_logs: int,
    unique_ips: int,
    failed_logins: int,
    suspicious_ips: int,
    risk_score: float,
    threats: list[dict],
    charts: dict[str, bytes],
) -> str:
    """Generate a full PDF security report and return the file path."""
    _ensure_dir()
    filename = f"security_report_{_timestamp()}.pdf"
    filepath = os.path.join(REPORT_DIR, filename)

    doc = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
    )

    styles = getSampleStyleSheet()
    story  = []

    # ── Custom Styles ────────────────────────────────────────────────────────
    title_style = ParagraphStyle(
        "CyberTitle",
        parent=styles["Title"],
        fontSize=22,
        textColor=C_CYAN,
        spaceAfter=4,
        alignment=TA_CENTER,
        fontName="Helvetica-Bold",
    )
    subtitle_style = ParagraphStyle(
        "CyberSub",
        parent=styles["Normal"],
        fontSize=10,
        textColor=C_TEXT,
        spaceAfter=2,
        alignment=TA_CENTER,
    )
    section_style = ParagraphStyle(
        "Section",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=C_CYAN,
        spaceBefore=10,
        spaceAfter=4,
        fontName="Helvetica-Bold",
        borderColor=C_BLUE,
        borderWidth=0,
    )
    body_style = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontSize=9,
        textColor=C_TEXT,
        spaceAfter=3,
        leading=14,
    )
    rec_style = ParagraphStyle(
        "Rec",
        parent=styles["Normal"],
        fontSize=9,
        textColor=C_GREEN,
        spaceAfter=3,
        leftIndent=10,
        leading=14,
    )

    # ── Cover Page ───────────────────────────────────────────────────────────
    story.append(Spacer(1, 30 * mm))
    story.append(Paragraph("🛡️  CYBER SECURITY ANALYSIS REPORT", title_style))
    story.append(Paragraph("Log File Analyzer for Intrusion Detection", subtitle_style))
    story.append(Paragraph(f"Generated: {datetime.now().strftime('%B %d, %Y  %H:%M:%S')}", subtitle_style))
    story.append(Spacer(1, 8 * mm))
    story.append(HRFlowable(width="100%", thickness=1, color=C_BLUE))
    story.append(Spacer(1, 6 * mm))

    # ── Executive Summary ────────────────────────────────────────────────────
    severity = ("CRITICAL" if risk_score >= 75 else
                "HIGH"     if risk_score >= 50 else
                "MEDIUM"   if risk_score >= 25 else
                "LOW")
    sev_color = SEVERITY_COLORS_PDF.get(severity.capitalize(), C_BLUE)

    story.append(Paragraph("Executive Summary", section_style))
    summary_text = (
        f"This report presents the findings of an automated security analysis performed on "
        f"ingested log files. A total of <b>{total_logs:,}</b> log entries were analysed, "
        f"revealing <b>{suspicious_ips}</b> suspicious IP addresses and <b>{len(threats)}</b> "
        f"distinct threat events. The overall risk score is "
        f"<font color='#{_hex(sev_color)}'><b>{risk_score}/100 ({severity})</b></font>."
    )
    story.append(Paragraph(summary_text, body_style))
    story.append(Spacer(1, 4 * mm))

    # ── Stats Cards ──────────────────────────────────────────────────────────
    stats_data = [
        ["Metric", "Value"],
        ["Total Logs Analyzed", f"{total_logs:,}"],
        ["Unique IP Addresses", f"{unique_ips:,}"],
        ["Failed Login Attempts", f"{failed_logins:,}"],
        ["Suspicious IPs Detected", f"{suspicious_ips:,}"],
        ["Threat Events", f"{len(threats):,}"],
        ["Overall Risk Score", f"{risk_score}/100"],
        ["Threat Level", severity],
    ]
    stats_table = Table(stats_data, colWidths=[90 * mm, 70 * mm])
    stats_table.setStyle(TableStyle([
        ("BACKGROUND",  (0, 0), (-1, 0),  C_BLUE),
        ("TEXTCOLOR",   (0, 0), (-1, 0),  C_WHITE),
        ("FONTNAME",    (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",    (0, 0), (-1, 0),  10),
        ("ALIGN",       (0, 0), (-1, -1), "CENTER"),
        ("VALIGN",      (0, 0), (-1, -1), "MIDDLE"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_CARD, C_BG]),
        ("TEXTCOLOR",   (0, 1), (-1, -1), C_TEXT),
        ("FONTSIZE",    (0, 1), (-1, -1), 9),
        ("GRID",        (0, 0), (-1, -1), 0.5, C_GRID),
        ("ROWHEIGHT",   (0, 0), (-1, -1), 8 * mm),
    ]))
    story.append(stats_table)
    story.append(Spacer(1, 6 * mm))

    # ── Charts ───────────────────────────────────────────────────────────────
    if charts:
        story.append(Paragraph("Visual Analytics", section_style))
        story.append(HRFlowable(width="100%", thickness=0.5, color=C_GRID))
        story.append(Spacer(1, 3 * mm))

        chart_pairs = [
            ("top_ips",       "severity_dist"),
            ("attack_dist",   "requests_per_hour"),
            ("heatmap",       None),
        ]
        for left_key, right_key in chart_pairs:
            row_items = []
            for key in (left_key, right_key):
                if key and key in charts:
                    img = Image(io.BytesIO(charts[key]), width=83 * mm, height=55 * mm)
                    row_items.append(img)
                else:
                    row_items.append(Spacer(83 * mm, 55 * mm))
            if len(row_items) == 2:
                t = Table([row_items], colWidths=[88 * mm, 88 * mm])
                t.setStyle(TableStyle([("ALIGN", (0, 0), (-1, -1), "CENTER")]))
                story.append(t)
            elif len(row_items) == 1:
                story.append(row_items[0])
            story.append(Spacer(1, 3 * mm))

    # ── Threat Table ─────────────────────────────────────────────────────────
    if threats:
        story.append(PageBreak())
        story.append(Paragraph("Detected Threats", section_style))
        story.append(HRFlowable(width="100%", thickness=0.5, color=C_GRID))
        story.append(Spacer(1, 3 * mm))

        threat_data = [["IP Address", "Attack Type", "Severity", "Score", "Events", "First Seen"]]
        for t in threats[:50]:
            threat_data.append([
                t.get("ip_address", ""),
                t.get("attack_type", ""),
                t.get("severity", ""),
                str(t.get("threat_score", 0)),
                str(t.get("event_count", 1)),
                (t.get("first_seen") or "")[:16],
            ])

        col_w = [38 * mm, 42 * mm, 22 * mm, 18 * mm, 18 * mm, 32 * mm]
        threat_table = Table(threat_data, colWidths=col_w, repeatRows=1)
        style_cmds = [
            ("BACKGROUND",  (0, 0), (-1, 0),  C_BLUE),
            ("TEXTCOLOR",   (0, 0), (-1, 0),  C_WHITE),
            ("FONTNAME",    (0, 0), (-1, 0),  "Helvetica-Bold"),
            ("FONTSIZE",    (0, 0), (-1, 0),  8),
            ("ALIGN",       (0, 0), (-1, -1), "CENTER"),
            ("VALIGN",      (0, 0), (-1, -1), "MIDDLE"),
            ("FONTSIZE",    (0, 1), (-1, -1), 7.5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_CARD, C_BG]),
            ("GRID",        (0, 0), (-1, -1), 0.4, C_GRID),
            ("ROWHEIGHT",   (0, 0), (-1, -1), 7 * mm),
        ]
        # Colour severity column
        for row_idx, t in enumerate(threats[:50], start=1):
            sev = t.get("severity", "Low")
            c   = SEVERITY_COLORS_PDF.get(sev, C_TEXT)
            style_cmds.append(("TEXTCOLOR", (2, row_idx), (2, row_idx), c))
            style_cmds.append(("FONTNAME",  (2, row_idx), (2, row_idx), "Helvetica-Bold"))
        threat_table.setStyle(TableStyle(style_cmds))
        story.append(threat_table)

    # ── Recommendations ───────────────────────────────────────────────────────
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph("Security Recommendations", section_style))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_GRID))
    story.append(Spacer(1, 3 * mm))

    recs = _build_recommendations(threats, risk_score)
    for i, rec in enumerate(recs, 1):
        story.append(Paragraph(f"  {i}.  {rec}", rec_style))

    # ── Footer ────────────────────────────────────────────────────────────────
    story.append(Spacer(1, 10 * mm))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_GRID))
    story.append(Paragraph(
        "Generated by Log File Analyzer for Intrusion Detection  ·  Confidential",
        ParagraphStyle("Footer", parent=styles["Normal"], fontSize=7,
                       textColor=C_GRID, alignment=TA_CENTER),
    ))

    doc.build(story)
    return filepath


# ── CSV Report ────────────────────────────────────────────────────────────────

def generate_csv_report(threats: list[dict]) -> str:
    _ensure_dir()
    filename = f"threats_{_timestamp()}.csv"
    filepath = os.path.join(REPORT_DIR, filename)

    fieldnames = ["ip_address", "attack_type", "severity", "threat_score",
                  "event_count", "first_seen", "last_seen", "log_type", "details"]
    with open(filepath, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(threats)
    return filepath


def generate_summary_report(
    total_logs: int,
    unique_ips: int,
    failed_logins: int,
    suspicious_ips: int,
    risk_score: float,
    threats: list[dict],
) -> str:
    _ensure_dir()
    filename = f"summary_{_timestamp()}.txt"
    filepath = os.path.join(REPORT_DIR, filename)
    lines = [
        "=" * 60,
        "  CYBER SECURITY ANALYSIS — SUMMARY REPORT",
        f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "=" * 60,
        "",
        f"  Total Logs Analyzed  : {total_logs:,}",
        f"  Unique IP Addresses  : {unique_ips:,}",
        f"  Failed Login Attempts: {failed_logins:,}",
        f"  Suspicious IPs       : {suspicious_ips:,}",
        f"  Threat Events        : {len(threats):,}",
        f"  Overall Risk Score   : {risk_score}/100",
        "",
        "-" * 60,
        "  TOP THREATS",
        "-" * 60,
    ]
    for t in sorted(threats, key=lambda x: -x.get("threat_score", 0))[:15]:
        lines.append(
            f"  [{t.get('severity','?'):8}]  {t.get('ip_address',''):16}  "
            f"{t.get('attack_type',''):25}  Score: {t.get('threat_score', 0)}"
        )
    lines += [
        "",
        "-" * 60,
        "  RECOMMENDATIONS",
        "-" * 60,
    ]
    for i, rec in enumerate(_build_recommendations(threats, risk_score), 1):
        lines.append(f"  {i}. {rec}")
    lines.append("")
    lines.append("=" * 60)

    with open(filepath, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return filepath


# ── Helpers ────────────────────────────────────────────────────────────────────

def _build_recommendations(threats: list[dict], risk_score: float) -> list[str]:
    recs = []
    attack_types = {t.get("attack_type", "") for t in threats}

    if risk_score >= 75:
        recs.append("CRITICAL — Immediately isolate affected systems and initiate incident response procedures.")
    if "Brute Force" in attack_types:
        recs.append("Implement account lockout policies (e.g., lock after 5 failed attempts) and enable MFA.")
    if "SQL Injection" in attack_types:
        recs.append("Audit all database queries and enforce parameterised query usage throughout the application.")
    if "XSS Attack" in attack_types:
        recs.append("Apply strict Content Security Policy (CSP) headers and sanitise all user-supplied input.")
    if "Path Traversal" in attack_types:
        recs.append("Validate and canonicalise file paths; restrict file-access operations to allowed directories.")
    if "Suspicious User Agent" in attack_types:
        recs.append("Configure WAF rules to block known scanner/attack tool user-agent strings.")
    if "High Frequency Traffic" in attack_types:
        recs.append("Implement rate limiting and consider deploying a CDN/DDoS protection service.")
    if "Port/Path Scan" in attack_types:
        recs.append("Deploy a honeypot and block IPs that trigger excessive 404/403 errors via your firewall.")
    if "Sensitive Path Scan" in attack_types:
        recs.append("Remove or restrict access to sensitive admin paths; use obscurity and IP allowlisting.")

    recs += [
        "Ensure all software dependencies are patched and up to date.",
        "Review firewall rules and restrict inbound access to the minimum required ports.",
        "Enable centralised SIEM log collection for real-time alerting.",
        "Perform regular penetration testing on internet-facing services.",
        "Rotate credentials for any accounts associated with identified brute-force targets.",
    ]
    return recs[:10]


def _hex(color) -> str:
    """Convert ReportLab color to hex string (without #)."""
    try:
        r = int(color.red * 255)
        g = int(color.green * 255)
        b = int(color.blue * 255)
        return f"{r:02x}{g:02x}{b:02x}"
    except Exception:
        return "00d9ff"
