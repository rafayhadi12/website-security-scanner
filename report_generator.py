"""
Report Generator - Website Security Scan PDF
--------------------------------------------------
Takes the dict produced by scanner.run_scan() and turns it into a
professional, client-ready PDF report with a summary, severity
breakdown, and detailed findings per section.
"""

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, HRFlowable
)
from reportlab.lib.enums import TA_CENTER

SEVERITY_COLORS = {
    "critical": colors.HexColor("#c0392b"),
    "high": colors.HexColor("#e67e22"),
    "medium": colors.HexColor("#f1c40f"),
    "low": colors.HexColor("#3498db"),
    "info": colors.HexColor("#7f8c8d"),
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _build_styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle", fontSize=24, leading=28, spaceAfter=6,
        textColor=colors.HexColor("#1a1a1a"), fontName="Helvetica-Bold"
    ))
    styles.add(ParagraphStyle(
        name="ReportSubtitle", fontSize=11, leading=14,
        textColor=colors.HexColor("#666666"), spaceAfter=20
    ))
    styles.add(ParagraphStyle(
        name="SectionHeading", fontSize=15, leading=18, spaceBefore=18, spaceAfter=8,
        textColor=colors.HexColor("#1a1a1a"), fontName="Helvetica-Bold"
    ))
    styles.add(ParagraphStyle(
        name="FindingTitle", fontSize=11, leading=14, fontName="Helvetica-Bold",
        textColor=colors.HexColor("#1a1a1a"), spaceBefore=8
    ))
    styles.add(ParagraphStyle(
        name="FindingDetail", fontSize=9.5, leading=13,
        textColor=colors.HexColor("#444444"), spaceAfter=4
    ))
    styles.add(ParagraphStyle(
        name="Disclaimer", fontSize=8, leading=11,
        textColor=colors.HexColor("#999999"), alignment=TA_CENTER
    ))
    return styles


def _severity_badge(severity: str):
    color = SEVERITY_COLORS.get(severity, colors.grey)
    return f'<font color="{color.hexval()}"><b>[{severity.upper()}]</b></font>'


def generate_pdf_report(scan_result: dict, output_path: str, prepared_by: str = "Sentinel Security Scans"):
    styles = _build_styles()
    doc = SimpleDocTemplate(
        output_path, pagesize=letter,
        topMargin=0.75 * inch, bottomMargin=0.75 * inch,
        leftMargin=0.75 * inch, rightMargin=0.75 * inch
    )
    story = []

    # --- Title page ---
    story.append(Spacer(1, 60))
    story.append(Paragraph("Website Security Scan Report", styles["ReportTitle"]))
    story.append(Paragraph(f"Target: {scan_result['target']}", styles["ReportSubtitle"]))
    story.append(Paragraph(f"Scanned on: {scan_result['scanned_at']}", styles["ReportSubtitle"]))
    story.append(Paragraph(f"Prepared by: {prepared_by}", styles["ReportSubtitle"]))
    story.append(Spacer(1, 20))
    story.append(HRFlowable(width="100%", color=colors.HexColor("#dddddd")))
    story.append(Spacer(1, 20))

    # --- Severity summary counts ---
    counts = {s: 0 for s in SEVERITY_ORDER}
    for section in scan_result["sections"]:
        for finding in section["findings"]:
            counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1

    summary_data = [["Severity", "Count"]]
    for sev in SEVERITY_ORDER:
        summary_data.append([sev.capitalize(), str(counts[sev])])

    summary_table = Table(summary_data, colWidths=[3 * inch, 1.5 * inch])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a1a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dddddd")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f7f7")]),
    ]))
    story.append(Paragraph("Summary", styles["SectionHeading"]))
    story.append(summary_table)
    story.append(PageBreak())

    # --- Detailed findings per section ---
    story.append(Paragraph("Detailed Findings", styles["SectionHeading"]))

    for section in scan_result["sections"]:
        story.append(Paragraph(section["section"], styles["SectionHeading"]))
        story.append(HRFlowable(width="100%", color=colors.HexColor("#eeeeee")))

        # sort findings so critical/high appear first
        sorted_findings = sorted(
            section["findings"],
            key=lambda f: SEVERITY_ORDER.index(f["severity"]) if f["severity"] in SEVERITY_ORDER else 99
        )

        for finding in sorted_findings:
            badge = _severity_badge(finding["severity"])
            story.append(Paragraph(f'{badge} {finding["title"]}', styles["FindingTitle"]))
            story.append(Paragraph(finding["detail"], styles["FindingDetail"]))

        story.append(Spacer(1, 10))

    story.append(Spacer(1, 30))
    story.append(HRFlowable(width="100%", color=colors.HexColor("#dddddd")))
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        "This report reflects only passive, non-intrusive checks performed at the time of the scan. "
        "It is not a substitute for a full manual penetration test. Findings should be independently "
        "verified before remediation.",
        styles["Disclaimer"]
    ))

    doc.build(story)
    return output_path
