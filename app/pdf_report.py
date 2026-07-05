from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, HRFlowable
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.pdfgen import canvas
from datetime import datetime
import io

class PDFWithBackground(SimpleDocTemplate):
    def handle_pageBegin(self):
        self._handle_pageBegin()

    def build(self, flowables):
        self._calc()
        self.canv = canvas.Canvas(self.filename, pagesize=self.pagesize)
        self.handle_documentBegin()
        self.handle_flowable(flowables)
        self.canv.save()

def generate_pdf(bookmarks):
    buffer = io.BytesIO()
    width, height = A4

    c = canvas.Canvas(buffer, pagesize=A4)

    def draw_page_background(canvas_obj):
        # Dark background
        canvas_obj.setFillColor(colors.HexColor('#080c10'))
        canvas_obj.rect(0, 0, width, height, fill=1, stroke=0)

        # Grid pattern
        canvas_obj.setStrokeColor(colors.HexColor('#0f1923'))
        canvas_obj.setLineWidth(0.3)
        for x in range(0, int(width), 20):
            canvas_obj.line(x, 0, x, height)
        for y in range(0, int(height), 20):
            canvas_obj.line(0, y, width, y)

        # Green accent bar at top
        canvas_obj.setFillColor(colors.HexColor('#00ff88'))
        canvas_obj.rect(0, height - 3, width, 3, fill=1, stroke=0)

        # Subtle left accent bar
        canvas_obj.setFillColor(colors.HexColor('#00ff88'))
        canvas_obj.setFillAlpha(0.3)
        canvas_obj.rect(0, 0, 3, height, fill=1, stroke=0)

    def draw_header(canvas_obj, report_date):
        # Logo area
        canvas_obj.setFillColor(colors.HexColor('#00ff88'))
        canvas_obj.setFont('Helvetica-Bold', 22)
        canvas_obj.drawString(20*mm, height - 25*mm, "THREATINTEL")

        canvas_obj.setFillColor(colors.HexColor('#ffffff'))
        canvas_obj.setFont('Helvetica-Bold', 22)
        canvas_obj.drawString(71*mm, height - 25*mm, "AGGREGATOR")

        # Eyebrow
        canvas_obj.setFillColor(colors.HexColor('#4a5568'))
        canvas_obj.setFont('Helvetica', 8)
        canvas_obj.drawString(20*mm, height - 30*mm, "THREAT INTELLIGENCE PLATFORM  //  SOC ANALYST REPORT")

        # Report title right side
        canvas_obj.setFillColor(colors.HexColor('#00ff88'))
        canvas_obj.setFont('Helvetica-Bold', 9)
        canvas_obj.drawRightString(width - 20*mm, height - 22*mm, "THREAT INTELLIGENCE REPORT")
        canvas_obj.setFillColor(colors.HexColor('#4a5568'))
        canvas_obj.setFont('Helvetica', 8)
        canvas_obj.drawRightString(width - 20*mm, height - 27*mm, f"Generated: {report_date}")

        # Divider line
        canvas_obj.setStrokeColor(colors.HexColor('#00ff88'))
        canvas_obj.setLineWidth(0.5)
        canvas_obj.setStrokeAlpha(0.4)
        canvas_obj.line(20*mm, height - 34*mm, width - 20*mm, height - 34*mm)

    def draw_footer(canvas_obj, page_num):
        canvas_obj.setStrokeColor(colors.HexColor('#1a2332'))
        canvas_obj.setLineWidth(0.5)
        canvas_obj.line(20*mm, 12*mm, width - 20*mm, 12*mm)

        canvas_obj.setFillColor(colors.HexColor('#2d3748'))
        canvas_obj.setFont('Helvetica', 7)
        canvas_obj.drawString(20*mm, 8*mm, "CONFIDENTIAL — FOR SOC ANALYST USE ONLY")
        canvas_obj.drawRightString(width - 20*mm, 8*mm, f"PAGE {page_num}")
        canvas_obj.setFillColor(colors.HexColor('#1a2332'))
        canvas_obj.drawCentredString(width/2, 8*mm, "THREAT INTELLIGENCE AGGREGATOR")

    def draw_section_label(canvas_obj, y, text):
        canvas_obj.setFillColor(colors.HexColor('#00ff88'))
        canvas_obj.setFillAlpha(0.08)
        canvas_obj.rect(20*mm, y - 2*mm, width - 40*mm, 8*mm, fill=1, stroke=0)
        canvas_obj.setFillAlpha(1)
        canvas_obj.setFillColor(colors.HexColor('#00ff88'))
        canvas_obj.setFont('Helvetica-Bold', 9)
        canvas_obj.drawString(23*mm, y + 1*mm, text)
        canvas_obj.setStrokeColor(colors.HexColor('#00ff88'))
        canvas_obj.setStrokeAlpha(0.3)
        canvas_obj.setLineWidth(0.5)
        canvas_obj.rect(20*mm, y - 2*mm, width - 40*mm, 8*mm, fill=0, stroke=1)
        canvas_obj.setStrokeAlpha(1)

    report_date = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    severity_colors = {
        'CRITICAL': '#fc8181',
        'HIGH':     '#f6ad55',
        'MEDIUM':   '#f6e05e',
        'LOW':      '#68d391',
        'N/A':      '#4a5568'
    }

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "N/A": 0}
    for b in bookmarks:
        sev = b['severity'] if b['severity'] in severity_counts else "N/A"
        severity_counts[sev] += 1

    # ── PAGE 1 ──────────────────────────────────────────────
    draw_page_background(c)
    draw_header(c, report_date)

    y = height - 45*mm

    # Executive Summary section
    draw_section_label(c, y, "EXECUTIVE SUMMARY")
    y -= 14*mm

    # Stat boxes
    stats = [
        ("TOTAL CVEs", str(len(bookmarks)), '#63b3ed'),
        ("CRITICAL",   str(severity_counts["CRITICAL"]), '#fc8181'),
        ("HIGH",       str(severity_counts["HIGH"]),     '#f6ad55'),
        ("MEDIUM",     str(severity_counts["MEDIUM"]),   '#f6e05e'),
        ("LOW",        str(severity_counts["LOW"]),      '#68d391'),
    ]

    box_w = 30*mm
    box_h = 18*mm
    gap = 4*mm
    total_w = len(stats) * box_w + (len(stats)-1) * gap
    start_x = (width - total_w) / 2

    for i, (label, value, col) in enumerate(stats):
        bx = start_x + i * (box_w + gap)
        # Box background
        c.setFillColor(colors.HexColor('#0d1117'))
        c.rect(bx, y - box_h, box_w, box_h, fill=1, stroke=0)
        # Box border
        c.setStrokeColor(colors.HexColor(col))
        c.setStrokeAlpha(0.3)
        c.setLineWidth(0.5)
        c.rect(bx, y - box_h, box_w, box_h, fill=0, stroke=1)
        c.setStrokeAlpha(1)
        # Top accent line
        c.setFillColor(colors.HexColor(col))
        c.rect(bx, y - 1, box_w, 1.5, fill=1, stroke=0)
        # Value
        c.setFillColor(colors.HexColor(col))
        c.setFont('Helvetica-Bold', 18)
        c.drawCentredString(bx + box_w/2, y - box_h/2 - 2, value)
        # Label
        c.setFillColor(colors.HexColor('#4a5568'))
        c.setFont('Helvetica', 6)
        c.drawCentredString(bx + box_w/2, y - box_h + 3, label)

    y -= box_h + 12*mm

    # Bookmarked CVEs section
    draw_section_label(c, y, "BOOKMARKED VULNERABILITIES")
    y -= 14*mm

    # Table header
    col_widths = [38*mm, 22*mm, 15*mm, 72*mm, 23*mm]
    headers = ["CVE ID", "SEVERITY", "SCORE", "DESCRIPTION", "DATE SAVED"]
    x_positions = [20*mm]
    for w in col_widths[:-1]:
        x_positions.append(x_positions[-1] + w)

    # Header row background
    c.setFillColor(colors.HexColor('#161b22'))
    c.rect(20*mm, y - 7*mm, width - 40*mm, 7*mm, fill=1, stroke=0)

    c.setFillColor(colors.HexColor('#00ff88'))
    c.setFont('Helvetica-Bold', 7)
    for i, header in enumerate(headers):
        c.drawString(x_positions[i] + 2*mm, y - 5*mm, header)

    y -= 7*mm

    # Table rows
    row_h = 10*mm
    for idx, b in enumerate(bookmarks):
        if y - row_h < 20*mm:
            draw_footer(c, 1)
            c.showPage()
            draw_page_background(c)
            draw_header(c, report_date)
            y = height - 45*mm

        # Alternating row background
        bg = '#0d1117' if idx % 2 == 0 else '#0a0f13'
        c.setFillColor(colors.HexColor(bg))
        c.rect(20*mm, y - row_h, width - 40*mm, row_h, fill=1, stroke=0)

        # Row border
        c.setStrokeColor(colors.HexColor('#1a2332'))
        c.setLineWidth(0.3)
        c.rect(20*mm, y - row_h, width - 40*mm, row_h, fill=0, stroke=1)

        sev = b['severity'] if b['severity'] in severity_colors else 'N/A'
        sev_color = severity_colors[sev]

        # CVE ID
        c.setFillColor(colors.HexColor('#63b3ed'))
        c.setFont('Helvetica-Bold', 7)
        c.drawString(x_positions[0] + 2*mm, y - 6*mm, str(b['cve_id']))

        # Severity badge
        badge_x = x_positions[1] + 2*mm
        badge_w = 18*mm
        badge_h = 5*mm
        c.setFillColor(colors.HexColor(sev_color))
        c.setFillAlpha(0.15)
        c.rect(badge_x, y - 6.5*mm, badge_w, badge_h, fill=1, stroke=0)
        c.setFillAlpha(1)
        c.setFillColor(colors.HexColor(sev_color))
        c.setFont('Helvetica-Bold', 6)
        c.drawCentredString(badge_x + badge_w/2, y - 4.5*mm, sev)

        # Score
        c.setFillColor(colors.HexColor('#e2e8f0'))
        c.setFont('Helvetica-Bold', 8)
        c.drawString(x_positions[2] + 2*mm, y - 6*mm, str(b['score']))

        # Description
        desc = str(b['threat'])[:65] + ('...' if len(str(b['threat'])) > 65 else '')
        c.setFillColor(colors.HexColor('#718096'))
        c.setFont('Helvetica', 6.5)
        c.drawString(x_positions[3] + 2*mm, y - 6*mm, desc)

        # Date
        c.setFillColor(colors.HexColor('#4a5568'))
        c.setFont('Helvetica', 7)
        c.drawString(x_positions[4] + 2*mm, y - 6*mm, str(b['date_added'])[:10])

        y -= row_h

    draw_footer(c, 1)
    c.save()
    buffer.seek(0)
    return buffer
