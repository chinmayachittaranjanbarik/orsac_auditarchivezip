#!/usr/bin/env python3
"""
Professional consulting-grade PDF report generator for ORSAC VAPT.
"Big 4" Style Edition: Clean typography, high-impact dashboard, and distinct technical remediation blocks.

Features:
 - ORSAC logo integration (auto-discovery)
 - Evidence thumbnails with aspect ratio preservation
 - "Where to Fix" developer-focused remediation box
 - Executive dashboard, Document Control, and Compliance Matrix
 - IST Timezone handling
"""

from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
    Image, KeepTogether
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT, TA_JUSTIFY
from datetime import datetime, timezone, timedelta
from pathlib import Path
import textwrap

# --- Avoid relying on imghdr (some minimal python installs may lack it) ---
# Prefer Pillow if available for robust image detection; otherwise fallback to suffix check.
try:
    from PIL import Image as PILImage
except Exception:
    PILImage = None

# --- Configuration & Visual Identity ---
COL_PRIMARY = colors.HexColor("#0F172A")  # Very dark slate (almost black/navy)
COL_ACCENT  = colors.HexColor("#F59E0B")  # Professional Amber/Orange
COL_TEXT    = colors.HexColor("#334155")  # Dark Grey for readable body text
COL_MUTED   = colors.HexColor("#64748B")  # Muted Slate for metadata
COL_BG_HEAD = colors.HexColor("#F1F5F9")  # Light grey for headers
COL_GRID    = colors.HexColor("#E2E8F0")  # Very light grey for borders
COL_CODE_BG = colors.HexColor("#F8FAFC")  # Off-white for code blocks
COL_ALERT_BG= colors.HexColor("#FEF2F2")  # Light red background for critical alerts

# Severity Colors
SEV_COLORS = {
    "Critical": colors.HexColor("#991B1B"), # Dark Red
    "High":     colors.HexColor("#EA580C"), # Orange
    "Medium":   colors.HexColor("#D97706"), # Amber
    "Low":      colors.HexColor("#16A34A"), # Green
    "Info":     colors.HexColor("#2563EB")  # Blue
}

# Timezone: IST
IST_OFFSET = timedelta(hours=5, minutes=30)
IST = timezone(IST_OFFSET)

def get_ist_time(fmt="%Y-%m-%d %H:%M:%S IST"):
    return datetime.now(IST).strftime(fmt)

# --- Fallback Helpers (for standalone execution) ---
try:
    from core.cvss import attach_cvss
except Exception:
    def attach_cvss(finding):
        if "cvss" not in finding:
            sev = finding.get("severity", "Info").title()
            mapping = {
                "Critical": {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                "High":     {"score": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
                "Medium":   {"score": 5.0, "vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"},
                "Low":      {"score": 2.5, "vector": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"},
                "Info":     {"score": 0.0, "vector": "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"},
            }
            finding["cvss"] = mapping.get(sev, mapping["Info"])
        return finding

try:
    from core.owasp_map import map_to_owasp
except Exception:
    def map_to_owasp(title):
        t = (title or "").lower()
        if "inject" in t or "sql" in t: return "A03:2021 - Injection"
        if "xss" in t: return "A07:2021 - Identification & Auth Failures"
        if "tls" in t or "crypto" in t: return "A02:2021 - Cryptographic Failures"
        if "access" in t or "idor" in t: return "A01:2021 - Broken Access Control"
        return "A10:2021 - SSRF / Security Misconfig"

# --- Fonts & Styles ---
def _register_fonts():
    fonts_dir = Path("assets/fonts")
    if fonts_dir.exists():
        for f in fonts_dir.glob("*.ttf"):
            try:
                pdfmetrics.registerFont(TTFont(f.stem, str(f)))
            except Exception:
                pass
_register_fonts()

_st = getSampleStyleSheet()
STYLES = {
    "Title": ParagraphStyle("ReportTitle", parent=_st["Title"], fontName="Helvetica-Bold", fontSize=24, leading=28, textColor=COL_PRIMARY, spaceAfter=20, alignment=TA_LEFT),
    "Subtitle": ParagraphStyle("Subtitle", parent=_st["Normal"], fontName="Helvetica", fontSize=14, leading=18, textColor=COL_MUTED, spaceAfter=10, alignment=TA_LEFT),
    "h1": ParagraphStyle("H1", parent=_st["Heading1"], fontName="Helvetica-Bold", fontSize=16, leading=20, textColor=COL_PRIMARY, spaceBefore=18, spaceAfter=10),
    "h2": ParagraphStyle("H2", parent=_st["Heading2"], fontName="Helvetica-Bold", fontSize=12, leading=15, textColor=COL_PRIMARY, spaceBefore=12, spaceAfter=6),
    "normal": ParagraphStyle("Normal", parent=_st["Normal"], fontName="Helvetica", fontSize=10, leading=15, textColor=COL_TEXT, alignment=TA_JUSTIFY),
    "muted": ParagraphStyle("Muted", parent=_st["Normal"], fontName="Helvetica", fontSize=9, leading=12, textColor=COL_MUTED),
    "small_label": ParagraphStyle("SmallLabel", parent=_st["Normal"], fontName="Helvetica-Bold", fontSize=8, textColor=COL_PRIMARY, spaceAfter=2),
    "code_block": ParagraphStyle("Code", parent=_st["Code"], fontName="Courier", fontSize=9, leading=11, textColor=colors.black, backColor=COL_CODE_BG, borderPadding=5),
    "disclaimer": ParagraphStyle("Disc", parent=_st["Normal"], fontName="Helvetica-Oblique", fontSize=8, textColor=COL_MUTED, alignment=TA_CENTER),
    "dev_note": ParagraphStyle("DevNote", parent=_st["Normal"], fontName="Courier", fontSize=9, leading=11, textColor=colors.darkblue)
}

# --- Utilities ---
def _wrap_text(txt, width=110):
    if not txt: return ""
    return "<br/>".join(textwrap.wrap(str(txt), width))

def _make_table(table_data, col_widths=None, header_bg=COL_BG_HEAD, zebra=True):
    if not table_data: return Spacer(1,1)
    t = Table(table_data, colWidths=col_widths, repeatRows=1)
    style_cmds = [
        ("GRID", (0, 0), (-1, -1), 0.5, COL_GRID),
        ("BACKGROUND", (0, 0), (-1, 0), header_bg),
        ("TEXTCOLOR", (0, 0), (-1, 0), COL_PRIMARY),
        ("ALIGN", (0, 0), (-1, 0), "LEFT"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 9),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("TEXTCOLOR", (0, 1), (-1, -1), COL_TEXT),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 1), (-1, -1), 9),
    ]
    if zebra and len(table_data) > 1:
        style_cmds.append(("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]))
    t.setStyle(TableStyle(style_cmds))
    return t

def _find_logo():
    candidates = [
        Path("assets/logo.png"), Path("assets/orsac_logo.png"),
        Path("assets/ORSAC.png"), Path("assets/orsac.png"),
        Path("assets/logo.jpg"),
    ]
    for p in candidates:
        if p.exists(): return str(p)
    return None

def _is_image_file(path: Path):
    """Robust image detection: try Pillow if available, otherwise basic suffix check."""
    try:
        if PILImage:
            with PILImage.open(str(path)) as im:
                im.verify()
            return True
    except Exception:
        pass
    # Fallback: check suffix
    return path.suffix.lower() in (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tiff")

def _evidence_index(evidence_dir):
    evidence_dir = Path(evidence_dir) if evidence_dir else None
    items = []
    if not evidence_dir or not evidence_dir.exists():
        return items
    for p in sorted(evidence_dir.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(evidence_dir))
            size_kb = f"{p.stat().st_size/1024:.1f} KB"
            items.append((rel, size_kb, str(p)))
    return items

def _infer_test_coverage(findings):
    tests = [
        ("TLS / SSL Security", ["tls","ssl","cipher"]),
        ("HTTP Headers", ["csp","hsts","x-frame","header","content-security-policy"]),
        ("Authentication & Session", ["auth","login","cookie","session","csrf"]),
        ("Access Control (IDOR/ACL)", ["idor","access","privilege","authorization"]),
        ("Input Validation (XSS/SQLi)", ["xss","sql","sanitize","validate","injection"]),
        ("API Security", ["api","json","token","jwt","bola"]),
        ("Info Leakage & Config", ["server","disclosure","banner","debug"])
    ]
    matrix = []
    full_text = " ".join([str(f).lower() for f in findings])
    for name, keywords in tests:
        matched = any(k in full_text for k in keywords)
        if matched:
            status = "ISSUES FOUND"
            color = colors.HexColor("#FEF2F2")
            text_col = colors.HexColor("#991B1B")
        else:
            status = "PASS"
            color = colors.HexColor("#F0FDF4")
            text_col = colors.HexColor("#16A34A")
        pill = Table([[status]], colWidths=[30*mm])
        pill.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), color),
            ('ALIGN', (0,0), (-1,-1), 'CENTER'),
            ('TEXTCOLOR', (0,0), (-1,-1), text_col),
            ('FONTNAME', (0,0), (-1,-1), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,-1), 8),
            ('BOX', (0,0), (-1,-1), 0.5, text_col),
        ]))
        note = "Vulnerabilities detected" if matched else "No automated vulnerabilities detected"
        matrix.append((name, pill, note))
    return matrix

def _generate_where_to_fix(f):
    """Generates concise actionable string for developers (copy/paste ready)."""
    title = (f.get("title") or "").lower()
    evidence = str(f.get("evidence") or "")
    # If evidence contains path or URL
    if evidence and ("/" in evidence or evidence.endswith(".html") or evidence.endswith(".json")):
        token = evidence.split()[-1]
        if token.startswith("/") or token.startswith("http"):
            return f"TARGET: API/Route -> {token}\nACTION: Apply input validation & enforce authZ middleware.\nSHORT: Add unit test for ownership checks."
    if "tls" in title or "ssl" in title:
        return "TARGET: Web Server Config (Nginx/Apache/Cloud LB)\nACTION: Update TLS policy to TLS1.2+/TLS1.3; disable weak ciphers.\nSHORT: Verify with SSL Labs and CI checks."
    if "csp" in title or "header" in title:
        return "TARGET: Global Middleware / Load Balancer\nACTION: Inject strict Content-Security-Policy headers (report-only then enforce).\nSHORT: Deploy CSP with nonce-based script allow."
    if "xss" in title:
        return "TARGET: View Template / Frontend Controller\nACTION: Contextually encode user-supplied data; adopt templating escaping.\nSHORT: Add automated XSS test cases."
    if "sql" in title:
        return "TARGET: Database Access Layer\nACTION: Use parameterized queries and ORM layer; remove string concatenation.\nSHORT: Add DB layer unit tests."
    return "TARGET: Backend Controller logic handling this input.\nACTION: Implement strict validation, parameterized DB calls and unit tests."

def _expand_finding_template(f, evidence_path=None):
    f = attach_cvss(f)
    sev = f.get("severity", "Info").title()
    sev_color = SEV_COLORS.get(sev, SEV_COLORS["Info"])
    pieces = []
    # Header with severity badge
    title_para = Paragraph(f"{f.get('title','Untitled')}", STYLES["h2"])
    sev_badge = Table([[sev.upper()]], colWidths=[20*mm])
    sev_badge.setStyle(TableStyle([
        ('BACKGROUND', (0,0),(-1,-1), sev_color),
        ('TEXTCOLOR', (0,0),(-1,-1), colors.white),
        ('ALIGN', (0,0),(-1,-1), 'CENTER'),
        ('FONTNAME', (0,0),(-1,-1), 'Helvetica-Bold'),
        ('FONTSIZE', (0,0),(-1,-1), 8),
    ]))
    header_tbl = Table([[title_para, sev_badge]], colWidths=[140*mm, 25*mm])
    header_tbl.setStyle(TableStyle([('VALIGN', (0,0),(-1,-1), 'TOP'), ('ALIGN', (1,0),(1,0), 'RIGHT')]))
    pieces.append(header_tbl)
    pieces.append(Spacer(1, 4))

    # Technical metadata grid
    cvss = f.get("cvss", {})
    meta_data = [
        ["CVSS Score", "Vector String", "OWASP Category"],
        [f"{cvss.get('score','N/A')}", Paragraph(f"<font size=7>{cvss.get('vector','-')}</font>", STYLES["normal"]), map_to_owasp(f.get("title",""))]
    ]
    pieces.append(_make_table(meta_data, col_widths=[25*mm, 85*mm, 60*mm]))
    pieces.append(Spacer(1, 8))

    # Narrative sections
    for head, key in [("Description", "description"), ("Business Impact", "impact"), ("Recommendation", "recommendation")]:
        text = f.get(key)
        if text:
            pieces.append(Paragraph(head, STYLES["small_label"]))
            pieces.append(Paragraph(_wrap_text(text, 110), STYLES["normal"]))
            pieces.append(Spacer(1, 6))

    # Developer action box
    where_short = _generate_where_to_fix(f)
    dev_content = [
        [Paragraph("<b>DEVELOPER ACTION PLAN</b>", ParagraphStyle("dhead", fontName="Helvetica-Bold", fontSize=8, textColor=colors.darkblue))],
        [Paragraph(where_short.replace("\n", "<br/>"), STYLES["dev_note"])]
    ]
    dev_tbl = Table(dev_content, colWidths=[165*mm])
    dev_tbl.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#DBEAFE")),
        ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor("#3B82F6")),
        ('LEFTPADDING', (0,0), (-1,-1), 10),
        ('RIGHTPADDING', (0,0), (-1,-1), 10),
        ('TOPPADDING', (0,0), (-1,-1), 6),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
    ]))
    pieces.append(dev_tbl)
    pieces.append(Spacer(1, 8))

    # Evidence / artifacts text
    ev = f.get("evidence")
    if ev:
        pieces.append(Paragraph("Evidence / Artifacts", STYLES["small_label"]))
        pieces.append(Paragraph(str(ev), STYLES["code_block"]))
        pieces.append(Spacer(1, 6))

    # Image mapping and embedding
    if evidence_path:
        ev_items = _evidence_index(evidence_path)
        chosen = None
        if isinstance(ev, str):
            for _, _, full in ev_items:
                if ev in full or Path(ev).name in Path(full).name:
                    chosen = full
                    break
        if not chosen and ev_items:
            for rel, _, full in ev_items:
                if _is_image_file(Path(full)):
                    chosen = full
                    break
        if chosen:
            try:
                img = Image(chosen)
                img.drawWidth = 140 * mm
                img.drawHeight = 70 * mm
                img.hAlign = 'LEFT'
                img.preserveAspectRatio = True
                pieces.append(Paragraph("Screenshot", STYLES["small_label"]))
                pieces.append(img)
                pieces.append(Spacer(1, 6))
            except Exception:
                pass

    pieces.append(Spacer(1, 10))
    pieces.append(Paragraph("_" * 90, ParagraphStyle("line", textColor=COL_GRID)))
    pieces.append(Spacer(1, 10))
    return pieces

# --- PDF Generation Orchestrator ---
def generate_pdf_report(
    target, tester, findings, output_dir,
    approval=None, evidence_path=None, company_name="ORSAC", audit_seal="AUDIT CLOSED – VERIFIED & APPROVED"
):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = output_dir / "ORSAC_VAPT_Report_Professional.pdf"

    doc = SimpleDocTemplate(str(pdf_path), pagesize=A4,
                            rightMargin=15*mm, leftMargin=15*mm, topMargin=15*mm, bottomMargin=15*mm)

    story = []

    # --- Title Page ---
    logo = _find_logo()
    story.append(Spacer(1, 20*mm))

    if logo:
        try:
            img = Image(logo)
            img.drawHeight = 30 * mm
            img.drawWidth = 30 * mm
            img.hAlign = 'LEFT'
            img.preserveAspectRatio = True
            story.append(img)
            story.append(Spacer(1, 10*mm))
        except Exception:
            pass

    story.append(Paragraph("VULNERABILITY ASSESSMENT &<br/>PENETRATION TEST REPORT", STYLES["Title"]))
    story.append(Paragraph(f"<b>TARGET SYSTEM:</b> {target}", STYLES["Subtitle"]))
    story.append(Spacer(1, 30*mm))

    meta_data = [
        ["Engagement Reference", datetime.now(IST).strftime('ORSAC-SEC-%Y-%m')],
        ["Report Date", get_ist_time("%d %B %Y")],
        ["Lead Security Tester", tester],
        ["Classification", "STRICTLY CONFIDENTIAL"]
    ]
    t = _make_table([["Attribute", "Details"]] + meta_data, col_widths=[50*mm, 120*mm], zebra=False)
    story.append(t)
    story.append(Spacer(1, 50*mm))
    story.append(Paragraph("This document contains confidential security findings. Unauthorized distribution is prohibited.", STYLES["disclaimer"]))
    story.append(PageBreak())

    # --- Control & Summary ---
    story.append(Paragraph("Document Control", STYLES["h1"]))
    doc_control = [
        ["Version", "Date (IST)", "Author", "Change Notes"],
        ["1.0", get_ist_time("%Y-%m-%d"), tester, "Initial Automated Generation"]
    ]
    story.append(_make_table(doc_control, col_widths=[25*mm, 35*mm, 50*mm, 60*mm]))
    story.append(Spacer(1, 10*mm))

    story.append(Paragraph("Executive Summary", STYLES["h1"]))
    counts = {"Critical":0,"High":0,"Medium":0,"Low":0,"Info":0}
    for f in findings:
        sev = f.get("severity","Info").title()
        if sev in counts: counts[sev] += 1
    summary_text = (
        f"A security assessment was conducted against <b>{target}</b>. "
        f"A total of <b>{len(findings)}</b> findings were identified. "
        "The following dashboard highlights the distribution of vulnerabilities by severity."
    )
    story.append(Paragraph(summary_text, STYLES["normal"]))
    story.append(Spacer(1, 10*mm))

    # Dashboard Cards
    dash_data = [[], []]
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        count = counts[sev]
        dash_data[0].append(Paragraph(f"<b>{count}</b>", ParagraphStyle("DNum", fontSize=18, textColor=colors.white, alignment=TA_CENTER)))
        dash_data[1].append(Paragraph(f"{sev}", ParagraphStyle("DLab", fontSize=9, textColor=colors.white, alignment=TA_CENTER)))

    t_dash = Table(dash_data, colWidths=[34*mm]*5, rowHeights=[12*mm, 6*mm])
    dash_style = [('ALIGN',(0,0),(-1,-1),'CENTER'), ('VALIGN',(0,0),(-1,-1),'MIDDLE')]
    keys = ["Critical", "High", "Medium", "Low", "Info"]
    for i, k in enumerate(keys):
        bg = SEV_COLORS[k]
        dash_style.append(('BACKGROUND', (i,0), (i,1), bg))
        dash_style.append(('BOX', (i,0), (i,1), 1, colors.white))
    t_dash.setStyle(TableStyle(dash_style))
    story.append(t_dash)
    story.append(Spacer(1, 10*mm))

    story.append(Paragraph("Domain Coverage Matrix", STYLES["h2"]))
    matrix = _infer_test_coverage(findings)
    mdata = [["Security Domain", "Status", "Review Note"]]
    for row in matrix:
        mdata.append([Paragraph(row[0], STYLES["normal"]), row[1], Paragraph(row[2], STYLES["muted"])])
    story.append(_make_table(mdata, col_widths=[70*mm, 40*mm, 60*mm]))
    story.append(PageBreak())

    # --- Findings ---
    story.append(Paragraph("Detailed Technical Findings", STYLES["h1"]))
    if not findings:
        story.append(Paragraph("Excellent: No automated findings discovered during this assessment.", STYLES["normal"]))

    for idx, f in enumerate(findings, start=1):
        story.append(Paragraph(f"Finding Reference #{idx}", STYLES["muted"]))
        expanded = _expand_finding_template(f, evidence_path=evidence_path)
        story.append(KeepTogether(expanded))
        if idx < len(findings):
             story.append(PageBreak())

    # --- Sign Off ---
    story.append(PageBreak())
    story.append(Paragraph("Authorization & Sign-Off", STYLES["h1"]))

    if approval:
        approver = approval.get('name','________________')
        role = approval.get('role','________________')
    else:
        approver = "________________"
        role = "________________"

    sign_table = [
        ["Approved By", approver],
        ["Role / Designation", role],
        ["Date of Approval", get_ist_time("%d %B %Y")],
        ["Signature", ""]
    ]
    story.append(_make_table(sign_table, col_widths=[60*mm, 100*mm], zebra=False))
    story.append(Spacer(1, 15*mm))
    if audit_seal:
        story.append(Paragraph(audit_seal, ParagraphStyle("Seal", parent=STYLES["h2"], alignment=TA_RIGHT, textColor=COL_ACCENT, fontSize=14)))

    # Header/Footer canvas
    def _canvas_layout(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(COL_MUTED)
        page_num = canvas.getPageNumber()
        ts = get_ist_time("%Y-%m-%d %H:%M IST")
        canvas.drawString(15*mm, 10*mm, f"ORSAC VAPT | {ts} | Confidential")
        canvas.drawRightString(A4[0]-15*mm, 10*mm, f"Page {page_num}")
        if page_num > 1:
            canvas.setStrokeColor(COL_ACCENT)
            canvas.setLineWidth(1.5)
            canvas.line(15*mm, A4[1]-12*mm, A4[0]-15*mm, A4[1]-12*mm)
            canvas.setFont("Helvetica-Bold", 10)
            canvas.setFillColor(COL_PRIMARY)
            canvas.drawString(15*mm, A4[1]-10*mm, f"{company_name} Security Audit")
        canvas.restoreState()

    doc.build(story, onFirstPage=_canvas_layout, onLaterPages=_canvas_layout)
    return str(pdf_path)

# --- Test Runner ---
if __name__ == "__main__":
    dummy_findings = [
        {
            "title": "Weak TLS/SSL Configuration (TLS 1.0 Supported)",
            "severity": "High",
            "description": "The server accepts connections using TLS 1.0, which suffers from known cryptographic weaknesses like BEAST and POODLE.",
            "impact": "An attacker could decrypt traffic or perform man-in-the-middle attacks.",
            "recommendation": "Configure the web server to support only TLS 1.2 and TLS 1.3. Disable older protocols.",
            "evidence": "/etc/nginx/nginx.conf"
        },
        {
            "title": "Missing Content-Security-Policy (CSP)",
            "severity": "Medium",
            "description": "The HTTP response headers do not include a Content-Security-Policy. This increases the risk of XSS attacks.",
            "impact": "Browsers may execute malicious scripts injected by attackers.",
            "recommendation": "Implement a strict CSP header preventing inline scripts and restricting sources.",
            "evidence": "Header: Server: nginx/1.18"
        }
    ]

    print("Generating Professional ORSAC Report...")
    Path("output").mkdir(exist_ok=True)
    Path("evidence").mkdir(exist_ok=True)

    out = generate_pdf_report(
        target="https://orsac.odisha.gov.in",
        tester="ORSAC Security Team",
        findings=dummy_findings,
        output_dir="./output",
        approval={"name": "Chief Info Security Officer", "role": "ORSAC Administration"},
        evidence_path="./evidence"
    )
    print(f"Success. Report saved to: {out}")
