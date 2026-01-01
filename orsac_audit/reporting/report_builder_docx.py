#!/usr/bin/env python3
"""
ORSAC Report Builder (DOCX)
NIC / PSU compliant VAPT report format
"""

from docx import Document
from docx.shared import Pt
from datetime import datetime
from pathlib import Path

def build_report(
    target: str,
    tester: str,
    findings: list,
    evidence_path: str,
    output_dir: str
):
    doc = Document()

    # ---------- Styles ----------
    style = doc.styles['Normal']
    style.font.name = 'Calibri'
    style.font.size = Pt(11)

    # ---------- Cover ----------
    doc.add_heading("VULNERABILITY ASSESSMENT & PENETRATION TESTING (VAPT) REPORT", 0)
    doc.add_paragraph("Government of Odisha / NIC / PSU")
    doc.add_paragraph("")
    doc.add_paragraph(f"Target Application : {target}")
    doc.add_paragraph(f"Audit Conducted By : {tester}")
    doc.add_paragraph(f"Audit Date         : {datetime.utcnow().strftime('%d-%m-%Y')}")
    doc.add_page_break()

    # ---------- Confidentiality ----------
    doc.add_heading("CONFIDENTIALITY NOTICE", level=1)
    doc.add_paragraph(
        "This document is confidential and intended solely for the use of the concerned department. "
        "Unauthorized disclosure, duplication, or distribution is prohibited."
    )
    doc.add_page_break()

    # ---------- Executive Summary ----------
    doc.add_heading("1. Executive Summary", level=1)
    doc.add_paragraph(
        "An application-level security audit was conducted to identify potential vulnerabilities "
        "that may impact confidentiality, integrity, or availability of the system."
    )

    # ---------- Methodology ----------
    doc.add_heading("2. Audit Methodology", level=1)
    doc.add_paragraph(
        "The assessment was conducted using a combination of automated tools and manual analysis, "
        "aligned with OWASP, CERT-In, and NIC security guidelines."
    )

    # ---------- Findings ----------
    doc.add_heading("3. Vulnerability Findings", level=1)

    for idx, f in enumerate(findings, 1):
        doc.add_heading(f"{idx}. {f['title']}", level=2)
        doc.add_paragraph(f"Severity      : {f['severity']}")
        doc.add_paragraph(f"Description   : {f['description']}")
        doc.add_paragraph(f"Impact        : {f['impact']}")
        doc.add_paragraph(f"Recommendation: {f['recommendation']}")

    # ---------- Evidence ----------
    doc.add_page_break()
    doc.add_heading("4. Evidence & Tool Outputs", level=1)
    doc.add_paragraph(f"Evidence directory: {evidence_path}")

    # ---------- Conclusion ----------
    doc.add_page_break()
    doc.add_heading("5. Conclusion", level=1)
    doc.add_paragraph(
        "The findings should be reviewed and remediated in accordance with government security policies. "
        "A re-test is recommended after remediation."
    )

    # ---------- Save ----------
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    report_path = Path(output_dir) / "ORSAC_VAPT_Report.docx"
    doc.save(report_path)

    return str(report_path)
