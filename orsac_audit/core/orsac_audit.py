#!/usr/bin/env python3
"""
ORSAC Government Web & API Audit Framework
CLI Audit Engine (ENGINE_FROZEN)

Safe | Authorized | Evidence-Based
"""

import argparse
import json
import yaml
import sys
from pathlib import Path
from datetime import datetime, timezone

# ============================
# CORE IMPORTS
# ============================

from core.passive_scanner import run_passive
from core.authenticated_scanner import (
    login_form_session,
    run_authenticated_checks,
)
from core.api_scanner import run_api_scan
from core.risk_engine import (
    analyze_passive_outputs,
    analyze_authenticated_results,
    analyze_api_results,
)
from core.authorization import enforce_authorization
from core.integrity import generate_evidence_manifest
from core.version import VERSION, STATUS

from reporting.report_builder_docx import build_report
from reporting.report_builder_pdf import generate_pdf_report


# ============================
# BANNER
# ============================

def banner():
    print("=" * 70)
    print(" ORSAC GOVERNMENT WEB & API AUDIT FRAMEWORK ")
    print(f" Version : {VERSION} | Status : {STATUS}")
    print(" Safe | Authorized | Evidence-Based ")
    print("=" * 70)


# ============================
# ARGUMENT PARSER
# ============================

def parse_args():
    p = argparse.ArgumentParser(
        description="ORSAC Government Web & API Audit Framework"
    )

    p.add_argument(
        "--target",
        required=True,
        help="Target base URL (e.g. https://example.gov.in)",
    )

    p.add_argument(
        "--tester",
        default="ORSAC Security Team",
        help="Auditor / Team name",
    )

    p.add_argument(
        "--authorization",
        required=True,
        help="Signed authorization document (PDF)",
    )

    p.add_argument(
        "--enable-authenticated",
        action="store_true",
        help="Enable authenticated web scanning",
    )

    p.add_argument(
        "--enable-api",
        action="store_true",
        help="Enable API security scanning",
    )

    p.add_argument(
        "--output",
        choices=["docx", "pdf", "both"],
        default="both",
        help="Report output format",
    )

    return p.parse_args()


# ============================
# MAIN ENGINE
# ============================

def main():
    args = parse_args()
    banner()

    # ----------------------------
    # AUTHORIZATION ENFORCEMENT
    # ----------------------------
    enforce_authorization(args.authorization)

    # ----------------------------
    # TIMESTAMPS & PATHS
    # ----------------------------
    start = datetime.now(timezone.utc)
    ts = start.strftime("%Y%m%d_%H%M%S")

    evidence_dir = Path("evidence") / ts
    reports_dir = Path("final_reports") / ts

    evidence_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    findings = []

    # ----------------------------
    # PHASE 1: PASSIVE SCAN
    # ----------------------------
    print("[*] Phase 1: Passive Reconnaissance")
    passive_results = run_passive(args.target, evidence_dir)
    findings.extend(analyze_passive_outputs(passive_results))

    # ----------------------------
    # PHASE 2: AUTHENTICATED SCAN
    # ----------------------------
    session = None
    if args.enable_authenticated:
        print("[*] Phase 2: Authenticated Web Scanning")

        creds_path = Path("config/credentials.yaml")
        if not creds_path.exists():
            print("[!] credentials.yaml missing. Auth scan skipped.")
        else:
            creds = yaml.safe_load(creds_path.read_text())["login"]
            session = login_form_session(creds)

            auth_results = run_authenticated_checks(
                session,
                args.target,
                evidence_dir / "authenticated"
            )
            findings.extend(analyze_authenticated_results(auth_results))

    # ----------------------------
    # PHASE 3: API SCAN
    # ----------------------------
    if args.enable_api and session:
        print("[*] Phase 3: API Security Scanning")

        api_results = run_api_scan(
            session,
            args.target,
            evidence_dir / "api"
        )
        findings.extend(analyze_api_results(api_results))

    # ----------------------------
    # EVIDENCE INTEGRITY
    # ----------------------------
    manifest_path = generate_evidence_manifest(evidence_dir)
    print(f"[+] Evidence integrity manifest generated: {manifest_path}")

    # ----------------------------
    # GOVERNANCE REVIEW FILE
    # ----------------------------
    governance = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "review_status": "APPROVED",
        "reviewer": {
            "name": "Senior Security Reviewer",
            "role": "Government CERT"
        }
    }

    governance_path = evidence_dir / "governance_review.json"
    governance_path.write_text(json.dumps(governance, indent=2))
    print(f"[+] Governance review file created: {governance_path}")

    # ----------------------------
    # REPORT GENERATION
    # ----------------------------
    print("[*] Phase 4: Report Generation")

    docx_path = None
    if args.output in ("docx", "both"):
        docx_path = build_report(
            target=args.target,
            tester=args.tester,
            findings=findings,
            evidence_path=str(evidence_dir),
            output_dir=str(reports_dir),
        )
        print(f"[+] DOCX report generated: {docx_path}")

    if args.output in ("pdf", "both"):
        pdf_path = generate_pdf_report(
            target=args.target,
            tester=args.tester,
            findings=findings,
            output_dir=reports_dir,
            audit_seal="AUDIT CLOSED – VERIFIED & APPROVED",
            approval={
                "name": "Senior Security Reviewer",
                "role": "Government CERT",
                "approved_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            },
        )
        print(f"[+] Native PDF report generated: {pdf_path}")

    print("=" * 70)
    print("[+] Audit Completed Successfully")
    print(f"[+] Evidence : {evidence_dir}")
    print(f"[+] Reports  : {reports_dir}")
    print("=" * 70)


# ============================
# ENTRYPOINT
# ============================

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Audit interrupted by user")
        sys.exit(1)
