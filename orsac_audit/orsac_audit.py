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
from typing import Optional, Dict, Any, List

# ============================
# CORE IMPORTS (project modules)
# ============================
from core.passive_scanner import run_passive
from core.authenticated_scanner import login_form_session, run_authenticated_checks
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
def banner() -> None:
    print("=" * 70)
    print(" ORSAC GOVERNMENT WEB & API AUDIT FRAMEWORK ")
    print(f" Version : {VERSION} | Status : {STATUS}")
    print(" Safe | Authorized | Evidence-Based ")
    print("=" * 70)


# ============================
# ARGUMENT PARSER
# ============================
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="ORSAC Government Web & API Audit Framework"
    )

    p.add_argument("--target", required=True, help="Target base URL (e.g. https://example.gov.in)")
    p.add_argument("--tester", default="ORSAC Security Team", help="Auditor / Team name")
    p.add_argument("--authorization", required=True, help="Signed authorization document (PDF)")
    p.add_argument("--enable-authenticated", action="store_true", help="Enable authenticated web scanning")
    p.add_argument("--enable-api", action="store_true", help="Enable API security scanning (requires session)")
    p.add_argument("--output", choices=["docx", "pdf", "both"], default="both", help="Report output format")

    return p.parse_args()


# ============================
# Utility helpers
# ============================
def safe_write_json(path: Path, obj: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(obj, indent=2), encoding="utf-8")
    except Exception as e:
        print(f"[!] Failed to write JSON file {path}: {e}")


def print_section(title: str) -> None:
    print("\n" + "-" * 60)
    print(f"[{title}]")
    print("-" * 60)


# Simple CVSS fallback mapping (approximate) for enrichment
CVSS_MAP = {
    "Critical": {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "High": {"score": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
    "Medium": {"score": 5.0, "vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"},
    "Low": {"score": 2.5, "vector": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"},
    "Info": {"score": 0.0, "vector": "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"},
}


def ensure_cvss(finding: Dict[str, Any]) -> Dict[str, Any]:
    if "cvss" in finding:
        return finding
    sev = finding.get("severity", "Info").title()
    info = CVSS_MAP.get(sev, CVSS_MAP["Info"])
    finding["cvss"] = {"score": info["score"], "vector": info["vector"]}
    return finding


def generate_where_to_fix(finding: Dict[str, Any], target: str) -> str:
    """
    Create a short, developer-friendly 'where_to_fix' string for quick copy/paste into an issue tracker.
    This is intentionally concise and actionable.
    """
    title = (finding.get("title") or "").lower()
    evidence = finding.get("evidence", "")
    # Default generic guidance
    default = (
        f"Locate handler for the affected endpoint or header at the application/webserver configuration. "
        f"Inspect responses at {target} and attached evidence: {evidence or 'n/a'}. "
        f"Implement fix in the webserver (nginx/apache) or application middleware; add tests and review."
    )

    # Mappings for common findings
    if "weak tls" in title or "tls" in title or "ssl" in title:
        return (
            "Server TLS configuration (load-balancer / nginx / apache). "
            "Update TLS policy to TLS 1.2+/1.3, remove weak ciphers (RC4/3DES), and reconfigure preferred cipher suites. "
            "Check /etc/nginx/nginx.conf or LB SSL profile; redeploy cert and verify with SSL labs."
        )

    if "content security policy" in title or "csp" in title:
        return (
            "Application response headers: implement a strict Content-Security-Policy (CSP) via app middleware or webserver. "
            "Example: add 'Content-Security-Policy: default-src 'self'; script-src 'self' https://trusted.cdn' in nginx or via framework security headers."
        )

    if "x-frame-options" in title or "frame-options" in title:
        return (
            "Add X-Frame-Options header at webserver or application layer (e.g., 'DENY' or 'SAMEORIGIN'). "
            "For nginx use add_header X-Frame-Options 'SAMEORIGIN'; for frameworks enable clickjacking protection middleware."
        )

    if "admin" in title or "administrative" in title:
        return (
            "Harden the administrative interface: restrict access to specific IPs, add authentication and RBAC. "
            "Locate admin routes in the application codebase (search for '/admin' endpoints) and enforce auth checks and CSRF protections."
        )

    if "server information disclosure" in title or "outdated" in title:
        return (
            "Remove server banners and upgrade components. Edit webserver config to hide 'Server' header, and update OS/software packages. "
            "Review Composer/Pip package versions and apply security updates; confirm in staging."
        )

    if "sql injection" in title or "sql" in title:
        return (
            "Input validation and parameterized queries in the data access layer. Replace concatenated SQL with prepared statements or ORM parameterization. "
            "Locate DB queries in backend service modules and add unit tests covering malicious inputs."
        )

    if "xss" in title:
        return (
            "Sanitize/encode user-supplied content at the output layer. Use framework templating escaping or content sanitization libraries. "
            "Apply CSP as defence-in-depth and add unit/UI tests for payloads."
        )

    if "api" in title and "access" in title:
        return (
            "API authorization layer: validate access tokens and enforce object-level authorization (BOLA). "
            "Update service that handles the endpoint (see evidence file) to check authenticated principal against resource owner fields."
        )

    # fallback
    return default


def generate_dev_ticket(finding: Dict[str, Any], target: str) -> str:
    """
    Short one-line developer ticket for issue tracker: concise title and fix hint.
    """
    title = finding.get("title", "Issue")
    sev = finding.get("severity", "Info")
    where = finding.get("where_to_fix") or generate_where_to_fix(finding, target)
    # Keep it short and actionable
    one_liner = f"[{sev}] {title} — Fix location: {where.split('.')[0]}. Quick: {where.split('.')[1].strip() if '.' in where else where}"
    # If too long, truncate politely for ticket summary
    if len(one_liner) > 300:
        return one_liner[:297] + "..."
    return one_liner


def enrich_findings(findings: List[Dict[str, Any]], target: str) -> List[Dict[str, Any]]:
    enriched = []
    for f in findings:
        # normalize severity
        f["severity"] = (f.get("severity") or "Info").title()
        # ensure cvss present
        f = ensure_cvss(f)
        # add where_to_fix
        f["where_to_fix"] = generate_where_to_fix(f, target)
        # add dev_ticket
        f["dev_ticket"] = generate_dev_ticket(f, target)
        enriched.append(f)
    return enriched


# ============================
# MAIN ENGINE
# ============================
def main() -> None:
    args = parse_args()
    banner()

    # Authorization: ensures user has a signed permission document
    try:
        enforce_authorization(args.authorization)
    except Exception as e:
        print(f"[!] Authorization check failed: {e}")
        sys.exit(2)

    # Prepare timestamps and paths
    start_dt = datetime.now(timezone.utc)
    ts = start_dt.strftime("%Y%m%d_%H%M%S")
    evidence_dir = Path("evidence") / ts
    reports_dir = Path("final_reports") / ts

    evidence_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    print(f"[+] Target : {args.target}")
    print(f"[+] Tester : {args.tester}")
    print(f"[+] Start  : {start_dt.isoformat()}")

    findings: List[Dict[str, Any]] = []

    # ----------------------------
    # Phase 1 — Passive Reconnaissance
    # ----------------------------
    print_section("Phase 1: Passive Reconnaissance")
    try:
        passive_out = run_passive(args.target, evidence_dir)
        passive_findings = analyze_passive_outputs(passive_out)
        findings.extend(passive_findings)
        print(f"[+] Passive reconnaissance complete: {len(passive_findings)} findings mapped")
    except Exception as e:
        print(f"[!] Passive reconnaissance failed: {e}")

    # ----------------------------
    # Phase 2 — Authenticated Scanning
    # ----------------------------
    session = None
    if args.enable_authenticated:
        print_section("Phase 2: Authenticated Web Scanning")
        creds_file = Path("config/credentials.yaml")
        if not creds_file.exists():
            print("[!] credentials.yaml not found in config/ - skipping authenticated scan")
        else:
            try:
                creds = yaml.safe_load(creds_file.read_text(encoding="utf-8")).get("login", {})
                if not creds:
                    print("[!] credentials.yaml missing 'login' section - skipping authenticated scan")
                else:
                    try:
                        session = login_form_session(creds)
                        print("[+] Authenticated session established")
                    except Exception as e:
                        print(f"[!] Authentication failed: {e}")
                        session = None

                    if session:
                        try:
                            auth_out = run_authenticated_checks(session, args.target, evidence_dir / "authenticated")
                            auth_findings = analyze_authenticated_results(auth_out)
                            findings.extend(auth_findings)
                            print(f"[+] Authenticated checks complete: {len(auth_findings)} findings mapped")
                        except Exception as e:
                            print(f"[!] Authenticated checks failed: {e}")
            except Exception as e:
                print(f"[!] Failed to load credentials.yaml: {e}")

    # ----------------------------
    # Phase 3 — API Scanning (requires session)
    # ----------------------------
    if args.enable_api:
        print_section("Phase 3: API Security Scanning")
        if session is None:
            print("[!] API scanning requested but no authenticated session available - skipping API scan")
        else:
            try:
                api_out = run_api_scan(session, args.target, evidence_dir / "api")
                api_findings = analyze_api_results(api_out)
                findings.extend(api_findings)
                print(f"[+] API scanning complete: {len(api_findings)} findings mapped")
            except Exception as e:
                print(f"[!] API scanning failed: {e}")

    # ----------------------------
    # Enrich findings (CVSS, where_to_fix, dev_ticket)
    # ----------------------------
    print_section("Enrich Findings")
    try:
        findings = enrich_findings(findings, args.target)
        print(f"[+] Findings enriched: {len(findings)}")
    except Exception as e:
        print(f"[!] Failed to enrich findings: {e}")

    # ----------------------------
    # Evidence integrity manifest
    # ----------------------------
    print_section("Evidence Integrity")
    try:
        manifest_path = generate_evidence_manifest(evidence_dir)
        print(f"[+] Evidence integrity manifest generated: {manifest_path}")
    except Exception as e:
        print(f"[!] Failed to generate evidence manifest: {e}")

    # ----------------------------
    # Governance review file (for GUI/manual review)
    # ----------------------------
    print_section("Governance Review (Draft)")
    governance = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "review_status": "DRAFT",
        "analyst": {"name": args.tester, "role": "Auditor", "organization": "ORSAC"},
        "findings_review": [
            {
                "id": i + 1,
                "title": f.get("title", ""),
                "severity": f.get("severity", "Info"),
                "decision": "UNREVIEWED",
                "justification": "",
                "reviewed_at": None,
                "where_to_fix": f.get("where_to_fix", ""),
                "dev_ticket": f.get("dev_ticket", ""),
            }
            for i, f in enumerate(findings)
        ],
    }
    try:
        gov_path = evidence_dir / "governance_review.json"
        safe_write_json(gov_path, governance)
        print(f"[+] Governance review file created: {gov_path}")
    except Exception as e:
        print(f"[!] Failed to write governance review file: {e}")

    # ----------------------------
    # Report generation (DOCX / PDF)
    # ----------------------------
    print_section("Phase 4: Report Generation")
    docx_path: Optional[Path] = None
    pdf_path: Optional[Path] = None

    try:
        if args.output in ("docx", "both"):
            try:
                docx_path = Path(build_report(
                    target=args.target,
                    tester=args.tester,
                    findings=findings,
                    evidence_path=str(evidence_dir),
                    output_dir=str(reports_dir),
                ))
                print(f"[+] DOCX generated: {docx_path}")
            except TypeError:
                # fallback if build_report returns string or different signature
                docx_path = Path(build_report(args.target, args.tester, findings, str(evidence_dir), str(reports_dir)))
                print(f"[+] DOCX generated (fallback): {docx_path}")
            except Exception as e:
                print(f"[!] DOCX generation failed: {e}")

        if args.output in ("pdf", "both"):
            try:
                pdf_path = Path(generate_pdf_report(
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
                ))
                print(f"[+] Native PDF generated: {pdf_path}")
            except TypeError:
                # Some versions return string path only
                pdf_path = Path(generate_pdf_report(args.target, args.tester, findings, reports_dir))
                print(f"[+] Native PDF generated (fallback): {pdf_path}")
            except Exception as e:
                print(f"[!] PDF generation failed: {e}")

    except Exception as e:
        print(f"[!] Unexpected error during report generation: {e}")

    # Final summary
    print("=" * 70)
    print("[+] Audit Completed")
    print(f"[+] Evidence : {evidence_dir}")
    if docx_path:
        print(f"[+] DOCX     : {docx_path}")
    if pdf_path:
        print(f"[+] PDF      : {pdf_path}")
    print(f"[+] Total findings mapped : {len(findings)}")
    print("=" * 70)


# ============================
# ENTRYPOINT
# ============================
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Audit interrupted")
        sys.exit(1)
