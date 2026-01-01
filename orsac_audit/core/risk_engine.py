#!/usr/bin/env python3
"""
ORSAC Risk Engine (Consulting-Grade + Screenshot Capture)

Converts raw scanner output into audit-ready findings enriched with:
- CVSS scoring (via core.cvss)
- OWASP Top-10 mapping (via core.owasp_map)
- Precise, developer-ready remediation location ("where_to_fix")
- Automatic screenshot capture (Playwright -> Selenium -> fallback)

Usage:
    from core.risk_engine import analyze_passive_outputs, analyze_authenticated_results, analyze_api_results

Each analyze_* function accepts:
    - primary input (outputs/results)
    - optional target (str) — used for screenshot capture
    - optional evidence_dir (Path or str) — where screenshots/evidence are stored
"""
from typing import Dict, Any, List, Optional
from pathlib import Path
import re
import time
import os
import json

# Attach CVSS and OWASP helpers (assumed present)
from core.cvss import attach_cvss
from core.owasp_map import map_to_owasp

# ----- optional browser libs (import lazily) -----
_PLAYWRIGHT_AVAILABLE = False
_SELENIUM_AVAILABLE = False
try:
    # Playwright optional import will be attempted at runtime inside helper to avoid import-time crash
    import importlib
    importlib.import_module("playwright.sync_api")
    _PLAYWRIGHT_AVAILABLE = True
except Exception:
    _PLAYWRIGHT_AVAILABLE = False

try:
    import importlib
    importlib.import_module("selenium")
    _SELENIUM_AVAILABLE = True
except Exception:
    _SELENIUM_AVAILABLE = False

# -------------------------
# Helpers
# -------------------------
def _safe_filename(s: str) -> str:
    """Return filesystem-safe filename fragment."""
    s = s or "screenshot"
    s = s.strip().lower()
    s = re.sub(r"[^a-z0-9_\-\.]", "_", s)
    s = re.sub(r"_+", "_", s)
    return s[:120]

def _ensure_dir(p: Path) -> None:
    p.mkdir(parents=True, exist_ok=True)

def _try_playwright_screenshot(url: str, outpath: Path, timeout_ms: int = 15000) -> Optional[str]:
    """Capture screenshot using Playwright (sync API). Returns path str or None."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception:
        return None

    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            page = browser.new_page()
            page.set_default_navigation_timeout(timeout_ms)
            page.goto(url, wait_until="networkidle")
            # try full page screenshot
            page.screenshot(path=str(outpath), full_page=True)
            browser.close()
            return str(outpath)
    except Exception:
        try:
            # Try smaller sequence
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                page = browser.new_page()
                page.goto(url, timeout=timeout_ms)
                page.screenshot(path=str(outpath))
                browser.close()
                return str(outpath)
        except Exception:
            return None

def _try_selenium_screenshot(url: str, outpath: Path, timeout_s: int = 10) -> Optional[str]:
    """Capture screenshot using Selenium webdriver (Chrome) if available. Returns path or None."""
    try:
        from selenium import webdriver  # type: ignore
        from selenium.webdriver.chrome.options import Options  # type: ignore
    except Exception:
        return None

    try:
        opts = Options()
        # Use headless new if supported; fallbacks tolerated.
        try:
            opts.add_argument("--headless=new")
        except Exception:
            opts.add_argument("--headless")
        opts.add_argument("--no-sandbox")
        opts.add_argument("--disable-dev-shm-usage")
        opts.add_argument("--window-size=1366,900")
        driver = webdriver.Chrome(options=opts)  # requires chromedriver in PATH
        driver.set_page_load_timeout(timeout_s)
        driver.get(url)
        # slight delay to allow JS to settle
        time.sleep(1.0)
        success = driver.save_screenshot(str(outpath))
        driver.quit()
        if success:
            return str(outpath)
        return None
    except Exception:
        try:
            # Try Firefox as fallback
            from selenium.webdriver.firefox.options import Options as FFOpts  # type: ignore
            opts = FFOpts()
            opts.headless = True
            from selenium import webdriver as wd  # type: ignore
            driver = wd.Firefox(options=opts)
            driver.set_page_load_timeout(timeout_s)
            driver.get(url)
            time.sleep(1.0)
            ok = driver.save_screenshot(str(outpath))
            driver.quit()
            if ok:
                return str(outpath)
        except Exception:
            return None
    return None

def _save_html_fallback(url: str, outpath: Path, session_like=None) -> Optional[str]:
    """
    If browsers are not available, try saving HTML via requests or provided session.
    This is not a screenshot but provides context and an artifact.
    """
    try:
        import requests  # type: ignore
    except Exception:
        return None

    try:
        if session_like:
            r = session_like.get(url, timeout=10, verify=False)
            content = r.text
        else:
            r = requests.get(url, timeout=10, verify=False)
            content = r.text
        outpath.write_text(content, encoding="utf-8")
        return str(outpath)
    except Exception:
        return None

def capture_screenshot_for_finding(
    target_url: Optional[str],
    evidence_dir: Path,
    name_hint: str = "finding",
    session_like=None,
) -> Optional[str]:
    """
    Attempt to capture a screenshot (or HTML fallback) for the given target_url.
    Returns path string or None.
    - evidence_dir: base directory where "screenshots" will be stored.
    - name_hint: short label for file.
    - session_like: optional requests.Session object; used for HTML fallback if available.
    """
    if not target_url:
        return None

    screenshots_dir = Path(evidence_dir) / "screenshots"
    _ensure_dir(screenshots_dir)

    safe = _safe_filename(name_hint)
    ts = int(time.time())
    png_path = screenshots_dir / f"{safe}_{ts}.png"
    html_path = screenshots_dir / f"{safe}_{ts}.html"

    # Try Playwright first
    try:
        path = _try_playwright_screenshot(target_url, png_path)
        if path:
            return path
    except Exception:
        pass

    # Try Selenium
    try:
        path = _try_selenium_screenshot(target_url, png_path)
        if path:
            return path
    except Exception:
        pass

    # HTML fallback via requests
    try:
        path = _save_html_fallback(target_url, html_path, session_like=session_like)
        if path:
            return path
    except Exception:
        pass

    return None

# -------------------------
# Internal enrichment helper
# -------------------------
def _enrich_with_fix_meta(finding: Dict[str, Any], meta: Dict[str, Any], target: Optional[str] = None, evidence_dir: Optional[Path] = None, session_like=None) -> Dict[str, Any]:
    """
    Attach CVSS, OWASP mapping, consulting-grade fix metadata, and attempt screenshot capture.
    - finding: base dict with title, severity, description, recommendation
    - meta: dict containing component/location/owner/type/action/steps
    - target: optional URL to capture (root) for context
    - evidence_dir: where to write screenshots (Path or str). If None, defaults to ./evidence
    - session_like: optional requests.Session to use for HTML fallback
    """
    evidence_dir = Path(evidence_dir) if evidence_dir else Path("evidence")
    # Attach CVSS if missing (uses core.cvss.attach_cvss)
    finding = attach_cvss(finding)

    # OWASP mapping
    finding["owasp"] = map_to_owasp(finding.get("title", ""))

    # Fix metadata
    finding["affected_component"] = meta.get("component", "Application")
    finding["affected_location"] = meta.get("location", "Refer evidence")
    finding["fix_owner"] = meta.get("owner", "Engineering")
    finding["fix_type"] = meta.get("type", "Configuration / Code")
    finding["remediation_steps"] = meta.get("steps", []) or []

    # Short copy/paste 'where_to_fix' for ticket creation
    finding["where_to_fix"] = (
        f"{finding['affected_component']} → "
        f"{finding['affected_location']} → "
        f"{meta.get('action','Apply security hardening')} → "
        f"Owner: {finding['fix_owner']}"
    )

    # Add simple dev_ticket one-liner
    summary_title = finding.get("title", "Issue")
    sev = finding.get("severity", "Info")
    dev_one_liner = f"[{sev}] {summary_title} — {finding['where_to_fix']}"
    # truncate for a ticket summary but keep essence
    if len(dev_one_liner) > 300:
        dev_one_liner = dev_one_liner[:297] + "..."
    finding["dev_ticket"] = dev_one_liner

    # Attempt screenshot (best-effort)
    screenshot = None
    try:
        # prefer the meta hint if present (meta may contain 'screenshot_url' or 'screenshot_hint')
        screenshot_target = None
        if meta.get("screenshot_url"):
            screenshot_target = meta.get("screenshot_url")
        elif meta.get("screenshot_hint"):
            screenshot_target = str(meta.get("screenshot_hint"))
        elif target:
            screenshot_target = target

        if screenshot_target:
            screenshot = capture_screenshot_for_finding(screenshot_target, evidence_dir, name_hint=summary_title, session_like=session_like)
    except Exception:
        screenshot = None

    finding["screenshot"] = screenshot  # path or None

    return finding

# ==========================================================
# PASSIVE SCAN ANALYSIS
# ==========================================================
def analyze_passive_outputs(outputs: Dict[str, str], target: Optional[str] = None, evidence_dir: Optional[Path] = None, session_like=None) -> List[Dict[str, Any]]:
    """
    Analyze passive scanner outputs and return enriched findings list.
    - outputs: dict of passive tool outputs (e.g., {'ssl': '...', 'nmap': '...', 'dirs': '...'})
    - target: optional URL used to capture screenshots (e.g., "http://example.com")
    - evidence_dir: base dir to save artifacts/screenshots (defaults to ./evidence)
    - session_like: optional requests.Session for HTML fallback when browsers missing
    """
    evidence_dir = Path(evidence_dir) if evidence_dir else Path("evidence")
    findings: List[Dict[str, Any]] = []

    ssl_out = (outputs.get("ssl") or "").lower()
    if any(x in ssl_out for x in ("sslv3", "tlsv1.0", "tls 1.0", "rc4")):
        findings.append(_enrich_with_fix_meta({
            "title": "Weak TLS / SSL Configuration",
            "severity": "High",
            "description": "Deprecated TLS/SSL protocols or weak cipher suites detected.",
            "impact": "Encrypted traffic may be downgraded or intercepted.",
            "recommendation": "Allow only TLS 1.2+ with modern cipher suites."
        }, {
            "component": "Web Server / Load Balancer",
            "location": "/etc/nginx/nginx.conf OR Apache SSL config OR Cloud LB TLS policy",
            "owner": "DevOps / Infrastructure",
            "type": "Configuration",
            "action": "Disable TLS 1.0/1.1 and weak ciphers",
            "steps": [
                "Remove SSLv3, TLSv1.0, TLSv1.1 from server configuration",
                "Enable TLS 1.2 and TLS 1.3 only",
                "Apply Mozilla Intermediate/Modern TLS policy",
                "Restart services and validate via SSL Labs"
            ],
            "screenshot_hint": target
        }, target=target, evidence_dir=evidence_dir, session_like=session_like))

    nmap_out = (outputs.get("nmap") or "").lower()
    # Check for CSP absence via simple heuristic in banner/text
    if "content-security-policy" not in nmap_out:
        findings.append(_enrich_with_fix_meta({
            "title": "Missing Content Security Policy (CSP)",
            "severity": "Medium",
            "description": "CSP header is not implemented.",
            "impact": "Higher risk of XSS and data injection attacks.",
            "recommendation": "Implement restrictive CSP headers."
        }, {
            "component": "Web Application",
            "location": "HTTP response headers (Nginx/Apache or app middleware)",
            "owner": "Backend / Frontend",
            "type": "Security Header",
            "action": "Add Content-Security-Policy header",
            "steps": [
                "Define allowed script, style, image sources",
                "Avoid unsafe-inline and unsafe-eval",
                "Deploy CSP in report-only mode before enforcement"
            ],
            "screenshot_hint": target
        }, target=target, evidence_dir=evidence_dir, session_like=session_like))

    # Directory enumeration output (e.g., from dirscan) if present
    dir_out = (outputs.get("dirs") or "").lower()
    if "/admin" in dir_out and "200" in dir_out:
        findings.append(_enrich_with_fix_meta({
            "title": "Potentially Exposed Administrative Interface",
            "severity": "High",
            "description": "Administrative endpoint is accessible without authentication.",
            "impact": "Unauthorized users may attempt to access administrative functionality.",
            "recommendation": "Restrict admin endpoints using authentication and IP-based controls."
        }, {
            "component": "Web Application / Admin UI",
            "location": "/admin or similar administrative endpoints",
            "owner": "Application Owners / DevOps",
            "type": "Access Control",
            "action": "Enforce authentication and restrict access",
            "steps": [
                "Require authentication for /admin and related endpoints",
                "Restrict to trusted IP ranges where possible",
                "Add multi-factor or admin-only network access"
            ],
            "screenshot_hint": f"{target.rstrip('/')}/admin" if target else None
        }, target=target, evidence_dir=evidence_dir, session_like=session_like))

    nikto_out = (outputs.get("nikto") or "").lower()
    if "server leaks" in nikto_out or "outdated" in nikto_out or "server:" in nikto_out:
        findings.append(_enrich_with_fix_meta({
            "title": "Server Information Disclosure / Outdated Components",
            "severity": "Medium",
            "description": "Server version or outdated components detected.",
            "impact": "Attackers may exploit known vulnerabilities.",
            "recommendation": "Hide server banners and update all server components."
        }, {
            "component": "Web Server / Application Stack",
            "location": "Server banners / package versions",
            "owner": "DevOps / Platform",
            "type": "Configuration / Patch",
            "action": "Hide server banners and upgrade software",
            "steps": [
                "Remove 'Server' and 'X-Powered-By' headers",
                "Perform package upgrades for OS and app runtimes",
                "Re-scan after patching"
            ],
            "screenshot_hint": target
        }, target=target, evidence_dir=evidence_dir, session_like=session_like))

    # Default informational finding if no high-risk passive findings
    if not findings:
        findings.append(_enrich_with_fix_meta({
            "title": "No High-Risk Issues Detected (Passive Scan)",
            "severity": "Info",
            "description": "No critical vulnerabilities detected via passive methods.",
            "impact": "Does not guarantee full security coverage.",
            "recommendation": "Proceed with authenticated and business logic testing."
        }, {
            "component": "Overall Application",
            "location": "N/A",
            "owner": "Security Team",
            "type": "Assessment",
            "action": "Enable deeper testing phases",
            "steps": [
                "Run authenticated scans",
                "Perform manual security review"
            ],
            "screenshot_hint": target
        }, target=target, evidence_dir=evidence_dir, session_like=session_like))

    return findings

# ==========================================================
# AUTHENTICATED SCAN ANALYSIS
# ==========================================================
def analyze_authenticated_results(results: Dict[str, Any], target: Optional[str] = None, evidence_dir: Optional[Path] = None, session_like=None) -> List[Dict[str, Any]]:
    """
    Analyze authenticated scan results (dict keyed by url -> info) and return findings list.
    """
    evidence_dir = Path(evidence_dir) if evidence_dir else Path("evidence")
    findings: List[Dict[str, Any]] = []

    for url, info in (results or {}).items():
        if not isinstance(info, dict):
            continue
        status = info.get("status")
        if status == 200:
            findings.append(_enrich_with_fix_meta({
                "title": "Authenticated Endpoint Accessible",
                "severity": "Info",
                "description": f"{url} is accessible post-authentication.",
                "impact": "Endpoint must be validated for role-based access.",
                "recommendation": "Verify RBAC and data exposure."
            }, {
                "component": "Authenticated Application Endpoint",
                "location": f"URL: {url}",
                "owner": "Backend Team",
                "type": "Authorization",
                "action": "Validate RBAC and response data",
                "steps": [
                    "Check role-based authorization",
                    "Ensure sensitive fields are masked"
                ],
                "screenshot_hint": url
            }, target=url or target, evidence_dir=evidence_dir, session_like=session_like))

        elif status in (401, 403):
            findings.append(_enrich_with_fix_meta({
                "title": "Endpoint Access Controls Observed",
                "severity": "Info",
                "description": f"{url} correctly enforces authentication/authorization ({status}).",
                "impact": "Access control is present.",
                "recommendation": "Continue to review RBAC."
            }, {
                "component": "Authenticated Endpoint",
                "location": f"URL: {url}",
                "owner": "Backend Team",
                "type": "Authorization",
                "action": "Maintain current access control",
                "steps": ["Document access control policy"],
                "screenshot_hint": url
            }, target=url or target, evidence_dir=evidence_dir, session_like=session_like))

    if not findings:
        findings.append(_enrich_with_fix_meta({
            "title": "Authenticated Scan Completed",
            "severity": "Info",
            "description": "No automated authenticated issues detected.",
            "impact": "Manual logic flaws may still exist.",
            "recommendation": "Perform manual role abuse testing."
        }, {
            "component": "Authenticated Area",
            "location": "All secured endpoints",
            "owner": "Security / QA",
            "type": "Assessment",
            "action": "Manual business logic testing",
            "steps": [
                "Test privilege escalation",
                "Test workflow abuse"
            ],
            "screenshot_hint": target
        }, target=target, evidence_dir=evidence_dir, session_like=session_like))

    return findings

# ==========================================================
# API SCAN ANALYSIS
# ==========================================================
def analyze_api_results(api_results: Dict[str, Any], target: Optional[str] = None, evidence_dir: Optional[Path] = None, session_like=None) -> List[Dict[str, Any]]:
    """
    Analyze API scan results and return enriched findings.
    - api_results: dict keyed by endpoint -> info (status, body, etc.)
    - target: optional base URL to use for screenshot hint
    - evidence_dir: path to save screenshots
    """
    evidence_dir = Path(evidence_dir) if evidence_dir else Path("evidence")
    findings: List[Dict[str, Any]] = []

    for url, info in (api_results or {}).items():
        if not isinstance(info, dict):
            continue
        status = info.get("status")
        if status == 200:
            findings.append(_enrich_with_fix_meta({
                "title": "API Endpoint Accessible",
                "severity": "Info",
                "description": f"API {url} returned data successfully.",
                "impact": "Potential Broken Object Level Authorization (BOLA).",
                "recommendation": "Validate object-level authorization."
            }, {
                "component": "API Backend",
                "location": f"Endpoint: {url}",
                "owner": "API Engineering",
                "type": "Authorization",
                "action": "Enforce object-level access control",
                "steps": [
                    "Bind object IDs to user context",
                    "Implement ownership checks"
                ],
                "screenshot_hint": url
            }, target=url or target, evidence_dir=evidence_dir, session_like=session_like))

        elif status in (401, 403):
            findings.append(_enrich_with_fix_meta({
                "title": "API Endpoint Access Controlled",
                "severity": "Info",
                "description": f"API {url} enforces access control (status {status}).",
                "impact": "Authorization in place.",
                "recommendation": "Continue enforcing authorization checks."
            }, {
                "component": "API Backend",
                "location": f"Endpoint: {url}",
                "owner": "API Engineering",
                "type": "Authorization",
                "action": "Document and maintain access control",
                "steps": ["Review token validation and scope"],
                "screenshot_hint": url
            }, target=url or target, evidence_dir=evidence_dir, session_like=session_like))

    if not findings:
        findings.append(_enrich_with_fix_meta({
            "title": "API Scan Completed",
            "severity": "Info",
            "description": "No automated API vulnerabilities detected.",
            "impact": "Deeper manual testing recommended.",
            "recommendation": "Perform BOLA and rate-limit testing."
        }, {
            "component": "API Layer",
            "location": "All API endpoints",
            "owner": "API / Security",
            "type": "Assessment",
            "action": "Manual API abuse testing",
            "steps": [
                "Test ID enumeration",
                "Test rate limits"
            ],
            "screenshot_hint": target
        }, target=target, evidence_dir=evidence_dir, session_like=session_like))

    return findings
