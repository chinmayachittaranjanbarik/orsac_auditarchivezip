#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(pwd)"
echo "[+] Creating extended VAPT modules in $ROOT_DIR"

mkdir -p core reporting gui scripts tools config helpers

# Requirements file
cat > scripts/requirements_extend.txt <<'REQ'
requests
pyyaml
python-docx
reportlab
PyPDF2
beautifulsoup4
lxml
xsstrike
wfuzz
selenium
playwright
pillow
cryptography
REQ

# config file (vapt toggles)
cat > config/vapt_config.yaml <<'YML'
# ORSAC VAPT configuration - safe defaults
modules:
  auth_tests: true
  authorization_tests: true
  session_tests: true
  input_tests: true
  file_tests: true
  business_tests: true
  api_auth_tests: true
  external_wrappers: true
limits:
  brute_force_max_attempts: 5
  brute_force_delay: 1.0
  sqlmap_timeout: 300
  request_timeout: 15
evidence:
  save_requests: true
  save_responses: true
YML

# CORE: cvss.py
cat > core/cvss.py <<'PY'
"""CVSS helper (approximate). Returns base score and vector for a given severity/characteristics."""
from typing import Dict, Any

# Simple mapping (approximate). For full accuracy integrate a CVSS v3 library.
MAP = {
    "Critical": {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "High": {"score": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
    "Medium": {"score": 5.0, "vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"},
    "Low": {"score": 2.5, "vector": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"},
    "Info": {"score": 0.0, "vector": "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"},
}

def attach_cvss(finding: Dict[str,Any]) -> Dict[str,Any]:
    if "cvss" in finding:
        return finding
    sev = finding.get("severity", "Info").title()
    info = MAP.get(sev, MAP["Info"])
    finding["cvss"] = {"score": info["score"], "vector": info["vector"]}
    return finding
PY

# CORE: owasp_map.py
cat > core/owasp_map.py <<'PY'
"""OWASP Top-10 mapping helper (2021 baseline)."""
MAP = {
    "injection": "A03:2021 - Injection",
    "sql": "A03:2021 - Injection",
    "xss": "A07:2021 - Identification and Authorization Failures (XSS historically A7)",
    "csrf": "A05:2021 - Security Misconfiguration",
    "access control": "A01:2021 - Broken Access Control",
    "id_or": "A01:2021 - Broken Access Control",
    "weak tls": "A02:2021 - Cryptographic Failures",
    "csp": "A06:2021 - Security Misconfiguration",
    "sensitive": "A02:2021 - Cryptographic Failures",
}
def map_to_owasp(title: str) -> str:
    t = title.lower()
    for k,v in MAP.items():
        if k in t:
            return v
    return "A10:2021 - Server-Side Request Forgery / Other"
PY

# CORE: external_tool_wrappers.py (safe wrappers)
cat > core/external_tool_wrappers.py <<'PY'
"""Wrappers for external tools. Non-fatal if tool not installed."""
import shutil, subprocess, os
from pathlib import Path

def run_nmap(target, outpath:Path):
    if not shutil.which("nmap"):
        return {"error":"nmap not installed"}
    cmd = ["nmap","-sV","-oN",str(outpath), target]
    subprocess.run(cmd, timeout=180)

def run_nikto(target, outpath:Path):
    if not shutil.which("nikto"):
        return {"error":"nikto not installed"}
    cmd = ["nikto","-host",target,"-output",str(outpath)]
    subprocess.run(cmd, timeout=300)

def run_sqlmap(url, param=None, outpath:Path=None, extra=None):
    if not shutil.which("sqlmap"):
        return {"error":"sqlmap not installed"}
    cmd = ["sqlmap","-u",url,"--batch","--level=1","--risk=1"]
    if param:
        cmd += ["-p",param]
    if outpath:
        cmd += ["--output-dir",str(outpath)]
    if extra:
        cmd += extra
    subprocess.run(cmd, timeout=600)
PY

# CORE: auth_tests.py
cat > core/auth_tests.py <<'PY'
"""Authentication helpers (safe)."""
import requests, time
from typing import Tuple, Optional
from bs4 import BeautifulSoup

def fetch_login_csrf(session, login_url, candidate_names=None):
    r = session.get(login_url, timeout=10, verify=False)
    soup = BeautifulSoup(r.text, "lxml")
    candidate_names = candidate_names or ["csrf_token","_csrf","csrfmiddlewaretoken","token"]
    data = {}
    for n in candidate_names:
        el = soup.find("input", {"name": n})
        if el and el.get("value"):
            data[n] = el.get("value")
    return data

def login_form_session(creds: dict, verify=False):
    """
    Basic login helper. Expects creds dict with login_url, username_field, password_field, username, password, success_indicator
    Returns authenticated requests.Session or raises RuntimeError.
    """
    s = requests.Session()
    s.verify = verify
    login_url = creds.get("login_url")
    payload = {creds.get("username_field"): creds.get("username"), creds.get("password_field"): creds.get("password")}
    # try to fill csrf if present
    csrf = fetch_login_csrf(s, login_url)
    payload.update(csrf)
    r = s.post(login_url, data=payload, timeout=15, allow_redirects=True, verify=verify)
    text = r.text.lower()
    success_indicator = creds.get("success_indicator","logout").lower()
    if success_indicator in text or r.status_code in (200,302):
        return s
    raise RuntimeError("Login failed (success indicator not found)")

def safe_bruteforce(login_url, username_field, password_field, username, passwords, max_attempts=5, delay=1.0):
    s = requests.Session()
    attempt = 0
    for p in passwords:
        attempt += 1
        if attempt > max_attempts:
            break
        data = {username_field: username, password_field: p}
        try:
            r = s.post(login_url, data=data, timeout=10, allow_redirects=True)
            txt = r.text.lower()
            if "logout" in txt or "dashboard" in txt or r.status_code in (302,200) and len(r.history)>0:
                return True, p
        except Exception:
            pass
        time.sleep(delay)
    return False, None
PY

# CORE: authorization_tests.py
cat > core/authorization_tests.py <<'PY'
"""Authorization checks: IDOR / simple RBAC probes"""
import requests, time
from pathlib import Path
from typing import List, Dict, Any

DEFAULT_WORDS = ["1","2","3","admin","test","000","../../etc/passwd"]

def idor_probe(session, base_url, endpoints:List[str], param_keys:List[str], evidence_dir:Path, words=None):
    words = words or DEFAULT_WORDS
    findings=[]
    evidence_dir.mkdir(parents=True, exist_ok=True)
    for ep in endpoints:
        url = base_url.rstrip("/") + ep
        for pk in param_keys:
            try:
                r0 = session.get(url, params={pk:"1"}, timeout=10, verify=False)
                base_status, base_len = r0.status_code, len(r0.text)
            except Exception:
                continue
            for w in words:
                try:
                    r = session.get(url, params={pk:w}, timeout=10, verify=False)
                    if r.status_code != base_status or abs(len(r.text)-base_len)>50:
                        fn = evidence_dir / f"idor_{pk}_{w}.html"
                        fn.write_text(r.text,encoding="utf-8")
                        findings.append({"title":f"Potential IDOR on {url} param {pk}", "severity":"High", "description":f"Param {pk} with value {w} changed status/length", "evidence":str(fn)})
                        break
                except Exception:
                    continue
                time.sleep(0.2)
    return findings
PY

# CORE: session_tests.py
cat > core/session_tests.py <<'PY'
"""Session and cookie flag checks."""
from http.cookies import SimpleCookie

def parse_set_cookie(header_value):
    if not header_value:
        return {}
    c = SimpleCookie()
    c.load(header_value)
    out={}
    for k in c:
        m = c[k]
        out[k] = {"httponly": bool(m.get("httponly")), "secure": bool(m.get("secure")), "samesite": m.get("samesite")}
    return out

def check_cookie_flags_from_response(resp):
    return parse_set_cookie(resp.headers.get("set-cookie"))
PY

# CORE: input_tests.py
cat > core/input_tests.py <<'PY'
"""Input validation tests (SQLi / XSS wrappers). Non-destructive defaults."""
import shutil, subprocess
from pathlib import Path

def run_sqlmap_safe(url, param=None, outdir:Path=None, timeout=300):
    if not shutil.which("sqlmap"):
        return [{"title":"sqlmap not found","severity":"Info","description":"Install sqlmap if deeper SQLi testing is desired."}]
    cmd=["sqlmap","-u",url,"--batch","--level=1","--risk=1","--threads=1"]
    if param:
        cmd+=["-p",param]
    if outdir:
        cmd+=["--output-dir",str(outdir)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    out = proc.stdout+proc.stderr
    if "is vulnerable" in out.lower():
        return [{"title":"SQL Injection (automated)", "severity":"High", "description":"sqlmap output suggests possible SQLi", "evidence":str(outdir)}]
    return [{"title":"SQL Scan Completed","severity":"Info","description":"No obvious SQLi reported by sqlmap (safe mode)"}]

def xss_reflected_probe(session, url, params, evidence_dir):
    payloads=['"><script>alert(1)</script>','<svg/onload=alert(1)>']
    findings=[]
    for p in params:
        for pl in payloads:
            r = session.get(url, params={p:pl}, timeout=10, verify=False)
            if pl in r.text:
                fn = evidence_dir / f"xss_{p}.html"
                fn.write_text(r.text,encoding="utf-8")
                findings.append({"title":"Reflected XSS", "severity":"High", "description":f"Payload reflected in {p}", "evidence":str(fn)})
                break
    return findings
PY

# CORE: file_tests.py
cat > core/file_tests.py <<'PY'
"""File upload and path traversal (non-destructive)."""
import requests
from pathlib import Path

def test_upload_endpoints(session, base_url, upload_paths, evidence_dir):
    findings=[]
    for up in upload_paths:
        url = base_url.rstrip("/") + up
        files={"file":("test.txt",b"TEST")}
        try:
            r = session.post(url, files=files, timeout=10, verify=False)
            if r.status_code in (200,201) and ("uploaded" in r.text.lower() or "success" in r.text.lower()):
                fn = evidence_dir / f"upload_{up.strip('/').replace('/','_')}.html"
                fn.write_text(r.text,encoding="utf-8")
                findings.append({"title":"Upload accepted", "severity":"Medium", "description":f"Upload accepted at {url}", "evidence":str(fn)})
        except Exception:
            continue
    return findings
PY

# CORE: business_tests.py
cat > core/business_tests.py <<'PY'
"""Business logic templates (non-destructive by default)."""
import time
def duplicate_submission(session, url, payload, evidence_dir):
    findings=[]
    r1 = session.post(url, data=payload, timeout=10, verify=False)
    time.sleep(1)
    r2 = session.post(url, data=payload, timeout=10, verify=False)
    if r1.status_code==r2.status_code and r1.text==r2.text:
        findings.append({"title":"Duplicate submission identical","severity":"Info","description":"Duplicate submissions returned identical responses; further manual checks advised."})
    return findings
PY

# CORE: api_auth_tests.py
cat > core/api_auth_tests.py <<'PY'
"""API auth and BOLA helpers."""
from pathlib import Path
def bola_probe(session, base_url, endpoints, ids, evidence_dir):
    findings=[]
    for ep in endpoints:
        for i in ids:
            url = base_url.rstrip("/") + ep.format(id=i)
            try:
                r = session.get(url, timeout=10, verify=False)
                fn = evidence_dir / f"api_{i}.json"
                fn.write_text(r.text,encoding="utf-8")
                if r.status_code==200 and len(r.text)>200:
                    findings.append({"title":"Possible API data exposure", "severity":"Medium", "description":f"API {url} returned data for id {i}", "evidence":str(fn)})
            except Exception:
                continue
    return findings
PY

# CORE: poc_capture.py
cat > core/poc_capture.py <<'PY'
"""PoC capture utility: save request & response pairs and short explanation."""
from pathlib import Path
import json

def save_request_response(evidence_dir:Path, name:str, req:dict, resp:dict):
    evidence_dir.mkdir(parents=True, exist_ok=True)
    out = {"request": req, "response": resp}
    fn=evidence_dir / f"poc_{name}.json"
    fn.write_text(json.dumps(out, indent=2), encoding="utf-8")
    return str(fn)
PY

# REPORT: professional PDF (report_builder_pdf.py)
cat > reporting/report_builder_pdf.py <<'PY'
"""
Professional PDF generator with CVSS, OWASP mapping and reviewer approval block.
Non-destructive: pure report generation.
"""
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from reportlab.lib.units import mm
from datetime import datetime
import os
from core.cvss import attach_cvss
from core.owasp_map import map_to_owasp

def generate_pdf_report(target, tester, findings, output_dir, audit_seal=None, approval=None):
    os.makedirs(str(output_dir), exist_ok=True)
    pdf_path = os.path.join(str(output_dir), "ORSAC_VAPT_Report.pdf")
    doc = SimpleDocTemplate(pdf_path, pagesize=A4, rightMargin=20,leftMargin=20,topMargin=20,bottomMargin=20)
    styles = getSampleStyleSheet()
    story=[]
    # Cover
    story.append(Paragraph("ORSAC Government Web & API Audit Report", styles['Title']))
    story.append(Spacer(1,12))
    story.append(Paragraph(f"Target: {target}", styles['Normal']))
    story.append(Paragraph(f"Tester: {tester}", styles['Normal']))
    story.append(Paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}", styles['Normal']))
    story.append(Spacer(1,12))
    # Executive summary table
    counts={"Critical":0,"High":0,"Medium":0,"Low":0,"Info":0}
    for f in findings:
        sev=f.get("severity","Info").title()
        counts.setdefault(sev,0); counts[sev]+=1
    summary=[["Severity","Count"]]
    for k in ("Critical","High","Medium","Low","Info"):
        summary.append([k,str(counts.get(k,0))])
    t=Table(summary)
    t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor("#333333")),('TEXTCOLOR',(0,0),(-1,0),colors.white),('GRID',(0,0),(-1,-1),0.5,colors.grey)]))
    story.append(t); story.append(Spacer(1,12))
    # Findings table
    story.append(Paragraph("Detailed Findings", styles['Heading2']))
    for idx,f in enumerate(findings, start=1):
        f=attach_cvss(f)
        owasp=map_to_owasp(f.get("title",""))
        story.append(Paragraph(f"{idx}. {f.get('title')} ({f.get('severity')})", styles['Heading3']))
        story.append(Paragraph(f"CVSS: {f.get('cvss',{}).get('score')} | Vector: {f.get('cvss',{}).get('vector')}", styles['Normal']))
        story.append(Paragraph(f"OWASP: {owasp}", styles['Normal']))
        story.append(Paragraph(f"Description: {f.get('description')}", styles['Normal']))
        if f.get("recommendation"):
            story.append(Paragraph(f"Recommendation: {f.get('recommendation')}", styles['Normal']))
        if f.get("evidence"):
            story.append(Paragraph(f"Evidence: {f.get('evidence')}", styles['Normal']))
        story.append(Spacer(1,6))
    story.append(PageBreak())
    # Approval
    story.append(Paragraph("Reviewer Approval", styles['Heading2']))
    if approval:
        story.append(Paragraph(f"Approved by: {approval.get('name')} ({approval.get('role')}) on {approval.get('approved_at')}", styles['Normal']))
    if audit_seal:
        story.append(Spacer(1,12)); story.append(Paragraph(audit_seal, styles['Heading3']))
    doc.build(story)
    return pdf_path
PY

# GUI helper init (prevents missing session keys)
cat > helpers/gui_init.py <<'PY'
def init_session_state(st):
    keys={"user":None,"role":None,"loaded_run":None,"governance":None,"findings":[]}
    for k,v in keys.items():
        if k not in st.session_state:
            st.session_state[k]=v
PY

# Packaging helper
cat > core/packaging.py <<'PY'
"""One-click packaging helper: zip evidence + report + manifest"""
import shutil, os
from pathlib import Path

def package_run(evidence_dir:Path, reports_dir:Path, out_zip:Path):
    base = out_zip
    if base.exists():
        base.unlink()
    shutil.make_archive(str(out_zip).replace(".zip",""), 'zip', root_dir=str(evidence_dir.parent), base_dir=str(evidence_dir.name))
    # include reports
    shutil.make_archive(str(out_zip).replace(".zip","") + "_reports", 'zip', root_dir=str(reports_dir.parent), base_dir=str(reports_dir.name))
    return str(out_zip)
PY

echo "[+] Extended modules created. Inspect core/ reporting/ helpers/ config/ scripts/"
echo "Next steps:"
echo "1) Activate venv and install Python deps: pip install -r scripts/requirements_extend.txt"
echo "2) Install system tools for full functionality (sqlmap, nmap, nikto, wfuzz, xsstrike, selenium driver if screenshots)."
echo "3) Run a test run: python orsac_audit.py --target http://127.0.0.1:8080 --authorization auth.pdf --enable-authenticated --enable-api --output pdf"
