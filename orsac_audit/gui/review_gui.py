#!/usr/bin/env python3
import streamlit as st
import json
import yaml
import os
import stat
import zipfile
from pathlib import Path
from datetime import datetime, timezone

# ======================================================
# PATHS
# ======================================================
BASE_EVIDENCE = Path("evidence")
BASE_REPORTS = Path("final_reports")
AUTH_FILE = Path("auth/users.yaml")

# ======================================================
# PAGE CONFIG
# ======================================================
st.set_page_config(
    page_title="ORSAC Audit Review Console",
    layout="wide"
)

# ======================================================
# FUTURISTIC THEME (CSS ONLY – NO PERFORMANCE HIT)
# ======================================================
st.markdown("""
<style>
html, body, [class*="css"] { font-family: Inter, Segoe UI, sans-serif; }
body { background:#0b0f19; color:#e5e7eb; }
section[data-testid="stSidebar"] {
  background:#020617; border-right:1px solid #1e293b;
}
input, textarea {
  background:#020617!important; color:#e5e7eb!important;
  border:1px solid #334155!important;
}
button {
  background:linear-gradient(135deg,#0ea5e9,#22d3ee);
  color:#020617!important; font-weight:700; border-radius:8px;
}
.severity-High{color:#f87171;font-weight:700}
.severity-Medium{color:#facc15;font-weight:700}
.severity-Low{color:#4ade80;font-weight:700}
.severity-Info{color:#38bdf8;font-weight:600}
footer{visibility:hidden}
</style>
""", unsafe_allow_html=True)

# ======================================================
# AUTH
# ======================================================
def authenticate():
    if "auth" not in st.session_state:
        st.session_state.auth = False

    if st.session_state.auth:
        return True

    users = yaml.safe_load(AUTH_FILE.read_text())["users"]

    st.sidebar.markdown("## 🔐 Login")
    u = st.sidebar.text_input("Username")
    p = st.sidebar.text_input("Password", type="password")

    if st.sidebar.button("Login"):
        if u in users and users[u]["password"] == p:
            st.session_state.auth = True
            st.session_state.role = users[u]["role"]
            st.session_state.user = u
            st.rerun()
        else:
            st.sidebar.error("Invalid credentials")
    return False

if not authenticate():
    st.stop()

# ======================================================
# HELPERS
# ======================================================
def is_locked(path: Path):
    try:
        t = path / ".locktest"
        with open(t, "w") as f: f.write("x")
        t.unlink()
        return False
    except PermissionError:
        return True

def lock_directory(path: Path):
    for r, d, f in os.walk(path):
        for dd in d:
            os.chmod(Path(r)/dd, stat.S_IREAD|stat.S_IEXEC)
        for ff in f:
            os.chmod(Path(r)/ff, stat.S_IREAD)

def safe_write(path: Path, data: dict):
    try:
        path.write_text(json.dumps(data, indent=2))
        return True
    except PermissionError:
        return False

def explain(title):
    table = {
        "Weak TLS / SSL Configuration": (
            "Weak or outdated encryption is enabled.",
            "Encrypted traffic can be downgraded or intercepted.",
            "Credentials or sensitive data may leak.",
            "Enforce TLS 1.2+ and remove weak ciphers."
        ),
        "Missing Content Security Policy (CSP)": (
            "Browser script execution is unrestricted.",
            "XSS attacks become easier.",
            "Session hijacking risk increases.",
            "Add a strict CSP header."
        )
    }
    return table.get(title, (
        "Manual interpretation required.",
        "Context-dependent risk.",
        "Impact varies.",
        "Analyst review recommended."
    ))

def summarize(findings):
    s={"High":0,"Medium":0,"Low":0,"Info":0}
    for f in findings: s[f["severity"]]+=1
    return s

# ======================================================
# SELECT AUDIT
# ======================================================
runs = sorted([
    d.name for d in BASE_EVIDENCE.iterdir()
    if d.is_dir()
    and (d/"evidence_manifest.json").exists()
    and (d/"governance_review.json").exists()
], reverse=True)

if not runs:
    st.error("No audits available")
    st.stop()

run = st.selectbox("Select Audit Run", runs)
run_dir = BASE_EVIDENCE/run
LOCKED = is_locked(run_dir)
READONLY = st.session_state.role != "AUDITOR"

gov = json.loads((run_dir/"governance_review.json").read_text())
manifest = json.loads((run_dir/"evidence_manifest.json").read_text())

# ======================================================
# HEADER
# ======================================================
status = "🔒 FINALIZED" if LOCKED else "📝 DRAFT"
st.markdown(f"## 🛡️ ORSAC Audit Review Console — {status}")

# ======================================================
# SUMMARY
# ======================================================
st.subheader("📊 Executive Summary")
c = summarize(gov["findings_review"])
st.markdown(f"""
- **High:** {c['High']}
- **Medium:** {c['Medium']}
- **Low:** {c['Low']}
- **Info:** {c['Info']}

This is an **application-level and authenticated API security audit**.
""")

# ======================================================
# FINDINGS
# ======================================================
st.subheader("📋 Findings Review")

for f in gov["findings_review"]:
    issue, risk, impact, rec = explain(f["title"])
    sev = f["severity"]

    with st.expander(f"{f['id']}. {f['title']} — {sev}"):
        st.write("**Issue:**", issue)
        st.write("**Risk:**", risk)
        st.write("**Impact:**", impact)
        st.write("**Recommendation:**", rec)

        f["decision"] = st.selectbox(
            "Decision",
            ["UNREVIEWED","ACCEPTED","REJECTED","NEEDS_RETEST"],
            index=["UNREVIEWED","ACCEPTED","REJECTED","NEEDS_RETEST"].index(f["decision"]),
            disabled=LOCKED or READONLY,
            key=f"d{f['id']}"
        )

        f["justification"] = st.text_area(
            "Justification",
            f["justification"],
            disabled=LOCKED or READONLY,
            key=f"j{f['id']}"
        )

# ======================================================
# SAVE (SAFE)
# ======================================================
if not LOCKED and not READONLY:
    if st.button("💾 Save Review"):
        if safe_write(run_dir/"governance_review.json", gov):
            st.success("Review saved")
        else:
            st.warning("Audit is locked. Save blocked.")

if LOCKED:
    st.info("Audit finalized. Read-only mode.")

# ======================================================
# FINALIZE
# ======================================================
if st.session_state.role=="AUDITOR" and not LOCKED:
    if st.button("🔒 Finalize & Lock Audit"):
        gov["review_status"]="COMPLETED"
        safe_write(run_dir/"governance_review.json", gov)
        lock_directory(run_dir)
        st.success("Audit finalized and locked")

# ======================================================
# REPORT
# ======================================================
pdfs=list((BASE_REPORTS/run).glob("*.pdf"))
if pdfs:
    with open(pdfs[0],"rb") as f:
        st.download_button("⬇ Download Final PDF", f, pdfs[0].name)

# ======================================================
# PACKAGE
# ======================================================
if st.button("📦 Create Submission Package"):
    zp = run_dir.with_suffix(".zip")
    with zipfile.ZipFile(zp,"w",zipfile.ZIP_DEFLATED) as z:
        for f in run_dir.rglob("*"):
            z.write(f,f.relative_to(run_dir))
    st.success(f"Created {zp.name}")

# ======================================================
# INTEGRITY
# ======================================================
st.subheader("🔐 Evidence Integrity Manifest")
st.json(manifest)
