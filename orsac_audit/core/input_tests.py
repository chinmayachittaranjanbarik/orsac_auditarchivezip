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
