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
