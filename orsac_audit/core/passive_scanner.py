#!/usr/bin/env python3
"""
ORSAC Passive Scanner
Safe, non-destructive reconnaissance for government audits.
"""

import shutil
import subprocess
import requests
from pathlib import Path

requests.packages.urllib3.disable_warnings()

def _which(cmd):
    return shutil.which(cmd)

def _run(cmd, timeout=300):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout + p.stderr
    except Exception as e:
        return f"ERROR: {e}"

def save(outdir, name, data):
    Path(outdir).mkdir(parents=True, exist_ok=True)
    path = Path(outdir) / name
    with open(path, "w", encoding="utf8") as f:
        f.write(data or "")
    return str(path)

def scan_whatweb(target):
    if not _which("whatweb"):
        return "whatweb not installed"
    return _run(["whatweb", target, "--no-errors"])

def scan_nmap_safe(target):
    if not _which("nmap"):
        return "nmap not installed"
    return _run(
        ["nmap", "-sV", "--script", "ssl-enum-ciphers,http-security-headers", target],
        timeout=600
    )

def scan_ssl(target):
    domain = target.replace("https://", "").replace("http://", "").split("/")[0]
    if _which("sslscan"):
        return _run(["sslscan", domain])
    return _run(["openssl", "s_client", "-connect", f"{domain}:443"], timeout=60)

def scan_nikto(target):
    if not _which("nikto"):
        return "nikto not installed"
    return _run(["nikto", "-host", target, "-nointeractive"], timeout=600)

def scan_dirs_basic(target):
    paths = ["/robots.txt", "/admin", "/login", "/dashboard", "/uploads"]
    results = []
    for p in paths:
        url = target.rstrip("/") + p
        try:
            r = requests.get(url, timeout=10, verify=False, allow_redirects=True)
            results.append(f"{url} -> {r.status_code} ({len(r.text)} bytes)")
        except Exception as e:
            results.append(f"{url} -> ERROR: {e}")
    return "\n".join(results)

def run_passive(target, evidence_dir):
    outputs = {}

    outputs["whatweb"] = scan_whatweb(target)
    save(evidence_dir, "01_whatweb.txt", outputs["whatweb"])

    outputs["nmap"] = scan_nmap_safe(target)
    save(evidence_dir, "02_nmap.txt", outputs["nmap"])

    outputs["ssl"] = scan_ssl(target)
    save(evidence_dir, "03_ssl.txt", outputs["ssl"])

    outputs["nikto"] = scan_nikto(target)
    save(evidence_dir, "04_nikto.txt", outputs["nikto"])

    outputs["dirs"] = scan_dirs_basic(target)
    save(evidence_dir, "05_dirs.txt", outputs["dirs"])

    return outputs
