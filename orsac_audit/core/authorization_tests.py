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
