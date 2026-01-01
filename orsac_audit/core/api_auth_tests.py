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
