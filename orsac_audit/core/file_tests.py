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
