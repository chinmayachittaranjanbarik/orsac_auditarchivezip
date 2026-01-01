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
