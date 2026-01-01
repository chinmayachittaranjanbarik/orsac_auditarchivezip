from datetime import datetime, timezone
from pathlib import Path
import json

DEFAULT_STATUS = "PENDING_REVIEW"

def initialize_governance(evidence_dir: Path, findings: list) -> Path:
    """
    Creates a governance review file with analyst decision placeholders.
    """
    review = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "review_status": DEFAULT_STATUS,
        "analyst": {
            "name": "",
            "role": "",
            "organization": ""
        },
        "findings_review": []
    }

    for idx, f in enumerate(findings, start=1):
        review["findings_review"].append({
            "id": idx,
            "title": f.get("title"),
            "severity": f.get("severity"),
            "decision": "UNREVIEWED",   # ACCEPTED | REJECTED | NEEDS_RETEST
            "justification": "",
            "reviewed_at": None
        })

    path = evidence_dir / "governance_review.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(review, f, indent=2)

    return path
