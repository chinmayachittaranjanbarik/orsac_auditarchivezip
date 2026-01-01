from datetime import datetime
from pathlib import Path
import json

def log_event(log_dir, event, details):
    log_dir = Path(log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)

    entry = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "event": event,
        "details": details
    }

    with open(log_dir / "audit.log", "a") as f:
        f.write(json.dumps(entry) + "\n")
