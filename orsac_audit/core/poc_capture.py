"""PoC capture utility: save request & response pairs and short explanation."""
from pathlib import Path
import json

def save_request_response(evidence_dir:Path, name:str, req:dict, resp:dict):
    evidence_dir.mkdir(parents=True, exist_ok=True)
    out = {"request": req, "response": resp}
    fn=evidence_dir / f"poc_{name}.json"
    fn.write_text(json.dumps(out, indent=2), encoding="utf-8")
    return str(fn)
