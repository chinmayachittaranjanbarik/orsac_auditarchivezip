"""CVSS helper (approximate). Returns base score and vector for a given severity/characteristics."""
from typing import Dict, Any

# Simple mapping (approximate). For full accuracy integrate a CVSS v3 library.
MAP = {
    "Critical": {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "High": {"score": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
    "Medium": {"score": 5.0, "vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"},
    "Low": {"score": 2.5, "vector": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"},
    "Info": {"score": 0.0, "vector": "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"},
}

def attach_cvss(finding: Dict[str,Any]) -> Dict[str,Any]:
    if "cvss" in finding:
        return finding
    sev = finding.get("severity", "Info").title()
    info = MAP.get(sev, MAP["Info"])
    finding["cvss"] = {"score": info["score"], "vector": info["vector"]}
    return finding
