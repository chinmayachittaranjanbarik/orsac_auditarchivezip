#!/usr/bin/env python3
"""
ORSAC API Security Scanner
JWT / Session based API assessment (Safe Mode)
"""

import requests
from pathlib import Path

requests.packages.urllib3.disable_warnings()

def run_api_scan(session, base_url, evidence_dir):
    """
    Performs safe API-level security checks
    """
    Path(evidence_dir).mkdir(parents=True, exist_ok=True)

    api_endpoints = [
        "/WebGoat/service/users",
        "/WebGoat/service/scoreboard",
        "/WebGoat/service/lessons"
    ]

    results = {}

    for ep in api_endpoints:
        url = base_url.rstrip("/") + ep
        try:
            r = session.get(url, timeout=10, verify=False)

            results[url] = {
                "status": r.status_code,
                "length": len(r.text),
                "content_type": r.headers.get("Content-Type")
            }

            fname = ep.strip("/").replace("/", "_")
            with open(Path(evidence_dir) / f"api_{fname}.json", "w", encoding="utf8") as f:
                f.write(r.text)

        except Exception as e:
            results[url] = {"error": str(e)}

    return results
