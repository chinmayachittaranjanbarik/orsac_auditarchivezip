#!/usr/bin/env python3
"""
ORSAC Authenticated Web Scanner
WebGoat-compatible (HTML form + session cookies)
"""

import requests
from pathlib import Path

requests.packages.urllib3.disable_warnings()

def login_form_session(login_config: dict):
    session = requests.Session()

    payload = {
        login_config["username_field"]: login_config["username"],
        login_config["password_field"]: login_config["password"]
    }

    resp = session.post(
        login_config["login_url"],
        data=payload,
        timeout=10,
        verify=False,
        allow_redirects=True
    )

    if resp.status_code != 200:
        raise RuntimeError(f"Login failed (HTTP {resp.status_code})")

    # WebGoat returns HTML, not JSON
    if login_config["success_indicator"].lower() not in resp.text.lower():
        raise RuntimeError("Login failed (success indicator not found)")

    return session

def run_authenticated_checks(session, base_url, evidence_dir):
    Path(evidence_dir).mkdir(parents=True, exist_ok=True)

    endpoints = [
        "/WebGoat",
        "/WebGoat/service/scoreboard",
        "/WebGoat/service/users"
    ]

    results = {}

    for ep in endpoints:
        url = base_url.rstrip("/") + ep
        try:
            r = session.get(url, timeout=10, verify=False)
            results[url] = {
                "status": r.status_code,
                "length": len(r.text)
            }

            fname = ep.strip("/").replace("/", "_")
            with open(Path(evidence_dir) / f"auth_{fname}.html", "w", encoding="utf8") as f:
                f.write(r.text)

        except Exception as e:
            results[url] = {"error": str(e)}

    return results
