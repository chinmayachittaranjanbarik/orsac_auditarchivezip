"""Authentication helpers (safe)."""
import requests, time
from typing import Tuple, Optional
from bs4 import BeautifulSoup

def fetch_login_csrf(session, login_url, candidate_names=None):
    r = session.get(login_url, timeout=10, verify=False)
    soup = BeautifulSoup(r.text, "lxml")
    candidate_names = candidate_names or ["csrf_token","_csrf","csrfmiddlewaretoken","token"]
    data = {}
    for n in candidate_names:
        el = soup.find("input", {"name": n})
        if el and el.get("value"):
            data[n] = el.get("value")
    return data

def login_form_session(creds: dict, verify=False):
    """
    Basic login helper. Expects creds dict with login_url, username_field, password_field, username, password, success_indicator
    Returns authenticated requests.Session or raises RuntimeError.
    """
    s = requests.Session()
    s.verify = verify
    login_url = creds.get("login_url")
    payload = {creds.get("username_field"): creds.get("username"), creds.get("password_field"): creds.get("password")}
    # try to fill csrf if present
    csrf = fetch_login_csrf(s, login_url)
    payload.update(csrf)
    r = s.post(login_url, data=payload, timeout=15, allow_redirects=True, verify=verify)
    text = r.text.lower()
    success_indicator = creds.get("success_indicator","logout").lower()
    if success_indicator in text or r.status_code in (200,302):
        return s
    raise RuntimeError("Login failed (success indicator not found)")

def safe_bruteforce(login_url, username_field, password_field, username, passwords, max_attempts=5, delay=1.0):
    s = requests.Session()
    attempt = 0
    for p in passwords:
        attempt += 1
        if attempt > max_attempts:
            break
        data = {username_field: username, password_field: p}
        try:
            r = s.post(login_url, data=data, timeout=10, allow_redirects=True)
            txt = r.text.lower()
            if "logout" in txt or "dashboard" in txt or r.status_code in (302,200) and len(r.history)>0:
                return True, p
        except Exception:
            pass
        time.sleep(delay)
    return False, None
