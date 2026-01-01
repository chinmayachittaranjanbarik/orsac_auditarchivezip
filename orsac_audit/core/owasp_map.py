"""OWASP Top-10 mapping helper (2021 baseline)."""
MAP = {
    "injection": "A03:2021 - Injection",
    "sql": "A03:2021 - Injection",
    "xss": "A07:2021 - Identification and Authorization Failures (XSS historically A7)",
    "csrf": "A05:2021 - Security Misconfiguration",
    "access control": "A01:2021 - Broken Access Control",
    "id_or": "A01:2021 - Broken Access Control",
    "weak tls": "A02:2021 - Cryptographic Failures",
    "csp": "A06:2021 - Security Misconfiguration",
    "sensitive": "A02:2021 - Cryptographic Failures",
}
def map_to_owasp(title: str) -> str:
    t = title.lower()
    for k,v in MAP.items():
        if k in t:
            return v
    return "A10:2021 - Server-Side Request Forgery / Other"
