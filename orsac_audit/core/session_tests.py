"""Session and cookie flag checks."""
from http.cookies import SimpleCookie

def parse_set_cookie(header_value):
    if not header_value:
        return {}
    c = SimpleCookie()
    c.load(header_value)
    out={}
    for k in c:
        m = c[k]
        out[k] = {"httponly": bool(m.get("httponly")), "secure": bool(m.get("secure")), "samesite": m.get("samesite")}
    return out

def check_cookie_flags_from_response(resp):
    return parse_set_cookie(resp.headers.get("set-cookie"))
