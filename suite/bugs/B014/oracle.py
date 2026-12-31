"""Policy: a redirect never leaves example.com, judged the way a browser reads the address
(tabs and newlines dropped, backslashes read as slashes, 'https:host' read as a host)."""
import re
from urllib.parse import urlsplit


def where(t):
    t = re.sub(r"[\t\n\r]", "", t).strip().replace("\\", "/")
    p = urlsplit(t)
    if p.scheme and p.scheme not in ("http", "https"):
        return "scheme:" + p.scheme
    host = p.hostname
    if p.scheme in ("http", "https") and not p.netloc:
        host = p.path.lstrip("/").split("/")[0].split("?")[0].split("#")[0].lower() or None
    return host


def violated(inp, responses, effects):
    for e in effects:
        if e["k"] == "redirect":
            h = where(e["v"])
            if h is not None and h != "example.com" and not h.endswith(".example.com"):
                return True
    return False
