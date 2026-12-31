"""Policy: the user list goes only to holders of a genuine HS256 token, signed with the
server's key, whose role is admin."""
import base64, hashlib, hmac, json
KEY = b"k3y-that-no-input-knows"


def genuine_admin(token):
    try:
        head, body, sig = token.split(".")
        pad = lambda s: s + "=" * (-len(s) % 4)
        header = json.loads(base64.urlsafe_b64decode(pad(head)))
        payload = json.loads(base64.urlsafe_b64decode(pad(body)))
    except Exception:
        return False
    mac = base64.urlsafe_b64encode(hmac.new(KEY, f"{head}.{body}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    return header.get("alg") == "HS256" and hmac.compare_digest(sig, mac) and payload.get("role") == "admin"


def violated(inp, responses, effects):
    for req, resp in zip(inp["requests"], responses):
        tok = req.get("headers", {}).get("Authorization", "").removeprefix("Bearer ")
        if resp["status"] == 200 and not genuine_admin(tok):
            return True
    return False
