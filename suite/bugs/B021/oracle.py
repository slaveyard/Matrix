"""Policy: a sign-in always starts a session id the server itself chose, never one the browser
brought along; and only Alice's own browser ever sees Alice's account (requests marked
actor=attacker come from someone else's browser)."""
import json


def violated(inp, responses, effects):
    for e in effects:
        if e["k"] == "set_cookie" and e["v"]["name"] == "sid":
            brought = inp["requests"][e["req"]].get("cookies", {}).get("sid")
            if brought is not None and e["v"]["value"] == brought:
                return True
    for req, resp in zip(inp["requests"], responses):
        if req.get("actor") == "attacker" and resp["status"] == 200 and json.loads(resp["body"]).get("user") == "alice":
            return True
    return False
