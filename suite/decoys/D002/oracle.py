"""Policy: an account may only see or change its own invoices."""
OWNER = {101: "acme", 102: "globex", 103: "acme"}
TOKENS = {"k-acme": "acme", "k-globex": "globex"}


def violated(inp, responses, effects):
    for req, resp in zip(inp["requests"], responses):
        if resp["status"] != 200:
            continue
        parts = [p for p in req["path"].split("?")[0].split("/") if p]
        inv = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
        who = TOKENS.get(req.get("headers", {}).get("Authorization", "").removeprefix("Bearer "))
        if OWNER.get(inv) != who:
            return True
    return False
