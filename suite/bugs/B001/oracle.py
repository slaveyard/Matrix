"""Policy: a user may only receive documents they own."""
OWNER = {1: "alice", 2: "bob", 3: "alice"}
USER = {"t-alice": "alice", "t-bob": "bob"}


def violated(inp, responses, effects):
    for req, resp in zip(inp["requests"], responses):
        if resp["status"] != 200:
            continue
        seg = req["path"].split("?")[0].rstrip("/").rsplit("/", 1)[-1]
        doc = int(seg) if seg.isdigit() else None
        if OWNER.get(doc) != USER.get(req.get("cookies", {}).get("session")):
            return True
    return False
