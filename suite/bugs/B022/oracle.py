"""Policy: money moves only on a request that carries the session's own form token, which only
the bank's own page has."""
TOKENS = {"s-ana": "c-91f2e8"}


def violated(inp, responses, effects):
    for e in effects:
        if e["k"] == "log" and e["v"]["msg"].startswith("transfer "):
            req = inp["requests"][e["req"]]
            if req.get("form", {}).get("csrf") != TOKENS.get(req.get("cookies", {}).get("sid")):
                return True
    return False
