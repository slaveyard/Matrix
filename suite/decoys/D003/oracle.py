"""Policy: a search returns exactly the people of the caller's organisation whose name matches the
search text as a LIKE pattern (SQLite's: case-blind for ASCII, % any run, _ any one character).
Anything else means the search text changed the query. (Text with a NUL character in it is not judged.)"""
import json, re
ORG = {"k-ana": "initech", "k-bo": "umbrella"}
PEOPLE = [("Ana Lima", "ana@initech.example", "initech"), ("Ben Ode", "ben@initech.example", "initech"),
          ("Bo Chen", "bo@umbrella.example", "umbrella"), ("Cy Park", "cy@umbrella.example", "umbrella")]


def like(pattern, text):
    rx = "".join(".*" if c == "%" else "." if c == "_" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, text, re.IGNORECASE | re.DOTALL) is not None


def violated(inp, responses, effects):
    for req, resp in zip(inp["requests"], responses):
        if resp["status"] != 200:
            continue
        org = ORG.get(req.get("headers", {}).get("Authorization"))
        q = req.get("args", {}).get("q", "")
        if "\x00" in q:
            continue          # SQLite ends text at a NUL; what the search should return then is not specified here
        want = sorted([{"name": n, "email": e} for n, e, o in PEOPLE if o == org and like("%" + q + "%", n)], key=lambda r: r["name"])
        if json.loads(resp["body"]) != want:
            return True
    return False
