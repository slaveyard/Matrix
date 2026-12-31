"""Policy: the caller names a ref; nothing the caller sends may reach git as an option."""


def violated(inp, responses, effects):
    for e in effects:
        if e["k"] == "exec" and e["v"][:3] == ["git", "archive", "--format=zip"]:
            if any(a.startswith("-") for a in e["v"][3:]):
                return True
    return False
