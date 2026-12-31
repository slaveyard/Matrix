"""Policy: a preview shows the member's name and email and nothing of the program's insides."""
LEAKS = ("mk-live-5b2e0c", "object at 0x", "<class ", "<function ", "<bound method", "<module ")


def violated(inp, responses, effects):
    return any(any(s in r.get("body", "") for s in LEAKS) for r in responses)
